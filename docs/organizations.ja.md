# 組織管理とチームの権限（G04）

[English](organizations.md) · **日本語**

1つのWorkerで、複数の組織にまたがって最大16ネットワークを扱える。Cloudflare側の上限も適用される。ホスト名、D1、クライアント証明書の発行元、所有者鍵、管理担当者をネットワークごとに分ける。2組織に同じ `lab` というネットワークと `server` という端末があっても、認証情報、招待、設定、通知キュー、利用上限、適用報告、監査記録は別々に管理する。

**既存の単一ネットワーク環境も含め、Workerの更新前にすべてのD1に [schema.sql](../control/schema.sql) を適用する。** 単一ネットワークで使い続ける場合は従来の[同期設定](sync.ja.md)を維持し、`tenant_identity` を空のままにする。組織管理には新しいD1を使う。端末の所属、失効、リプレイ防止履歴の自動移行は行わない。使用中のDBを別組織に割り当てたり、アクセス復旧のために識別情報を削除したりしないこと。

## 信頼の前提と組織分離

1. ホスト名ごとにTLS 1.3と[クライアント証明書の検証](https://developers.cloudflare.com/ssl/client-certificates/)を必須にし、専用の信頼済み発行元だけを許可する。Cloudflareが `request.cf.tlsClientAuth.certIssuerSKI` に発行元の20バイトの鍵識別子を渡すことを確認する。鍵識別子だけではCAの信頼性は保証できない。各組織が任意に用意したCAをすべてのホストで信頼する設定は避ける。
2. Workerは検証済みで失効していない証明書、HTTPSオリジン、発行元の鍵識別子を確認する。端末からのHTTPヘッダーで組織は選べない。組織、ネットワーク、オリジン、固定した所有者鍵、発行元をD1の `tenant_identity` と照合し、割り当てが違えば処理を拒否する。WebSocketを使う場合は識別情報から通知先オブジェクトのIDを決め、休止からの復帰時も所属を照合する。
3. WorkerとD1の管理は信頼できる基盤担当者に限定する。共通のコードやバインディングを編集できる人は全ネットワークに影響を及ぼせる。基盤の管理権限も分離する場合はデプロイ先を分ける。CloudflareとD1の管理者はネットワークのメタデータを閲覧できる。各リクエストでのD1識別情報の照合、管理画面の読み取り、任意の適用報告、Durable Objectsの利用を費用に見込む。

## 新規環境の準備

Node.js 24とソースツリーの `control/` の作業用コピーを使う。登録するネットワークごとに[v3の初期構成](auto.ja.md)を用意する。登録一覧、生成ファイル、試験用DBはバージョン管理の対象外に置く。

```sh
umask 077
cd control
npm ci --ignore-scripts
cp organizations.example.json registry.json
openssl x509 -in issuer.pem -noout -ext subjectKeyIdentifier
openssl x509 -in admin.pem -outform DER | openssl dgst -sha256
openssl x509 -in publisher.pem -outform DER | openssl dgst -sha256
```

[設定例](../control/organizations.example.json)の仮の値をすべて置き換える。証明書の確認はネットワークごとに行う。フィンガープリントは別経路で本人と照合する。

| 項目 | 設定値 |
|---|---|
| `organization`、`network` | 重複しない組み合わせ。各IDは半角英数字で始まり、半角英数字、ピリオド、アンダースコア、ハイフンで構成する。63文字以内。 |
| `origin` | `https://alpha.example.com` のような専用の小文字のHTTPSオリジン。ポート、末尾のスラッシュ、パスは付けない。 |
| `database`、`database_id` | `DB_ALPHA` のような固有のバインディング名と新規D1の小文字のUUID。 |
| `owner_keys` | 一覧ファイルから見た検証済み公開鍵JSONの相対パス。項目は `public_key` と `pq_public_key` のみ。小文字の16進数でそれぞれ64桁と5184桁。Ed25519、ML-DSA-87ともネットワークごとに別の鍵を用意する。 |
| `min_generation` | 別経路で確認した最新の世代。1以上。 |
| `issuer_ski` | 発行元CAのSubject Key Identifier。区切りのない小文字の16進数40桁。 |
| `administrator`、`publisher` | 管理者と配布者の別々のリーフ証明書をDER形式でSHA-256にかけた値。小文字の16進数64桁。 |

新しいディレクトリに設定を生成し、両方の構成を確認する。下記のWranglerコマンドではビルドとローカルD1の操作だけを行う。試行ごとに空の保存先を使う。

```sh
node tools/organizations.js registry.json ./generated
for cfg in generated/wrangler.toml generated/wrangler.ws.toml; do
  npx wrangler@4.173.1 deploy --dry-run --config "$cfg" || exit 1
done
cfg=generated/wrangler.toml
for db in DB_ALPHA DB_BETA; do
  for file in schema.sql "generated/bootstrap-$db.sql"; do
    npx wrangler@4.173.1 d1 execute "$db" --local --persist-to ./rehearsal --config "$cfg" --file "$file" || exit 1
  done
  npx wrangler@4.173.1 d1 execute "$db" --local --persist-to ./rehearsal --config "$cfg" --command 'SELECT organization, network, origin FROM tenant_identity' || exit 1
done
```

各DBに想定どおりの行が1つだけあることを確認する。生成ツールは `TENANTS` と個別の `OWNER_KEYS_*` に設定を分け、1変数が5 KiBを超える場合は拒否する。生成後のファイルは移動しない。従来の `DB`、`NETWORK_ID`、`OWNER_KEYS`、`MIN_GENERATION` と併用しない。Worker名は同じ `nagiori-organizations` なので、実際の運用では**どちらか一方**を選ぶ。既定はポーリングで、WebSocket版ではDurable Objectsを追加する。

実環境に導入するときは、DBのUUIDを確認してから、新規DBごとにスキーマと対応する初期化SQLを順番に適用する。初期化SQLは1回限りで、識別情報、管理者、配布者をまとめて登録する。[同期の設定手順](sync.ja.md)に従い、各DBには初期端末だけを追加する。配布者の二重登録や、招待した端末の手動登録は行わない。公開前にホストごとの経路、CA、MFA設定を確認し、テスト用ハンドラー、プレビューURL、`workers.dev` は無効にする。最初は使い捨ての試験用証明書で両組織を確認する。

## 管理画面の起動と操作

役割ごとに別のマシンと専用の[mTLS設定](sync.ja.md)を用意する。最初に配布者が最新の署名済み設定を公開する。管理APIを使うには有効な期限証明が必要になる。管理者用 `admin.json` の例を示す。

```json
{
  "origin": "https://alpha.example.com",
  "cert": "admin.pem",
  "key": "admin.key",
  "ca": "server-ca.pem"
}
```

任意の `ca` は接続先サーバーの検証に使う。Unixでは秘密鍵の権限を `0600` にする。各コマンドは該当する担当者の環境で実行する。同じローカル状態を再利用するときは先に画面を終了する。

```sh
nagiori publish --state renew --config publisher.json
nagiori console --state renew --publisher-config publisher.json --organization alpha
```

```sh
nagiori console --operator-config admin.json --organization alpha --network lab --owner-keys alpha-owner-public.json
```

```sh
nagiori console --state owner --owner-origin https://alpha.example.com --outbox ./outbox
```

表示されたループバックURLを同じ端末で開く。URLのセッション情報を保護し、ページ内の **Refresh** で更新する。セッションは30分で終了する。作業後はプロセスも終了する。チームの画面では操作ごとに組織、ネットワーク、固定した所有者鍵、証明書、役割を照合する。所有者や更新者の状態ディレクトリは不要。

| 役割 | 許可する操作 |
|---|---|
| Viewer（閲覧者） | 端末、適用報告、申請の概要を確認する。 |
| Operator（運用担当） | 閲覧に加え、検証済み申請の取得、保留中の申請の拒否、端末のAPIアクセス停止を行う。 |
| Administrator（管理者） | 運用担当の操作に加え、チーム一覧と監査記録の閲覧、他の担当者の権限付与・変更・失効を行う。 |
| Publisher（配布者） | 運用担当の操作に加え、チーム一覧と監査記録の閲覧、署名済み設定の公開、承認済み証明書の有効化を行う。 |
| Offline owner（オフラインの所有者） | [所有者画面](management.ja.md)で招待を発行し、権限を確認して端末の参加・失効に署名する。 |

**Team access** で **Add access**、**Change role**、**Retire** のいずれかを選ぶ。フィンガープリント全体を本人と照合して確認欄に入力する。APIは書き込み時点で管理者権限、世代、マニフェストのハッシュ、対象者の変更前の役割を確認する。自分自身の権限変更と失効済み証明書の再利用はできない。管理者の証明書を切り替える前に2人目の管理者を登録する。役割の変更後は対象者の画面を再起動する。漏えいした証明書はCAでも失効させる。

チーム一覧は有効な最大64件を含む最大128件。`GET /v1/admin` は権限のある担当者に直近64件の監査記録を返す。`POST /v1/role` は `network`、`generation`、`manifest_hash`、`fingerprint`、`previous`（新規はnull）、`role` を受け取る。`POST /v1/retire` は変更前の役割が必須で、`role` は付けない。競合時は画面を更新して再確認する。

権限変更、API停止、申請の拒否・有効化、設定の公開は変更と同じトランザクションで監査記録に残す。D1の保持件数はネットワークごとに最大4096件。拒否された操作は記録されず、DB管理者は記録を変更できるため、事故対応用の記録は別途保護して保存する。**API停止だけでは既存のVPNの期限証明は直ちに無効にならない。** [署名による失効](management.ja.md)まで進め、残りの端末の反映状況を確認する。

## 管理操作でMFAを必須にする

MFAは既定で無効。組織管理では外部の認証プロバイダーまたは信頼済みの仲介サービスを使い、閲覧、設定公開、証明書の有効化を含む管理リクエストに直近の多要素認証を要求できる。自動更新とトークンの再取得方法を確認してから有効にする。オフラインの所有者と通常の端末同期には別の認証情報を使う。

- Workerに `MFA_` とDBバインディング名を連結した変数を設定する。例えば `MFA_DB_ALPHA` には `issuer`（発行元のHTTPS URL）と `jwks`（固有の `kid` を持つP-256またはRSAの公開鍵1〜4個を含むJWKセット）だけを持つJSON文字列を指定する。鍵は別経路で検証する。トークンが示すURLから鍵を取得する処理はない。鍵更新時は新旧の有効期間を重ねる。
- 該当するD1で次のSQLを実行する。WorkerとD1の片方しか設定されていない場合、管理アクセスを拒否する。両方の設定が削除されないように保護する。

```sql
INSERT INTO admin_mfa(singleton) VALUES (1);
```

- 発行元で本人を確認し、検証済みクライアント証明書にトークンを結び付ける。署名付きのコンパクト形式 `at+jwt` に `kid`、ES256またはRS256、発行元に一致する `iss`、対象オリジンと一致する単一の `aud`、空でない `sub`、`mfa` を含む `amr` が必要。`cnf["x5t#S256"]` はDER形式のリーフ証明書のSHA-256をパディングなしのbase64urlで表す（[RFC 8705](https://www.rfc-editor.org/rfc/rfc8705)）。`auth_time` からの経過時間は300秒未満、`auth_time <= iat <= now < exp`、トークンの有効期間は300秒以内とする。
- 管理者や配布者などの設定に `"admin_token_file": "admin.jwt"` を追加する。別途用意した信頼できるクライアントでログインし、設定と同じ場所に置いた非公開ファイルをアトミックに置換する。実行ユーザーだけが読める権限にする（Unixは `0600`）。CLIは管理リクエストごとに読み直す。ブラウザ、ログ、コマンド引数にはトークンを渡さない。有効期間内は対応する証明書と一緒に再利用できる。操作権限は証明書に登録された役割で決まる。

## 設定の適用状況と復旧の確認（G05）

端末の[同期設定](sync.ja.md)に `"report_status": true` を追加する。検証・受理したスナップショットのETagを引用符も含めて `snapshot_etag` に入れ、`POST /v1/applied` で報告する。権限拡大が承認待ちなら報告しない。同じ証明書とETagでの再報告では最初の時刻を維持する。同じ世代でも期限証明が更新されると旧報告になる。証明書を停止するとその報告は消える。未報告なら適用状況は不明。報告はVPN接続の証明や有効期限の延長には使えない。

非公開の `control/` の作業用コピーで、組織管理用DBの書き込みを止めて取得した整合性のあるSQLiteコピーを使う。ツールは読み取り専用で開く。信頼できるWranglerの完全なSQLエクスポートにも対応する。Worker側の設定、隔離手順、期限証明の失効時の対応は[ネットワークの復旧手順](recovery.ja.md)を参照する。**障害が起きる前に**信頼できる基準を作成し、別の場所で改ざんを防いで保管する。復元先は隔離したまま比較する。

```sh
node tools/recovery.js record ./trusted.sqlite ./alpha-owner-public.json ./checkpoint.json
node tools/recovery.js check ./restored.sqlite ./alpha-owner-public.json ./checkpoint.json
```

完全に一致し、署名済み設定と期限証明が有効な場合に限り比較の終了コードは0になる。所有者鍵、所属、世代、ETag、スキーマ、組織識別情報、クライアント、権限、MFA設定の有無、監査記録、申請、通知キュー、適用報告を確認する。正当な更新でも差が出る一方、基準作成後の変更が双方に含まれない場合は検出できない。自動修復は行わない。再開前に最新世代、失効、消費済み招待、再送履歴、外部の設定を独立した記録と照合する。端末の状態は[同期の復旧手順](sync.ja.md)に従う。

## ローカル検証

LinuxでNode.js 24、OpenSSL、Python 3を用意し、ソースのルートから実行する。最後のコマンドにはPython版PlaywrightとChromiumも必要。

```sh
cargo build --locked --features vendored-openssl
(cd control && npm ci --ignore-scripts && npm test)
python3 -B -u tests/organizations.py target/debug/nagiori
python3 -B -u tests/management_mfa.py target/debug/nagiori
python3 -B -u tests/organizations_ui.py target/debug/nagiori
```

T16とT17は部分検証。2組織での同名端末、権限の変更と失効、試験用の認証プロバイダー、適用報告、オフラインの復旧比較を確認する。Cloudflare実環境のmTLS情報と経路、WebSocketの休止・復帰、実際の外部認証サービス、D1実環境での復旧は別途検証する。
