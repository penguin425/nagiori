# ワンタイム招待でv3ネットワークに端末を追加する（G01）

[English](enrollment.md) · **日本語**

開発版では、既存のv3ネットワークに端末を1台ずつ追加できる。所有者はオフラインで作業でき、端末はVPN用の秘密鍵を端末内で生成する。配布担当が有効な署名済み設定と所有者の登録許可を提出すると、Workerがクライアント証明書を自動登録する。

**招待が漏れると、信頼済みの証明書を持つ別の端末に先に使われる可能性がある。** 所有者は署名前に、申請した端末の指紋を別経路で確認する。招待の発行や申請だけでVPNの利用権限は付与されない。

## 事前準備

- 同じ開発版のCLI、Worker、[D1スキーマ](../control/schema.sql)を使う。既存の同期環境でも、Workerの更新前にスキーマを適用する。設定配布時に `enrollment_requests` を参照するため。ネットワークごとにホスト名とD1データベースを分ける。Workerを共用する場合は[組織管理（G04）](organizations.ja.md)に従い、各ネットワークに割り当てた証明書発行元と所有者鍵を使う。詳細は[同期設定と復旧手順](sync.ja.md)を参照。
- 最初の所有者、更新担当、配布担当、初期メンバーは[手動登録手順](auto.ja.md)で準備する。有効なリース付きのv3スナップショットを配布し、所有者が最後に署名した設定の世代とマニフェストのハッシュが配布中のものと一致していることを確認する。端末の時刻を同期する。申請の処理を終えてから次の端末を招待する。途中で世代を進めると、古い世代を基準にした申請には再招待が必要になる。
- 各端末の状態、招待、承認ファイルはバージョン管理の対象外にある信頼できるディレクトリに置く。Unixでは `umask 077` を使う。招待、申請、初回スナップショット、マニフェスト、登録許可の出力には新しいファイル名を使う。受け渡しには認証・暗号化された経路を使い、秘密鍵は渡さない。
- 以下では開発版の `nagiori` をPATHに置く。ホスト名、仮想IP、接続先、グループ、ファイル名は環境に合わせて変更する。例の接続先は試験用のTEST-NETアドレス。

## 1. 新しい端末で証明書を準備する

配布先ホストのmTLS検証で信頼される端末専用のリーフ証明書が必要になる。無効化済みも含め、`clients` と `administrators` のどちらにも登録歴のない証明書を使う。専用のP-256秘密鍵とPKCS#10形式の証明書署名要求（CSR）を作る。

```sh
nagiori join-csr --node tablet --key tablet.key --out tablet.csr
```

この環境で信頼する認証局に渡すのは **`tablet.csr` だけ**。発行されたクライアント証明書を `tablet.pem` として保存する。中間証明書が必要な場合はリーフ証明書の後に続ける。Workerには認証局の秘密鍵を置かない。証明書の発行は別途必要。すでに専用の未登録証明書と秘密鍵がある場合はそれを使える。

招待とは別に `tablet.json` を用意する。接続先は小文字のHTTPSオリジンを指定し、既定ポートと末尾のスラッシュは省略する。サーバー証明書にプライベート認証局を使う場合は `"ca": "server-ca.pem"` を追加する。相対パスの基準は設定ファイルのディレクトリ。

```json
{
  "origin": "https://control.example.com",
  "cert": "tablet.pem",
  "key": "tablet.key",
  "notifications": "poll",
  "interval_seconds": 60
}
```

## 2. 招待を発行し、端末から申請する

**所有者のオフライン端末**で、新しい端末IDを指定する。所有者は、端末ID、接続先、ネットワーク、世代、マニフェストのハッシュ、有効期間、256ビットの乱数トークンのSHA-256ダイジェストに署名する。既定の有効期間と上限は600秒。マニフェストの期限を超えることはない。

```sh
nagiori invite --state owner --origin https://control.example.com \
  --node tablet --ttl 600 --out tablet.invite
```

`tablet.invite` を対象端末に渡す。出力された `owner_fingerprint` は、別の認証済み経路で伝える。この指紋は所有者の2種類の公開鍵、ネットワーク、接続先を含む。端末側ではこれらを独立に確認し、`OWNER_FINGERPRINT` を設定する。

**新しい端末**で、未作成の状態ディレクトリを指定する。保護された標準入力から受け取る場合は `--invite-file -` を使う。トークンはコマンド引数、環境変数、URL、ログに入れない。

```sh
nagiori join --state tablet --config tablet.json \
  --invite-file tablet.invite --owner-fingerprint "$OWNER_FINGERPRINT"
nagiori join-status --state tablet --config tablet.json
```

端末はWireGuard、Ed25519、ML-DSA-87の鍵を生成する。申請時に2種類の認証鍵の所持を証明し、新しい申請ID、招待、端末ID、ネットワーク、世代、マニフェスト、WireGuard公開鍵、mTLS証明書の指紋を署名に結び付ける。証明書の秘密鍵はTLSで、通信用の秘密鍵は最初のWireGuardハンドシェイクで所持を確認する。

Workerは署名を検証し、配布中の設定が有効なことを条件に、招待の消費と申請の作成を1回のデータベース書き込みで行う。D1には公開申請情報とダイジェストを保存し、生のトークンはD1にも端末の状態にも保存しない。`pending` の間は自分の申請状況を確認できる。設定取得、同期、イベント受信、接続要求、候補探索はできない。配布担当に `request_id` を伝える。申請の `fingerprint` は別の認証済み経路で所有者に直接伝える。

## 3. 内容を確認し、所有者が承認する

**配布担当**は受け取ったIDを `REQUEST_ID` に設定する。登録済みの配布用証明書を使い、取得した `application.json` を所有者へ渡す。

```sh
nagiori join-fetch --config publisher.json \
  --request-id "$REQUEST_ID" --out application.json
```

**所有者のオフライン端末**で申請の署名を再検証し、仮想IP、接続先、グループを指定して、実効権限の変化を確認する。複数のグループに参加させる場合は `--group` を繰り返す。

```sh
nagiori join-review --state owner --application application.json \
  --ip 10.250.0.6 --endpoint 192.0.2.6:51106 --group users
```

表示された `fingerprint` と申請端末から直接受け取った指紋を照合する。`DEVICE_FINGERPRINT` には端末から受け取った値を、`OWNER_REVIEW_DIGEST` にはレビューした内容の `digest` を設定する。割り当てを変更したら再度レビューする。

```sh
nagiori join-approve --state owner --application application.json \
  --ip 10.250.0.6 --endpoint 192.0.2.6:51106 --group users \
  --fingerprint "$DEVICE_FINGERPRINT" --digest "$OWNER_REVIEW_DIGEST" \
  --out manifest2.json --grant grant.json
```

CLIは前回署名済みの構成に対象端末を追加して世代を1つ進める。既存ルール、更新鍵、委任の終了時刻、鍵更新間隔、経路方針は維持する。グループ参加によってアクセス権が増える場合がある。所有者はマニフェストに加え、申請の指紋とIDをそのマニフェストに結び付けた登録許可にも署名する。招待、申請、登録許可にはそれぞれEd25519とML-DSA-87の両署名が必要。今後の手動署名に使う構成案も新しい端末を含む内容に更新しておく。

## 4. 更新・配布・有効化

**更新担当と配布担当**に署名済みの2ファイルを渡す。分離された更新用の状態と配布用の証明書をそれぞれ使う。

```sh
nagiori renew --state renew --manifest manifest2.json --ttl 3600 --out snapshot2.json
nagiori publish --state renew --config publisher.json --enrollment grant.json
```

配布担当のCLIは登録許可をローカル検証し、設定を配布してから証明書の有効化を要求する。HTTPでは2つの操作になる。Workerは配布中の有効なマニフェストと登録許可、端末鍵の一致を確認する。申請の承認と証明書の登録はD1の同一トランザクションで実行する。手動のSQL登録は不要。以降の配布で端末が削除された場合やVPN鍵が変わった場合は旧証明書を無効化する。廃止した端末IDや証明書の再利用は避ける。

**新しい端末**で承認後のスナップショットを新しいファイルに取得する。所有者と更新担当の署名、世代、リース、端末ID、手元のVPN鍵との一致を端末側で検証する。

```sh
nagiori join-status --state tablet --config tablet.json --snapshot initial.json
nagiori review --state tablet --snapshot initial.json
```

権限と署名済み経路方針を確認し、端末側のレビューで得た `digest` を `LOCAL_REVIEW_DIGEST` に設定する。招待登録では、ACLの追加許可が0件でも最初に明示的な承認が必要。`accept`、`sync`、`up` でこの手順を省略することはできない。

```sh
nagiori approve --state tablet --snapshot initial.json --digest "$LOCAL_REVIEW_DIGEST"
nagiori sync --state tablet --config tablet.json --snapshot current.json --once
```

既存端末でも権限拡大の有無を確認する。登録だけではVPN起動、TUNの再設定、観測サーバーの端末名簿の更新、中継チケットの発行は行わない。[直結](direct.ja.md)または[中継](relay.ja.md)の手順に従う。

## 拒否と復旧

- 申請がタイムアウトした場合は端末の状態を残し、先に `join-status` を実行する。受理済みなら申請IDと指紋を確認できる。申請が未到達で招待の有効期間内なら同じコマンドを再試行できる。
- 承認待ちは最大64件。申請の受理から24時間以内にWorkerでの承認まで完了する。拒否された招待も使用済みになる。配布担当が承認待ちの申請を拒否する場合は以下を使う。

```sh
nagiori join-reject --config publisher.json --request-id "$REQUEST_ID"
```

- 拒否や期限切れの後は、新しい招待と新しい状態ディレクトリで申請する。未登録で有効な証明書は引き続き使える。基準の設定世代が変わった場合は、以前の承認待ち申請を処理してから新たに申請する。
- 所有者が世代を確定した後にファイル出力だけ失敗した場合は、次の署名を行う前に同じ署名済み文書を復元できる。

```sh
nagiori export --state owner --out recovered.json --grant recovered-grant.json
```

- 設定配布だけ成功した場合は、申請状況を確認する。承認待ちの間は、同一の有効な世代と登録許可で再試行する。承認と拒否は先に確定した一方だけが有効。**申請の拒否だけでは、署名済みマニフェストは失効しない。** 誤った端末に署名済みなら、その端末を削除した新しい世代を署名・配布し、証明書も失効させる。旧リースの残り時間を考慮する。
- DB復元後は配布を隔離し、承認履歴、使用済み招待、失効情報を独立した記録と照合する。不確かなバックアップの申請をそのまま承認しない。未使用の招待が期限切れになるまで待ち、[同期の復旧手順](sync.ja.md)に従う。

## T11の検証

Linux、Node.js 24、Python 3、OpenSSLを用意し、ソースのルートで実行する。一時認証局、実際のループバックTLS接続、Workerの処理、メモリ上のSQLiteを使う。Cloudflareへのデプロイは不要。

```sh
cargo build --locked --features vendored-openssl
(cd control && npm ci --ignore-scripts && npm test)
cargo test --workspace --locked --features vendored-openssl
python3 -B -u tests/enrollment.py target/debug/nagiori
```

合格条件は、同時申請の成功が1件だけ、承認と拒否の競合も片方だけが成功、改変した署名や指紋を拒否、承認前の設定取得を拒否、署名済み文書をバイト単位で復元、端末側の明示承認後に同期成功、拒否後の新規申請、端末鍵の変更・削除時の証明書無効化。試験名、終了コード、機密情報を除いたPASS行を保存する。一時DB、招待トークン、秘密鍵を含む状態は証跡に含めない。実CloudflareのmTLSとD1、Windows・macOSの証明書運用、バックアップからの復旧試験は未実施。
