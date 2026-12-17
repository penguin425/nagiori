# v3 の設定同期と接続要求

[English](sync.md) · **日本語**

**対象の版**　この手順は本ソースの Worker とクライアントを対象とする。v0.4.1 のリリース版には今回追加した検査は含まれない。既存環境では切り替え前に[更新と復旧](#更新と復旧)を確認する。

NAT配下の受信端末が管理APIへ接続し、署名済み設定と自分宛ての接続要求を取得する。管理APIから端末に着信するポートは不要。例えば外出先の `admin` から自宅の `server` に、TCP 22番を使いたいという要求を届けられる。

**接続要求は通知まで。** 受信した端末は署名とACLを検証し、許可済みの要求を表示する。SSHを起動したり、ポートを開放したり、VPNの許可を追加したりしない。実際の通信には既存の[固定接続](auto.ja.md)か[中継モード](relay.ja.md)を使う。接続候補の交換や、この通知を契機にしたUDPのNAT越えは今後の課題。

| 運用方法 | サーバー側 | 端末の `notifications` | 動作 |
|---|---|---|---|
| 定期取得のみ（既定） | Workers ＋ D1 | `poll` | 既定で60秒ごとに確認。Durable Objects は不要 |
| 即時通知を併用 | 上記 ＋ Durable Objects | `websocket` | 休止可能なWebSocketで更新を通知。定期取得も継続 |

WebSocketで送るのは `sync` という文字列だけ。切断中も定期取得を続け、再接続時にも確認する。設定と要求は相互TLSのHTTPSで取得する。VPNの通信内容や署名用の秘密鍵はWorkerに渡さない。**CloudflareとD1の管理者には、構成、ACL、端末の公開鍵、接続要求の宛先やポートなどが見える。** 隔離した検証環境とテストデータを使う。

## まずローカルで試す

クライアントと Worker には同じ版のソースを使う。バイナリ配布物に `control/` は含まれない。タグ付きの版では [GitHub Releases](https://github.com/penguin425/nagiori/releases) の **Source code** を入手する。

ソースのルートで実行する。[ビルド環境](../README.ja.md)に加えてNode.js 24、Python 3、OpenSSLのコマンドを使う。Cloudflareアカウントは不要。

```bash
cargo build --locked
(cd control && npm ci --ignore-scripts && npm test)
python3 -B tests/notification_sync.py target/debug/nagiori --worker
```

Node.js の試験はメモリ上の SQLite とローカルの試験データで認証、配布制御、通知キュー、セッションの期限を確認する。Python の試験は一時的な証明書とループバックのテストサーバーを使い、実際のCLIで相互TLS、通知、再接続、ポーリングへの復帰、署名の改変、巻き戻し、権限拡大を試す。`--worker` を付けると、Rust CLI が署名したマニフェスト、期限証明、接続要求を Worker の JavaScript で検証できることも確認する。

LinuxでPython 3.12以降と[ネットワーク名前空間の試験環境](auto.ja.md)があれば、VPNを起動したままの反映と停止も確認できる。一般ユーザーで実行する。

```bash
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/notification_vpn.py target/debug/nagiori
```

3台のうち1台だけが管理API経由で同期する。新世代でTCP 22番の許可を取り消し、443番は利用できること、APIの403で該当端末だけが停止し、TUNと経路が元に戻ることを確認する。

## Cloudflare側を用意する

D1 データベース1つにつき1ネットワークだけを扱う。Worker と専用ホスト名もネットワークごとに用意し、複数組織で共用しない。[手動の登録手順](auto.ja.md)で v3 ネットワークに参加し、所有者の両公開鍵を別経路で照合する。

1. Git 管理外に `control/` の作業用コピーを用意する。以降の設定例では `NETWORK_ID` が `lab` のネットワークを使う。定期取得は `wrangler.toml`、WebSocket併用は `wrangler.ws.toml` を選ぶ。両ファイルは同じWorker名を使うため、使う方だけ配備する。
2. 専用ホスト名で [Cloudflareのクライアント証明書検証](https://developers.cloudflare.com/ssl/client-certificates/) を有効にし、TLS 1.3を使える状態にする。更新者と各端末に異なるmTLS用証明書・秘密鍵を用意する。VPNの署名鍵と共用しない。Workerは `request.cf.tlsClientAuth` の提示・検証・失効状態と証明書のSHA-256指紋を使う。利用者が送信した識別ヘッダーでは認証できない。
3. Node.js 24 で付属のロックファイルに従って依存パッケージを導入する。新規配備時のみ D1 データベースを作成する。**データベースの作成、リモート SQL の実行、Worker の配備は実際の Cloudflare 環境を変更する。**

```bash
cd control
npm ci --ignore-scripts
cfg=wrangler.toml              # 即時通知を使う場合は wrangler.ws.toml
node tools/owner-pin.js /path/to/owner-public.json
# 新規配備時のみ
npx wrangler@4.173.1 d1 create nagiori-control --config "$cfg"
```

選んだファイルに `database_id` を設定する。専用ホスト名のルートは先頭のトップレベルに追加し、既存の `[vars]` を編集する。テンプレートの初期値（鍵は空、世代は0）のままでは要求を受け付けない。`workers.dev` とプレビュー URL は無効のままにする。

```toml
routes = [{ pattern = "control.example.com", custom_domain = true }]

[vars]
NETWORK_ID = "lab"
OWNER_KEYS = "<owner-pin.js の出力1行を貼り付ける>"
MIN_GENERATION = 1
```

- `NETWORK_ID` は署名済みマニフェストの値に合わせる。所有者鍵の固定には、別経路で照合した `nagiori init --role owner --pq auto` の公開情報だけを使う。D1 やダウンロードした設定から鍵を取得しない。
- `OWNER_KEYS` は引用符で囲んだ単一の文字列。ツールは Ed25519（32バイト）、ML-DSA-87（2,592バイト）の公開鍵をこの順でバイト列として連結し、パディング付き標準 Base64 で一度だけ符号化する。
- `MIN_GENERATION` は別経路で確認した最新世代を、引用符なしの整数（1〜9,007,199,254,740,991）で指定する。`1` は第1世代の場合のみ。最高世代、マニフェストのハッシュ、失効記録は D1 の外にも保管し、世代更新に合わせて下限を引き上げて再配備する。世代の下限だけでは同一世代内の巻き戻しを検出できない。

```bash
npx wrangler@4.173.1 d1 execute nagiori-control --config "$cfg" --remote --file schema.sql
openssl x509 -in admin.pem -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f'
```

各クライアントのリーフ証明書について上の指紋を求める。公開鍵だけのハッシュとは異なる。出力の64桁を下のプレースホルダーに入れ、D1のコンソールで登録する。`node_id` は署名済みネットワークの端末IDに一致させる。

```sql
INSERT INTO clients(fingerprint, role, node_id) VALUES
  ('<更新者の証明書指紋>', 'publisher', NULL),
  ('<adminの証明書指紋>', 'node', 'admin'),
  ('<serverの証明書指紋>', 'node', 'server');
```

```bash
npx wrangler@4.173.1 deploy --config "$cfg" --dry-run
npx wrangler@4.173.1 deploy --config "$cfg"
```

専用ホスト名では転送や API 応答の加工を無効にする。端末の起動前に登録済みの更新者が[最新のスナップショットを配布](#配布と受信)する。登録端末での取得と、未登録・失効済みの試験用証明書での拒否を確認する。

**`wrangler.local.toml` と `test/local.js` は認証を代替するローカル試験専用。配備や外部公開をしない。**

## 更新と復旧

1. 端末からサービスを隔離し、配布を止める。バックアップを復元する前に、所有者鍵、最高世代、マニフェストのハッシュ、最新の期限証明と失効情報を別経路で照合し、世代の下限を設定する。最新の状態を確定できない場合は停止を続ける。
2. 新しいソース、ロックファイル、上記の設定を用い、対象の D1 に `schema.sql` を再適用する。`clients` は維持され、`verified_snapshots` と `verified_notices` が作成される。全クライアントの役割、証明書指紋、失効状態を独立した記録と突き合わせる。旧 `snapshots`・`notices` の行を新テーブルにコピーしない。
3. 巻き戻し後、復元内容が確かでない場合は新規データベースを使う。スキーマを適用し、信頼できる記録からクライアント登録だけを復元する。検証済み設定と通知のテーブルは空のままにする。`MIN_GENERATION` を外部記録と突き合わせ、必要なら引き上げて再配備する。
4. 更新者だけに接続を許可し、照合済みの更新者の状態から再配布する。必要なら事前に期限証明を更新する。署名済み設定を外部記録と照合してから端末を再接続する。
5. 端末の状態を維持したまま更新し、再送防止の履歴ファイルを両方とも保護する。状態全体が巻き戻った場合や履歴が両方とも失われた場合は、端末の世代、承認、失効状態を別経路で確認する。古い要求が満了するよう、最後に受信した可能性のある時点から信頼できる時計で最低180秒間は端末を隔離する。待つだけでは設定の受理記録を復元できない。

## 配布と受信

端末ごとに、信頼できるローカルディレクトリに次の形式の設定を置く。例は `server.json`。`admin.json` と `publisher.json` には対応する証明書と秘密鍵を指定する。相対パスは設定ファイルのあるディレクトリが基準。

```json
{
  "origin": "https://control.example.com",
  "cert": "server-chain.pem",
  "key": "server.key",
  "ca": "server-ca-bundle.pem",
  "notifications": "poll",
  "interval_seconds": 60
}
```

- `origin` はHTTPSの接続先のみ。ユーザー情報、パス、クエリを含めない。リダイレクトには追従しない。
- `cert` は端末のリーフ証明書を先頭にしたPEMチェーン、`key` は非対話で読めるPEM秘密鍵。Unixでは本人所有・`0600`、Windowsでは本人だけが読めるローカルのファイルを使う。設定ファイルの書き換えも防止する。
- `ca` は**管理APIのサーバー証明書**を検証するCAのPEM束。指定するとOpenSSLの既定の信頼先を置き換える。省略時はOpenSSLの既定値を使う。配布バイナリではOSの証明書ストアを使えるとは限らないため明示を推奨する。
- 即時通知を使う端末は `notifications` を `websocket` に変更する。`interval_seconds` は5〜120秒。同期が集中しないように0〜10%未満の遅延を加える。証明書や設定の変更時にはプロセスを再起動する。

スナップショットの配布と接続要求の送信には Rust CLI を使う。Worker は一意に解釈できる UTF-8 の JSON を受け付け、CLI のコンパクト形式と整形済み形式の両方に対応する。重複フィールドや再出力で表記が変わる数値は拒否する。スナップショットの ETag は空白にも依存するため、元のバイト列を維持する。

以下は各ホストの作業ディレクトリで実行する。更新者は `renew` で作った最新の署名済み設定を配布する。`publish` は再署名も期限延長もしない。期限証明を更新するたびに実行する。

```bash
nagiori publish --state renew --config publisher.json
```

初回の `accept` を終えた `server` で、まず1回取得してから継続受信を試す。`--once` ではWebSocketを使わない。`--snapshot` は検証した文書で置き換える**出力先**なので、専用のJSONファイルを指定する。

```bash
nagiori sync --state server --config server.json --snapshot server-current.json --once
nagiori sync --state server --config server.json --snapshot server-current.json
```

`admin` から接続要求を送る。送信側は同じ状態で `sync` や `up` が稼働していても要求を送れる。

```bash
nagiori request --state admin --config admin.json --peer server --protocol tcp --port 22
```

許可済みの要求なら `server` の標準出力に1行のJSONが出る。`sender`、`recipient`、`protocol`、`port`、`id`、`expires` などが入る。受信側の処理が完了したという確認応答はない。受信後に自動的にコマンドを実行しない。

VPNにも設定を反映する場合は単独の `sync` を終了し、既存の `up` の引数に `--sync-config server.json` を追加する。Linuxでは従来どおり[TUNランチャー](../crates/net/README.ja.md)が必要。同じ状態を同時に更新するプロセスは1つに限る。

- 同期を有効にした `up` は起動時に有効な設定を取得してから通信を開始する。以降はAPIから取得した設定を反映し、ローカルの `--snapshot` への直接編集は監視しない。接続要求は標準エラーに出力する。ログには端末IDなどが含まれるため取り扱いに注意する。
- `up --dry-run` は従来どおりローカルの署名済みファイルを読み、ネットワーク接続や更新を行わない。`--sync-config` を指定しなければ従来のファイル配布を使える。

## 検証と障害時の扱い

| 状況 | 動作 |
|---|---|
| 設定変更なし | `GET /v1/sync` のETagは設定の版と自分宛ての要求を含む。認証・登録・所属確認後に304を返す。期限は延びない |
| 配布 | Worker は保存前に、固定した所有者鍵でマニフェストの Ed25519 と ML-DSA-87 の両署名を検証する。期限証明の両署名も、そのマニフェストに含まれる更新者鍵で検証する |
| 配備時の設定 | 所有者鍵や世代の下限に未設定・形式不備があると HTTP 503 の原因になる。`MIN_GENERATION` 未満の配布は HTTP 409 で拒否する。再試行前に外部記録と設定を照合する |
| 初回または設定変更 | `GET /v1/snapshot` で文書全体を取得。端末自身も署名・ネットワーク・世代・期限を検証してから通知を処理する |
| 権限の拡大 | 最高世代と確認用文書を保存して停止。影響を受ける両端で[差分確認と承認](auto.ja.md)を行って再起動する。許可の取り消しだけなら承認不要 |
| APIの401・403 | 設定や同期の取得を拒否された時点で同期プロセスを停止。同期付きVPNも停止する。WebSocketだけが使えないときはHTTPSを継続する |
| 通信障害・不正な応答 | 初回取得に失敗した場合は起動しない。稼働中は再試行の間隔を延ばす。既存VPNが動作できるのは署名済み設定・期限証明・通信鍵が有効な間だけ |
| 端末紛失 | D1の `clients` で該当する全証明書を `active=0` にし、証明書を失効させ、端末を除く新世代を署名・配布する。各端末の反映と切断を確認する。オフライン端末への即時失効は保証できない |

### WebSocket の有効期間

セッションの期限は証明書の満了時刻と WebSocket 接続開始から5分後の早い方。Cloudflare は新しい mTLS 接続時に失効状態を再確認する。Durable Object は `sync` の送信ごとに期限、証明書の有効な登録、端末の所属、期限証明を確認する。アイドル中の再確認は最長60秒間隔で予約するが、アラームの実行は遅れることがある。失効した証明書の指紋は D1 でも無効にする。切断時も定期取得を続けられる。

### 接続要求の検証

要求は `POST /v1/requests` で登録する。Worker はキューに入れる前に、署名済み設定の送信端末の `auth_key` で Ed25519 と ML-DSA-87 の両署名を検証する。受信端末も両署名を独立に検証する。Worker と送受信双方が署名済みの ACL を適用する。Worker はキューの枠を割り当てる前に、送受信端末、プロトコル、ポートに最初に一致する規則を適用する。一致する規則がない場合は拒否する。署名にはネットワーク、設定世代とハッシュ、送受信端末、プロトコル、ポート、乱数 ID、発行・満了時刻を含める。

要求の有効期間は最長180秒。送信側は自身の期限証明の範囲内で発行し、受信側も自身が受理した期限証明を超える要求を拒否する。期限切れ・重複・改変した要求を無視し、表示前に `notifications.dat` と `notifications-backup.dat` の両方に記録する。既存の1ファイルからの移行時を含め、残っている履歴の期限内の項目を統合する。状態全体の巻き戻しには別途復旧が必要。

保留中の要求は宛先ごとに16件、送受信端末の組ごとに4件、ネットワーク全体で送信端末ごとに16件まで。満杯時は HTTP 429 を返す。期限切れは取得対象から直ちに除外し、新規登録時と毎時の処理で削除する。端末がオフラインの間に満了した場合や、記録から表示までの間に異常終了した場合は要求を見逃すことがある。配信は保証しない。

## 費用を見積もる

60秒間隔で16台なら、遅延を無視した定期照会は1日約23,040回。304も1回に数える。初回取得、設定の変更、通知、再試行、WebSocketの再接続は別途発生する。D1の読取行数は要求数と一致しない。定期照会ではDBへの書き込みを行わない。

JavaScript での ML-DSA 検証に必要な CPU 時間を見積もり、配備前に実際の Workers プランで想定する文書サイズと要求数を使って測定する。WebSocket の再接続とアイドル中の検査も計上する。[Workers](https://developers.cloudflare.com/workers/platform/pricing/)、[D1](https://developers.cloudflare.com/d1/platform/pricing/)、[Durable Objects](https://developers.cloudflare.com/durable-objects/platform/pricing/) の利用量を監視し、必要に応じてホスト名側でもレート制限を設定する。
