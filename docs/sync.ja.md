# v3 の設定同期と接続要求

[English](sync.md) · **日本語**

NAT配下の受信端末が管理APIへ接続し、署名済み設定と自分宛ての接続要求を取得する。管理APIから端末に着信するポートは不要。例えば外出先の `admin` から自宅の `server` に、TCP 22番を使いたいという要求を届けられる。

**接続要求は通知まで。** 受信した端末は署名とACLを検証し、許可済みの要求を表示する。SSHを起動したり、ポートを開放したり、VPNの許可を追加したりしない。実際の通信には既存の[固定接続](auto.ja.md)か[中継モード](relay.ja.md)を使う。接続候補の交換や、この通知を契機にしたUDPのNAT越えは今後の課題。

| 運用方法 | サーバー側 | 端末の `notifications` | 動作 |
|---|---|---|---|
| 定期取得のみ（既定） | Workers ＋ D1 | `poll` | 既定で60秒ごとに確認。Durable Objects は不要 |
| 即時通知を併用 | 上記 ＋ Durable Objects | `websocket` | 休止可能なWebSocketで更新を通知。定期取得も継続 |

WebSocketで送るのは `sync` という文字列だけ。切断中も定期取得を続け、再接続時にも確認する。設定と要求は相互TLSのHTTPSで取得する。VPNの通信内容や署名用の秘密鍵はWorkerに渡さない。**CloudflareとD1の管理者には、構成、ACL、端末の公開鍵、接続要求の宛先やポートなどが見える。** 隔離した検証環境とテストデータを使う。

## まずローカルで試す

ソースのルートで実行する。[ビルド環境](../README.ja.md)に加えてNode.js 24、Python 3、OpenSSLのコマンドを使う。Cloudflareアカウントは不要。

```bash
cargo build --locked
node control/test/worker.test.js
python3 -B tests/notification_sync.py target/debug/nagiori
```

1つ目の試験はWorkerの認証、配布制御、通知先、期限処理をインメモリのSQLiteで確認する。2つ目は一時的な証明書とループバックのテストサーバーを使い、実際のCLIで相互TLS、通知、再接続、ポーリングへの復帰、署名の改変、巻き戻し、権限拡大を試す。

LinuxでPython 3.12以降と[ネットワーク名前空間の試験環境](auto.ja.md)があれば、VPNを起動したままの反映と停止も確認できる。一般ユーザーで実行する。

```bash
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/notification_vpn.py target/debug/nagiori
```

3台のうち1台だけが管理API経由で同期する。新世代でTCP 22番の許可を取り消し、443番は利用できること、APIの403で該当端末だけが停止し、TUNと経路が元に戻ることを確認する。

## Cloudflare側を用意する

1つのネットワークごとにWorker、専用ホスト名、D1データベースを分ける。既存のv3ネットワークへの初回登録と信頼する公開鍵の照合は[手動の登録手順](auto.ja.md)に従う。自動登録や複数組織の一括管理は含まない。

1. リポジトリの `control/` を用意する。バイナリ配布物には含まれないので、[リリース](https://github.com/penguin425/nagiori/releases)の同じタグのソースを使う。以降の設定例では `NETWORK_ID` が `lab` のネットワークを使う。定期取得は `wrangler.toml`、WebSocket併用は `wrangler.ws.toml` を選ぶ。両ファイルは同じWorker名を使うため、使う方だけ配備する。
2. 専用ホスト名で [Cloudflareのクライアント証明書検証](https://developers.cloudflare.com/ssl/client-certificates/) を有効にし、TLS 1.3を使える状態にする。更新者と各端末に異なるmTLS用証明書・秘密鍵を用意する。VPNの署名鍵と共用しない。Workerは `request.cf.tlsClientAuth` の提示・検証・失効状態と証明書のSHA-256指紋を使う。利用者が送信した識別ヘッダーでは認証できない。
3. Git管理外の作業用コピーでD1を作成する。Wrangler 4.173.1でローカル試験を行った。以下の `--remote` と `deploy` は実際のCloudflare環境を変更する。

```bash
cd control
cfg=wrangler.toml              # 即時通知を使う場合は wrangler.ws.toml
npx wrangler@4.173.1 d1 create nagiori-control --config "$cfg"
```

出力のデータベースIDで選んだファイルの `database_id` を置き換え、`NETWORK_ID` を署名済み文書と一致させる。ファイルの先頭、`[vars]` より前に専用ホスト名のルートを追加する。既定では `workers.dev` とプレビューURLを無効にしている。

```toml
routes = [{ pattern = "control.example.com", custom_domain = true }]
```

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

配備後は未登録証明書での拒否、登録した更新者による配布、端末からの取得、失効後の拒否を確認する。ホスト名上の認証画面への転送やAPIレスポンスの加工は無効にする。**`wrangler.local.toml` と `test/local.js` は認証を代替するローカル試験専用。外部公開しない。**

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
| 初回または設定変更 | `GET /v1/snapshot` で文書全体を取得。端末で署名・ネットワーク・世代・期限を検証してから通知を処理する。Workerは構造と整合性を検査し、署名の検証は端末が担う |
| 権限の拡大 | 最高世代と確認用文書を保存して停止。影響を受ける両端で[差分確認と承認](auto.ja.md)を行って再起動する。許可の取り消しだけなら承認不要 |
| APIの401・403 | 設定や同期の取得を拒否された時点で同期プロセスを停止。同期付きVPNも停止する。WebSocketだけが使えないときはHTTPSを継続する |
| 通信障害・不正な応答 | 初回取得に失敗した場合は起動しない。稼働中は再試行の間隔を延ばす。既存VPNが動作できるのは署名済み設定・期限証明・通信鍵が有効な間だけ |
| 端末紛失 | D1の `clients` で該当する全証明書を `active=0` にし、証明書を失効させ、端末を除く新世代を署名・配布する。各端末の反映と切断を確認する。オフライン端末への即時失効は保証できない |

要求は `POST /v1/requests` で登録する。送受信双方でACLを照合し、v3の端末認証鍵で用途を分けてEd25519とML-DSA-87の両署名を検証する。ネットワーク、設定世代とハッシュ、送受信端末、プロトコル、ポート、乱数ID、発行・失効時刻を署名に含める。期限は最長180秒で、発行側の期限証明を超えない。失効・重複・改変した要求を無視し、受信履歴は状態ディレクトリの `notifications.dat` に保存する。

宛先ごとに同時16件まで。満杯時は429を返す。期限切れは取得対象から直ちに除外し、新規登録時と毎時の処理で削除する。端末がオフラインの間に満了した要求や、記録直後の異常終了で表示できなかった要求は再配信されない。

## 費用を見積もる

60秒間隔で16台なら、遅延を無視した定期照会は1日約23,040回。304も1回に数える。初回取得、設定の変更、通知、再試行、WebSocketの再接続は別途発生する。D1の読取行数は要求数と一致しない。定期照会ではDBへの書き込みを行わない。実際の[Workers](https://developers.cloudflare.com/workers/platform/pricing/)、[D1](https://developers.cloudflare.com/d1/platform/pricing/)、[Durable Objects](https://developers.cloudflare.com/durable-objects/platform/pricing/)の利用量を監視し、必要に応じてホスト名側でもレート制限を設定する。
