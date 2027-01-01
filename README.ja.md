# nagiori

[English](README.md) · **日本語**

nagiori は、端末同士を WireGuard でつなぐセルフホスト型のメッシュVPNです。v3 では量子耐性のある方式を組み合わせて通信鍵を自動更新します。中継モードでは NAT 配下の端末間で直接接続を試し、到達できない場合は自分で運用するサーバーが暗号化済みの通信を中継します。

**[v0.5.0-rc.2](https://github.com/penguin425/nagiori/releases/tag/v0.5.0-rc.2)** では、NAT 診断結果の匿名化、D1 復旧試験、各 OS での起動前検査を追加しました。[ローカルで管理画面を試す](#ローカルで管理画面を試す)手順と[変更履歴（英語）](CHANGELOG.md)を参照してください。

**開発中の v0.5.0-rc.3** では、[接続中の端末の API 利用停止](docs/edge-check.ja.md)、[二重 NAT と直接鍵更新](docs/direct.ja.md)、[実トンネルの終了処理](docs/platform-check.ja.md)を検証できます。これらの試験には開発版のソースを使います。下のデモ手順は公開済みの rc.2 用です。

[基本設計書](docs/nagiori-design.ja.md) · [設計書PDF](docs/nagiori-design.ja.pdf) · [管理画面](docs/console.ja.md) · [検証結果](docs/verification.ja.md)

[ダウンロード](https://github.com/penguin425/nagiori/releases) · [リリース手順とSHA-256の確認](docs/release.ja.md) · [脆弱性の非公開報告](SECURITY.ja.md)

**隔離環境向けの検証版です。** 自動鍵交換と追加認証を組み合わせた手順は第三者監査を受けていません。実際の業務ネットワークや機密データには使用しないでください。

**同期サービスを v0.4.1 から更新する場合**　[移行手順](docs/sync.ja.md#更新と復旧)に従い、Worker を切り替える前に各 D1 データベースにリリース候補版のスキーマを適用します。所有者鍵、世代の下限、失効情報を独立した記録と照合し、検証済み設定を再配布してから端末を再接続してください。

## メッシュVPNの比較

nagiori の v3 では、管理者が署名した設定でも、**新たな通信を許可するには、影響を受ける端末での承認が必要です**。たとえば、グループ変更で SSH 接続が新たに許可される場合、送信元と接続先で差分を確認できます。許可の取り消しは追加承認なしで反映されます。

| 比較項目 | [nagiori 0.5.0-rc.2・v3](docs/auto.ja.md) | [Tailscale](https://github.com/tailscale/tailscale) | [NetBird](https://github.com/netbirdio/netbird#key-features) |
|---|---|---|---|
| 管理と設定配布 | 初期構築後は[ワンタイム招待](docs/enrollment.ja.md)で端末を追加可能。[署名済み設定の同期](docs/sync.ja.md)または手動配布 | 公式サービスが各端末に配布 | クラウドまたは自前の管理サーバーが配布 |
| アクセス制御 | 最初に一致した許可・拒否を適用。権限拡大は端末でも承認 | [Grants・ACL](https://tailscale.com/docs/features/access-control/grants/grants-explained) で許可を定義し、該当する許可を合算 | グループ間の通信をポリシーで管理 |
| 直結できない場合 | [自前の中継](docs/relay.ja.md)には TCP と UDP が必要。暗号化済みデータは[端末中継](docs/paths.ja.md#端末中継)も選択可能 | [Peer Relay または DERP](https://tailscale.com/docs/reference/connection-types) で中継 | [Relay Service](https://github.com/netbirdio/netbird#a-bit-on-netbird-internals) で中継 |
| 量子耐性鍵交換 | P-384 ＋ ML-KEM-1024 が必須 | [両端が v1.106 以降](https://tailscale.com/docs/concepts/post-quantum-cryptography)で X25519 ＋ ML-KEM-768 を自動使用 | [実験機能](https://github.com/netbirdio/netbird/blob/e13290061ce1989f1ef418c4ea95a09c6f8d89b0/client/cmd/pqkem.go#L16-L23)で X25519 ＋ ML-KEM-1024 を選択可能 |
| 相手が量子耐性鍵交換に未対応 | 接続を拒否 | 標準の WireGuard で接続 | 従来方式で接続。厳格モードでは拒否 |
| 主な対応 OS | Linux で通信を検証。[Windows x64・macOS 13 以降](docs/desktop.ja.md)はビルドのみ | Linux、Windows、macOS、iOS、Android | Linux、Windows、macOS、iOS、Android |

Tailscale と NetBird の欄は2026年12月16日時点の公開資料と実装に基づきます。nagiori の比較対象は **`--pq auto` を指定した v3** です。省略時は v1 で、量子耐性鍵交換と権限拡大時の端末承認は無効です。

[TailRemote](https://github.com/LewisOrton/tailremote/blob/main/docs/i18n/README.ja.md) は、既存の LAN や VPN を通じてブラウザーから別の端末を操作するリモートデスクトップです。

## 中継サーバーが必要な場面

登録済みの v3 端末が外向きの HTTPS 接続で[署名済み設定と接続要求を取得](docs/sync.ja.md)できます。接続要求は相手への通知に限られます。[中継モード](docs/relay.ja.md)では、NAT 配下の端末同士が暗号化したデータを UDP で直接送受信できても、初回の鍵交換とその後の鍵更新には毎回 TCP 中継が必要です。

リリース候補版では、署名済みの経路方針が `direct-only` の場合、明示的に選んだ1組の端末で[直接鍵交換（G09）](docs/direct.ja.md)を試せます。直結可能なIPv4 NAT配下で自前の観測サーバーを使って相手を見つけ、同じUDPソケットで端末間の鍵交換・更新とWireGuard通信を行います。接続確立後は観測サーバーを停止できます。NATの割り当てが変わったら再起動が必要です。

基本設計書 Rev. 0.5 では、[管理と設定配布（G01〜G06）](docs/nagiori-design.ja.md#gap-list)と[接続と中継（G07〜G12）](docs/nagiori-design.ja.md#connection-gaps)の残課題を整理しました。第28〜32章に次期設計案を示し、[受入試験（T11〜T20）](docs/nagiori-design.ja.md#acceptance-tests)に中継なしでの直結と鍵更新を含めています。

## ローカルで管理画面を試す

Linux または macOS で[開発ツール](docs/development.ja.md)とソース一式を用意します。リリース候補版のソースを取得済みなら、そのルートで `make dev` だけを実行します。

```sh
git clone --branch v0.5.0-rc.2 --depth 1 https://github.com/penguin425/nagiori.git
cd nagiori
make dev
```

`nagiori dev ready` と表示されたら、同じ端末のブラウザーで **Administrator** の URL 全体を開きます。`demo/lab` に登録済みの端末が3台と、承認待ちの `tablet` が表示されます。[Owner と Publisher の画面で承認と配布](docs/development.ja.md#承認待ちの-tablet-を追加する)を試せます。URL には認証情報が含まれるため、共有しないでください。

Miniflare と一時的な mTLS 証明書で、Worker、D1、WebSocket 通知をローカルで起動します。Cloudflare アカウントや独自ドメインは不要です。VPN トンネルを開かずに管理と設定同期を試せます。Ctrl+C で終了すると一時環境が削除され、次回は初期状態で起動します。

## Linuxでソースから始める

[Linux 向けリリース候補版](https://github.com/penguin425/nagiori/releases/tag/v0.5.0-rc.2)のアーカイブを展開するか、上で取得したソースからビルドする。以下の例は `nagiori` ディレクトリで実行する。

Rust stable、Cargo、Cツールチェーン、pkg-config、OpenSSL 3.5以降の開発用ヘッダーを用意する。以下の手順でビルドした場合、実行時にOpenSSL 3.5以降の `libssl.so.3` と `libcrypto.so.3` が必要になる。GitHub Releases の配布版と同様に OpenSSL を組み込む場合は、Perl と make を用意し、`cargo build` に `--features vendored-openssl` を追加する。

```sh
cargo build --release --locked
install -Dm755 target/release/nagiori bin/nagiori
bin/nagiori --version
```

旧版のコマンド名 `mesh` を `nagiori` に変更した。既存の状態ディレクトリ、鍵、署名済み設定はそのまま使える。既定の仮想インターフェース名は互換性のため `mesh0` を維持する。

## 端末の接続と経路の選択

| 目的 | 実装と手順 |
|---|---|
| 中継なしで直結の可否を確認する | [`observer` と `nat-check`](docs/traversal.ja.md)で、直結可能なIPv4 NAT配下の端末間の双方向UDP疎通を確認する。G08の仮確認のみでVPNは開始しない。 |
| 中継なしで1組の端末をつなぐ | 所有者が経路方針を `direct-only` にして設定に署名し、両端末で実験機能の [`up --nat-peer`](docs/direct.ja.md)を指定する。経路の自動移行や中継への切替は行わない。 |
| 中継を使ってNAT配下の端末をつなぐ | [中継の準備とLinux試験](docs/relay.ja.md)を参照。v3の2〜16台、IPv4、MTU 1280以下。外向きのTCPとUDPが必要 |
| 直結が途切れたときに通信を続ける | 直結を2秒ごとに確認し、最後の応答から6秒で中継へ戻す。直接探索を止めるには `--relay-only` を指定 |
| 参加端末に転送を任せる | [端末中継](docs/paths.ja.md#端末中継)では、所有者が署名済み設定で指定した1台が起動時に同意した場合に限り、上限付きで暗号化済みデータを転送する。鍵交換と予備経路には専用中継を使う。 |
| 署名済み設定から権限変更を調べる | [管理画面](docs/console.ja.md)で構成・鍵の指紋を確認し、ルール変更後の許可・拒否の差分を確認して草案を保存 |
| 別のOSで接続を試す | [WindowsはWintun、macOSはutun](docs/desktop.ja.md)を使用。Windowsの署名済みDLLは別途用意する |

[経路診断](docs/paths.ja.md#端末での経路診断)では `up --path-stats` で直結RTTや経路別の送受信サイズを記録し、`path-mtu --outer-mtu 1400` で必要なMTUを計算する。中継を使うv3の両端末に `--compare-paths` を指定すると、直結と中継経由の端末間RTTを比較し、実際の経路を変えずに候補を記録する。

[署名済み経路方針](docs/paths.ja.md#署名済み経路方針)を導入する前に、Worker、クライアント、更新ツールを更新する。旧版のクライアントは新しい項目を含む設定を拒否する。auto構成で所有者が `--path-policy adaptive --relay IP:PORT` を付けて署名すると、直結が有効な間も、品質が良い中継へ送信側ごとに切り替えられる。端末で `--compare-paths` を指定すると直結優先のまま候補だけを記録する。従来の設定の動作は変わらない。

LinuxのMSP1構成では両端末に `--discover-mtu` を指定して実験機能の[経路MTUの自動探索](docs/paths.ja.md#経路mtuの自動探索)を有効にできる。直結と中継で相手に届いたサイズを方向別に記録する。署名済みの `adaptive` では、設定したサイズが届く経路を優先できる。

実験機能の[適応型FEC](docs/paths.ja.md#適応型fec)を試すには、MSP1の両端末に `--adaptive-fec` を指定する。直結と専用中継でグループごとに暗号化済みパケット1個の欠損を復元できる。損失時は追加通信が発生する。既定では無効。

Linuxでは次のコマンドで管理画面を試せる。表示されたURLは認証情報を含むため、自分の端末だけで開く。試験後はCtrl+Cで終了する。中継の起動やTUNの準備は不要。

```sh
lab="$(mktemp -d)/lab"
bin/nagiori demo --dir "$lab" --pq auto --relay 192.0.2.1:52200
bin/nagiori console --state "$lab/admin" --snapshot "$lab/snapshot.json"
```

![ローカル管理画面](docs/console.png)

リリース候補版の管理画面は英語表示。

## 端末ごとの承認を試す

`nagiori` ディレクトリで実行する。Python 3とビルド済みのCLIだけを使う。TUN、外部アカウント、ネットワーク接続、管理権限は不要。実行後にデモ用の鍵と構成を削除する。

```bash
python3 -B tests/approval_demo.py bin/nagiori
```

デモでは3台分の鍵と署名済みの設定を作成し、グループ変更によるTCP 22番の許可、両端での拒否、個別承認、権限の取り消しを順番に確認する。実際に通信する場合は次の試験を使う。

| 登録時の選択 | 鍵と設定署名 | 端末での権限拡大の承認 |
|---|---|---|
| [v3 `--pq auto`](docs/auto.ja.md) | 端末ごとにEd25519とML-DSA-87で相互認証。P-384とML-KEM-1024でペア鍵を自動更新。設定も両方式で署名 | 初回受理が基準。以後は新しい通信許可に限り必要 |
| [v2 `--pq required`](docs/post-quantum.ja.md) | ML-KEM-768の手動配布。Ed25519とML-DSA-65で設定に署名 | なし |
| v1 `--pq disabled`（省略時） | 従来のWireGuardとEd25519 | なし |

v3の `auto` は通信鍵の自動更新を意味する。非対応の相手に旧方式で接続する動作はない。移行には別の状態ディレクトリでの新規登録が必要。v1・v2は引き続き手動で配布する。v3の初期メンバーは[手動で登録](docs/auto.ja.md)する。

[ワンタイム招待（G01）](docs/enrollment.ja.md)で既存のv3ネットワークに端末を追加できる。専用のmTLSクライアント証明書と秘密鍵を事前に用意し、証明書は配布サーバーに未登録のままにする。新しい端末は `join` でVPN用の鍵を作成して申請する。所有者が申請の指紋を照合してオフラインで新世代に署名し、新しい端末でも初回の権限を確認・承認してから接続する。

[ローカル管理画面（G03）](docs/management.ja.md)では、所有者がオフラインで招待を発行し、申請を確認して端末の追加・削除に署名できる。配布者は別のセッションで申請の拒否、署名済み変更の配布、端末のAPIアクセス停止を行う。新たに通信を許可するには、引き続き対象端末ごとの承認が必要。

[組織管理（G04）](docs/organizations.ja.md)では、専用のホスト名、D1データベース、クライアント証明書の発行元、所有者鍵をネットワークごとに用意し、Workerを共用できる。閲覧や運用の担当者には署名鍵を渡す必要がない。ネットワークごとに、配布者を含む管理担当者全員に多要素認証（MFA）を必須にできる。外部の認証基盤がクライアント証明書に紐づくトークンを発行する。

[配布状況の確認と復旧（G05）](docs/sync.ja.md#更新と復旧)では、各端末がどの設定を受理したかを任意で報告できる。[ネットワーク単位での隔離、D1の書き出し結果の照合、失効後の巻き戻し防止](docs/recovery.ja.md)にも対応する。**単一ネットワークの既存環境も、Workerの更新前にD1スキーマを再適用する。**

リリース候補版の配布物は導入前に[署名付き来歴証明を検証](docs/release-verification.ja.md)し、隔離した試験環境で[インターフェースと経路の復元](docs/platform-check.ja.md)を確認できる。v0.4.1の配布物は署名対応前のもの。

### NAT配下で設定と接続要求を受け取る

登録済みのv3端末から、Cloudflare Workers と D1 で運用する管理APIに相互TLSで接続できる。既定は定期取得で、Durable Objects は不要。WebSocketの即時通知を追加しても、切断中は定期取得が続く。接続要求は署名と両端のACLを確認して表示する。要求を受けただけでポートを開けたり、権限を追加したりすることはない。

[設定と試験の手順](docs/sync.ja.md)では、VPNを起動せずに試せる `sync` と、起動中に更新を反映する `up --sync-config` を紹介する。VPNのデータ経路には固定接続、[中継モード](docs/relay.ja.md)、または実験機能の[1組の端末での直結](docs/direct.ja.md)を使う。

## 3台での実通信試験

Linux x86-64での検証手順。配布版には `bin/nagiori` を同梱。ソースからビルドした場合は上記の手順で `bin/nagiori` に配置する。

必要なものは Python 3.12以上、iproute2、util-linux（unshare、setpriv）、/dev/net/tun、非特権ユーザー名前空間とネットワーク名前空間を利用できるLinux。通常ユーザーで実行する。

```bash
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/netns.py --auto --outage bin/nagiori
```

この試験は鍵の更新間隔を5秒に短縮し、TCP接続を維持したまま全ペアで更新する。次に1組だけ鍵交換用TCPを遮断し、その組が鍵の期限切れで停止し、解除後に自動で再接続することを確認する。遮断中も他のペアは動作する。

別の試験では、署名済みの許可拡大を受け取った2台のエンジンが停止する。両端の承認を模擬して再起動し、TCP 22番の疎通を確認する。

```bash
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/netns.py --guard bin/nagiori
```

v2を再試験する場合は `--auto --outage` を `--pq` に変更し、v1はオプションを外す。下表は権限の取り消しを含む通常の試験を示す。

試験用に新しいネットワーク名前空間、仮想ブリッジ、veth、非永続TUNを作成する。3つの通信エンジンは管理権限を落とした状態で起動する。実際のTCP・UDPソケットを使ってデータを照合する。22番と443番はテスト用のTCPリスナーで、SSHやHTTPSの認証処理は行わない。

| 送信元 | 宛先 | 初期状態 | 設定の変更後 |
|---|---|---|---|
| admin | server TCP 22 | 許可 | 第2世代で既存接続・新規接続とも遮断 |
| laptop | server TCP 22 | 拒否 | 拒否のまま |
| laptop | server TCP 443 | 許可 | 第2世代でも再接続可能 |
| server | laptop TCP 443 | 拒否 | 逆向きの新規接続は未許可 |
| laptop | server UDP 5300 | v3は許可、v1・v2は拒否 | 全方式で許可。戻り通信を検査 |

最後の世代は試験のため有効期間をv3で15秒、v1・v2で8秒に設定している。期限切れによる停止は正常な動作。最後に `PASS   all TUN interfaces removed, original IPv4 routes restored` が表示され、試験全体が終了コード0で完了することを確認する。

環境がユーザー名前空間を禁止している場合でも、次の鍵生成、署名検証、ACL評価、RustテストはTUNなしで利用できる。

## OS設定を変更せずポリシーを試す

```bash
lab="$(mktemp -d)/lab"
bin/nagiori demo --pq auto --dir "$lab"
bin/nagiori status --state "$lab/admin"
bin/nagiori eval --config "$lab/network.json" --from admin --to server --port 22
bin/nagiori eval --config "$lab/network.json" --from laptop --to server --port 443
bin/nagiori eval --config "$lab/network.json" --from laptop --to server --port 22
```

最後の行は意図的に拒否され、終了コード1を返す。`eval` は指定した草案を評価する。署名の受理と有効化には使わない。 `demo` は毎回別の鍵を生成し、3端末と所有者・更新者の秘密鍵を同じ一時領域に作る。ディレクトリは使い捨てとし、共有しない。デモ終了後も手動作成した領域は残る。

次の操作はLinuxの経路とインターフェースを読み取り、競合がなければ変更計画のJSONを出力する。非標準のポリシールーティングやVRF、重複する経路、既知のMTU超過、Netlinkを読めない環境では中止する。

```bash
bin/nagiori up --dry-run --state "$lab/admin" --snapshot "$lab/snapshot.json"
```

## ビルドと再試験

Rustの新しいstable、Cargo、Cツールチェーン、pkg-config、OpenSSL 3.5以降の開発用ヘッダー（Debianではlibssl-dev）が必要。検証時は rustc 1.100.1、Debian 13、x86-64 を使用した。初回のCargo依存取得にはネットワーク接続が必要。

```bash
cargo build --release --locked
cargo test --workspace --locked
cargo test --locked --bin nagiori -- --ignored
python3 -B tests/console.py target/release/nagiori
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py target/release/nagiori
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py target/release/nagiori --relay-only
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
python3 -B tests/approval_demo.py target/release/nagiori
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/netns.py --guard target/release/nagiori
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/netns.py --auto --outage target/release/nagiori
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/netns.py --pq target/release/nagiori
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/netns.py target/release/nagiori
```

互換モードに限り、外部のwireguard-goを利用する任意の相互接続試験もある。テスト用の使い捨て端末で実行する。独立したマウント名前空間を作ってから、その中だけで制御ソケット用の一時的な /run を用意する。WireGuard側でのMTU設定のため、wireguard-goプロセスに限り試験用名前空間のNET_ADMINを保持する。

```bash
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/interop.py "$(command -v wireguard-go)" target/release/nagiori
```

## 互換モードで個別の鍵を作る

以下はv1専用。v3では [自動鍵交換と端末承認の手順](docs/auto.ja.md)、v2では [量子耐性モードの手順](docs/post-quantum.ja.md) に従う。

v1は署名済みファイルを手動で配布する。下の例で同じ変数名を用いた公開鍵は、各実行場所に別経路で照合した値を渡す。各 `--state` の親は信頼できるローカルディレクトリとし、新規作成時の状態ディレクトリは存在しないこと。初期化で表示する値は32バイトの公開鍵を16進表記したもの。

1. 所有者はオフラインの端末で初期化する。

   ```bash
   owner_pub=$(bin/nagiori init --state owner --role owner --network office)
   ```

2. 独立した更新端末と各参加端末で所有者の公開鍵を固定する。端末IDは admin、laptop、server など端末ごとに変える。

   ```bash
   renew_pub=$(bin/nagiori init --state renew --role renew --network office --owner-key "$owner_pub")
   bin/nagiori init --state admin --role node --network office --owner-key "$owner_pub" --node admin
   ```

3. 所有者は [設定例](crates/policy/examples/network.json) を network.json にコピーする。全端末の public_key を各端末で照合した値に置き換え、外側の endpoint、仮想IP、グループ、ACLを確認する。例の鍵はテスト用のため、そのままの署名を拒否する。設定の詳細は [運用と制約](docs/operations.ja.md) を参照。

   ```bash
   bin/nagiori sign --state owner --config network.json --generation 1 \
     --renew-key "$renew_pub" --out manifest.json
   ```

4. 更新者は受け取った manifest.json の署名を検証し、期限証明を添えて配布する。更新者はネットワークID・所有者署名・最高世代を確認し、受理済みの世代より古い構成には発行しない。

   ```bash
   bin/nagiori renew --state renew --manifest manifest.json --out snapshot.json
   ```

5. 各端末は snapshot.json を検証して保存する。自端末が除外された正規の新世代も、古い許可に戻らないよう記録する。

   ```bash
   bin/nagiori accept --state admin --snapshot snapshot.json
   bin/nagiori up --dry-run --state admin --snapshot snapshot.json
   ```

Linuxの `nagiori up` は、検証用ランチャーが用意したTUNを標準入出力で受け取り、フォアグラウンドで動く。手動で起動する場合は [隔離環境のTUNランチャー](crates/net/README.ja.md) を参照。終了はSIGTERMまたはCtrl+C。通常のホストで自動的にネットワークを設定する常駐サービスは含まない。

## 実装の範囲

- 基本設計書 第22〜25章の実装は [中継](src/relay.rs)、[経路選択](src/relay/path.rs)、[管理画面](src/console.rs)、[デスクトップ接続](src/desktop.rs) を参照。
- 第19〜21章の実装は [TLSの相互認証](src/auto/tls.rs)、[鍵の更新と期限管理](src/auto/rotate.rs)、[アクセス差分](crates/policy/src/impact.rs)、[端末の承認](src/review.rs) を参照。
- [検証結果と基本設計書への対応](docs/verification.ja.md)
- [信頼の前提、期限、失効、運用上の制約](docs/operations.ja.md)
- [ペア鍵の生成と照合](src/pq.rs) と [ML-DSAの署名処理](crates/trust/src/pq.rs) は基本設計書の第16〜18章に対応する。
- 署名と鍵管理は [nagiori-trust](crates/trust/src/lib.rs) と [ローカル状態](src/store.rs)、通信は [nagiori-wire](crates/wire/src/lib.rs) と [イベントループ](src/runtime.rs) が担当する。
- [nagiori-policy](crates/policy/src/lib.rs) が新規フローのACLを評価し、[nagiori-packet](crates/packet/src/lib.rs) が両方向のフローを管理する。[nagiori-net](crates/net/src/lib.rs) はOS側を検査する。

クライアント証明書の自動発行、接続要求による自動経路確立、標準STUN・TURNとの相互運用、UDPを使えない環境でのHTTPS中継、DNS統合、IPv6、Linux以外での経路MTU探索は未実装。本番環境での組織分離の検証、外部監査、性能測定も未実施。

## ライセンス

[MIT License](LICENSE) © 2026 nagiori。依存ライブラリにはそれぞれのライセンスが適用される。
