# 管理サーバーをローカルで動かす

[English](development.md) · **日本語**

リポジトリのルートで次のコマンドを実行します。5つの管理画面、ローカルの Worker、D1、WebSocket 通知用の Durable Object を備えた使い切りの検証環境が起動します。

```sh
make dev
```

Linux または macOS で、POSIX シェル、Make、Python 3.11 以上、Node.js 24 と npm、OpenSSL 3 の CLI を使用します。特に macOS では、`openssl version` で OpenSSL 3 が選ばれていることを確認してください。

通常のビルドには安定版の Rust と Cargo、Perl、C コンパイラーも必要です。初回は依存関係の取得と nagiori や OpenSSL のビルドに数分かかる場合があります。Cargo がない場合は既存の `target/debug/nagiori` を探します。同じリビジョンからビルドした信頼できる実行ファイルを使う場合は、絶対パスを指定します。

```sh
NAGIORI_BIN=/absolute/path/to/nagiori make dev
```

起動時に npm の依存関係を `target/nagiori-dev` 以下にキャッシュし、一時環境用に Worker をバンドルします。Worker と各サービスの実行にはローカルの Miniflare を使います。Cloudflare のアカウント、ログイン、ドメインの取得、デプロイは不要です。一般ユーザーで実行でき、TUN インターフェースや VPN の経路は作成しません。

## 管理画面を開く

`nagiori dev ready` が表示されたら、ターミナルを開いたまま、同じコンピューターの信頼できるブラウザーで **Administrator** の URL 全体を開きます。組織 `demo` のネットワーク `lab` に端末が3台（`admin`、`laptop`、`server`）、承認待ちの申請が1件（`tablet`）表示されます。端末 `admin` と管理者は別々の認証情報を使います。

各 URL の `#` 以降は認証情報です。ターミナル出力の共有やポート転送は避けてください。画面を開くと URL から認証情報が消えます。更新には画面内の **Refresh** を使います。ブラウザーで再読み込みした場合は、元の URL 全体から開き直してください。管理セッションは起動から30分で期限切れになります。**Control API** は CLI や管理画面の接続先で、クライアント証明書が必要です。

| 管理画面 | 試せる操作 |
|---|---|
| Viewer（閲覧者） | 端末、適用報告、申請の概要を閲覧する。 |
| Operator（運用担当） | 申請をダウンロードまたは拒否し、端末の API 用認証情報を無効化する。 |
| Administrator（管理者） | 運用担当の操作に加え、チームの権限を管理し、監査ログを確認する。 |
| Owner（所有者） | 招待を発行し、権限を確認して、端末の追加や削除にオフラインで署名する。 |
| Publisher（配布担当） | 運用担当の操作に加え、チームと監査ログを確認し、署名済み変更を公開して承認済み証明書を有効化する。 |

端末の追加や削除に署名できるのは所有者だけで、公開できるのは配布担当だけです。**Disable API** を実行すると、対象端末の認証情報による以後の API 利用が停止します。VPN への参加も取り消すには[署名付きの失効手順](management.ja.md#紛失した端末を失効させる)を実施します。

## 署名付き接続要求を送る

**端末の追加や削除を行う前に**試してください。別のターミナルを開き、以下の値を起動中の環境に表示された **Binary** と **Lab** のパスで置き換えます。

```sh
export BINARY='/absolute/path/to/nagiori'
export LAB='/absolute/path/to/lab'
(
  cd "$LAB" || exit 1
  "$BINARY" request --state laptop --config laptop.json \
    --peer server --protocol tcp --port 443 &&
  "$BINARY" sync --state server --config server.json \
    --snapshot server-current.json --once
)
```

Worker が署名と ACL を検証し、要求をキューに登録します。`connection request submitted` に続いて、`server` が送信元 `laptop`、ポート `443` の JSON を1行出力することを確認します。この例では[要求の配信](sync.ja.md)を試します。`server:443` への接続や VPN 通信は発生しません。

## 承認待ちの tablet を追加する

起動時にワンタイム招待の発行と端末からの申請が済んでいます。**Publisher** と **Owner** の URL を別々のタブで開きます。

1. **Publisher** の **Pending applications** で `tablet` の **Download** を選びます。申請 JSON は安全な場所に保存してください。
2. **Owner** の **Review application** で申請 JSON を選び、仮想 IPv4 アドレスに `10.250.0.6`、接続先に `192.0.2.6:51106`、グループに `users` を入力します。これらはデモ用のアドレスです。
3. **Review permissions** で端末と許可される通信を確認します。起動時に表示された **Tablet fingerprint** の値を全文入力し、**Sign approval** を選びます。画面に表示されたマニフェストと承認ファイル（grant）のファイル名を控えます。
4. **Publisher** の **Publish change** で、**Lab** の下の `outbox` ディレクトリから両ファイルを選びます。**Review publication** で変更を確認し、**Publish** を選びます。
5. **Administrator** で **Refresh** を押します。世代が2に進み、`tablet` の API 用認証情報が有効になり、承認待ちが0件になることを確認します。公開後に端末側で承認する方法は[端末管理](management.ja.md#端末を追加する)を参照してください。

## 検証環境のセキュリティ

起動ごとに専用の CA を作成し、有効期間が1日の証明書を発行して CA の秘密鍵を削除します。ループバックの HTTPS サービスが TLS 1.3 でクライアント証明書を検証します。署名鍵も検証環境ごとに生成します。実ネットワークと鍵を共用せず、OS の信頼ストアにも CA を追加しないでください。

検証のため全役割を1台に集めています。本番では役割を分離し、別の認証済み経路で指紋を照合して、[組織ごとのセキュリティ設定](organizations.ja.md)を行います。Cloudflare のエッジでの動作、外部認証基盤の MFA、実際の VPN 接続はローカル試験の対象外です。

## 停止・初期化・自動テスト

起動したターミナルで Ctrl+C を押してブラウザーのタブを閉じます。通常終了時に鍵、出力先の `outbox`、ローカルサービスの状態を含む一時環境が削除されます。ブラウザーで一時環境の外に保存したファイルは残るため、別途削除してください。変更をやり直すときや有効期限が切れたときは、再度 `make dev` を実行すると、新しい認証情報と初期データで起動できます。

別の検証環境の起動から試験、停止までを自動で行うには、リポジトリのルートで次を実行します。

```sh
make dev-test
```

役割ごとの権限分離、mTLS による接続拒否、条件付きポーリング、署名付き要求の API 経由での受信、WebSocket 通知と API 停止後の切断、Ctrl+C による後片付けを確認します。
