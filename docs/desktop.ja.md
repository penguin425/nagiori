# Windows・macOS の接続手順

[English](desktop.md) · **日本語**

試験前後の状態を機微情報を除いて記録するには、[インターフェースと経路の読み取り専用検査](platform-check.ja.md)を使う。

この検証用CLIはWindowsのWintunとmacOSのutunを使う。Linux用のTUNランチャーは使わない。接続時に新しい仮想インターフェース、自端末のIPv4アドレス、各ピア宛の /32 経路を作る。DNS、既定経路、ファイアウォールの変更は要求しない。

**検証用の隔離環境を用意する。** この版ではデスクトップの通信エンジンもネットワーク設定に必要な管理権限で動作する。Linux版のような権限分離は未実装。実機での確認範囲は[検証記録](verification.ja.md)に記載する。

配布物の実行ファイルはWindows x64版が `bin\nagiori.exe`、macOS 13以降のApple Silicon版とIntel版が `bin/nagiori`。[GitHub Releases 用のビルド](release.ja.md)は各対象OSで行う。発行元によるコード署名とAppleの公証はない。OSのセキュリティ機能が起動を制限する場合は、信頼できるソースから対象OS上でビルドする。

## 事前準備

| 項目 | Windows | macOS |
|---|---|---|
| 通信デバイス | [公式Wintun](https://www.wintun.net/) の署名済み `wintun.dll`。実行ファイルと同じCPU用を使用 | OS付属のutun。追加のドライバーは不要 |
| OSの機能 | Windows PowerShell 5.1、NetAdapter・NetTCPIP、ローカルNTFS。Windowsの標準配置 `C:\Windows` が前提 | `/sbin/ifconfig`、`/sbin/route`、`/usr/sbin/netstat` |
| 実接続 | 状態を作成したアカウントで管理者として実行 | root所有の状態を使い、`sudo` で実行 |
| インターフェース名 | 既定 `mesh0`。既存の同名アダプターは拒否 | 既定の `mesh0` は自動割り当てを意味する。実際の名前は `utunN`。空いている `utun7` などの明示指定も可能 |

ソースから作る場合は対象OS上のRust stable、Cargo、Cツールチェーン、Perlとビルドツールを用意する。WindowsではVisual StudioのC++ビルドツールとWindows SDKを含む開発者用シェル、macOSではXcode Command Line Toolsを使う。デスクトップではOpenSSLをソースからビルドする構成を使用する。

```text
cargo build --release --locked
```

出力はWindowsで `target\release\nagiori.exe`、macOSで `target/release/nagiori`。実接続用のバイナリ、DLL、作業ディレクトリは一般ユーザーが差し替えられない場所に置く。Windows版は実行中のEXEの隣にある通常ファイル `wintun.dll` を絶対パスで指定し、ロード時に署名と発行者を検証する。カレントディレクトリやPATHからWintunを探さない。

## ネットワーク設定を変えずに確認する

新しい使い捨てディレクトリを作ってデモを実行する。これらのコマンドには実接続用の管理権限を与える必要はない。各端末の状態と秘密鍵が同じ場所に保存されるため、デモ用ディレクトリは共有しない。

### Windows PowerShell

```powershell
$nagiori = 'C:\Program Files\nagiori\nagiori.exe'
$lab = Join-Path $env:LOCALAPPDATA ('nagiori-lab-' + [guid]::NewGuid())
& $nagiori demo --pq auto --dir $lab
& $nagiori up --dry-run --state "$lab\admin" --snapshot "$lab\snapshot.json"
```

### macOS

```bash
lab="$(mktemp -d)/lab"
/usr/local/sbin/nagiori demo --pq auto --dir "$lab"
/usr/local/sbin/nagiori up --dry-run --state "$lab/admin" --snapshot "$lab/snapshot.json"
```

adminの仮想IPは `10.250.0.2/32`、追加経路は `10.250.0.3/32` と `10.250.0.5/32`。既存経路やインターフェースのアドレスに重なる場合、ゲートウェイを仮想IPとして使う場合、外側の既知のMTUを超える場合は処理を中止する。表示が成功してもドライバーの読み込み、管理権限、外側の通信可否は未確認である。

## 別のマシンに接続する

[自動鍵交換の手順](auto.ja.md)に沿って新規ネットワークを作成し、各マシンで自分の鍵だけを生成する。ここでは直接接続するv3のadmin端末を例にする。`owner-public.json` の両公開鍵を所有者と別経路で照合する。所有者は端末から返された公開鍵と、実際に到達可能な固定IPv4・ポート番号を設定に記入する。デモのループバック宛先は他のマシンから到達できない。

### Windows

所有者の公開情報を作業場所に置き、同じアカウントの管理者用PowerShellで実行する。状態ディレクトリに指定する `node` は初回作成時に存在しないこと。秘密ファイルのアクセス権は実行ユーザーに限定する。

```powershell
$nagiori = 'C:\Program Files\nagiori\nagiori.exe'
$owner = Get-Content -LiteralPath .\owner-public.json -Raw | ConvertFrom-Json
& $nagiori init --role node --node admin --state node --network office --pq auto `
  --owner-key $owner.public_key --owner-pq-key $owner.pq_public_key |
  Set-Content -Encoding ascii -LiteralPath .\admin-public.json
```

所有者に `admin-public.json` のみを返し、更新者から署名済みの `snapshot.json` を取得する。次の確認で自分の送受信範囲と経路が適切なことを確かめる。

```powershell
& $nagiori review --state node --snapshot .\snapshot.json
& $nagiori up --dry-run --state node --snapshot .\snapshot.json
```

確認後、同じ状態と設定で起動する。

```powershell
& $nagiori up --state node --snapshot .\snapshot.json
```

Windows版は新しいGUIDとアダプターのインデックスが一致した場合にのみ設定を行う。Wintunが要求したGUIDと異なるアダプターを返した場合は停止する。IPv4アドレスと経路は `ActiveStore` に作成する。既存アダプターの名前変更や既定ゲートウェイの追加は行わない。

### macOS

実接続用の状態は最初からrootとして作成する。保護した作業場所で、照合済みの値を `owner_ed` と `owner_pq` に入れる。状態ディレクトリは0700、秘密ファイルは0600とし、継承したものも含め、追加のACLエントリーがないことを確認する。

```bash
sudo /usr/local/sbin/nagiori init --role node --node admin --state node \
  --network office --pq auto --owner-key "$owner_ed" --owner-pq-key "$owner_pq" \
  > admin-public.json
```

所有者に公開情報のみを返し、署名済みの設定を受け取る。次の確認で自分の送受信範囲と経路が適切なことを確かめる。

```bash
sudo /usr/local/sbin/nagiori review --state node --snapshot snapshot.json
sudo /usr/local/sbin/nagiori up --dry-run --state node --snapshot snapshot.json
```

確認後に起動する。割り当てられたインターフェース名は標準エラーに表示される。

```bash
sudo /usr/local/sbin/nagiori up --state node --snapshot snapshot.json
```

### 署名済み設定で中継先を指定した場合

v3で2〜16台、内側MTUが1,280以下の場合は中継を使える。各端末にはその端末用のチケットだけを安全な方法で渡す。上記の `up` と `up --dry-run` の両方に `--ticket admin.ticket` を加える。起動前の外側経路とMTUの検査対象は中継サーバーになる。中継先の同一ポートにTCPとUDPの両方で到達できることが必要。

[TCP鍵交換](rendezvous.ja.md)の後、[UDPの経路選択](paths.ja.md)で相手と直接通信できるか確認する。直接通信の探索を止める場合は、両端末で `--relay-only` も指定する。チケットを含むファイルは状態ディレクトリと同等に保護する。

## 疎通と撤去の確認

1. 両端末で同じ設定世代と有効な期限証明を用意する。直接接続のv3では鍵交換用TCPとWireGuard用UDPの両方を同じ外側ポート番号で利用する。既存のネットワークポリシーが許可している必要がある。
2. 起動時と終了後で、Windowsなら `Get-NetRoute -AddressFamily IPv4`、macOSなら `/usr/sbin/netstat -rn -f inet` を比較する。起動中はピアの /32 が新しいインターフェースを向き、既定経路は以前のままであることを確認する。
3. 許可されたサービスへの接続で確認する。たとえばserverの仮想IPでHTTPSが待ち受けている場合、Windowsでは `Test-NetConnection 10.250.0.5 -Port 443`、macOSでは `nc -vz 10.250.0.5 443` でTCPの到達性を確認できる。ICMPは対象外なので、pingでは判定しない。
4. 前面で実行中のCLIをCtrl+Cで止める。通常終了時は追加経路の属性を確認して撤去し、仮想デバイスを解放する。強制終了や外部の設定変更、撤去処理の失敗があった場合は経路表と診断メッセージを再確認する。

**制約**　既存の経路やMTUは起動時点で確認する。回線切替、複数の等価経路、OS独自のポリシーによる実際の経路選択や、通信経路全体のMTUは保証しない。トンネル外のアクセス制御、停止後の平文通信阻止、OSサービスとしての自動起動は提供しない。
