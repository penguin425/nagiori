# インターフェースと経路の復元確認（G06、T18）

[English](platform-check.md) · **日本語**

使い捨ての検証環境で、Python 3.11以上と [platform_check.py](../scripts/platform_check.py) を使う。検査ツールは変更計画とローカルOSのネットワーク情報を読み取る。VPNの起動・停止、経路変更、外部への疎通確認、署名鍵の読み取りは行わない。同じマシンの同じネットワーク名前空間で別のターミナルを開き、検査中はツールを起動したままにする。VPN本体はLinuxでは[隔離環境用TUNランチャー](../crates/net/README.ja.md)、WindowsとmacOSでは[接続手順](desktop.ja.md)に従う。

## 検査を記録する

リポジトリ外に非公開の作業ディレクトリを用意し、`tool` に検査スクリプトの絶対パスを設定する。インターフェース名や必要な中継用チケットなど、実際の接続と同じオプションで最新の計画を生成する。計画ファイルには内部のアドレスが含まれるので検査報告に添付しない。各プログラムは通常の権限で動かす。検査ツールにはネットワーク情報と計画を読み取る権限だけが必要になる。

各コマンドを順番に実行し、エラーが出たら中断する。macOSのドライランはVPN本体と同じアカウントで行い、必要な場合はそのコマンドだけに `sudo` を使う。以下の例は `nagiori` をコマンド検索パスから実行できることを前提とする。

```sh
umask 077
nagiori up --dry-run --state node --snapshot snapshot.json > plan.json
python3 -I "$tool" preflight --plan plan.json > preflight.json
python3 -I "$tool" normal --plan plan.json > normal.json
```

Windowsでは `$nagiori` と `$tool` に信頼できる絶対パスを設定し、アクセスを制限したNTFS上のディレクトリを使う。

```powershell
& $nagiori up --dry-run --state node --snapshot .\snapshot.json |
  Set-Content -Encoding ascii -LiteralPath .\plan.json
if ($LASTEXITCODE -ne 0) { throw "Dry run failed" }
py -3 -I $tool preflight --plan .\plan.json | Set-Content -Encoding utf8 .\preflight.json
if ($LASTEXITCODE -ne 0) { throw "Check the baseline" }
py -3 -I $tool normal --plan .\plan.json | Set-Content -Encoding utf8 .\normal.json
```

1. `preflight` で既存のインターフェース、アドレス、ゲートウェイ、経路との競合を確認する。`ready` なら開始可能。この時点では復元を検証していない。
2. `normal` で起動前の状態を取得すると、標準エラーに案内が表示される。別のターミナルでVPNを起動し、許可済みの接続と想定したインターフェースを確認する。VPN稼働中に検査ツールへ `active` と入力し、次の案内を待つ。
3. VPN本体のターミナルでCtrl+Cを押して終了する。OSがトンネルを解放してから、検査ツールへ `stopped` と入力する。終了コードと報告用JSONを確認する。
4. 承認済みの異常終了試験では、初期状態に戻してから `normal` を `forced` に変更して繰り返す。検証環境の手順に従い、対象の使い捨てVPNプロセスだけを終了する。試験種別は担当者の申告であり、検査ツールは終了原因を判別しない。2回の結果を分けて保管する。

```sh
python3 -I "$tool" forced --plan plan.json > forced.json
```

## 結果の読み方

Linuxではiproute2のJSON、macOSでは `ifconfig` と `netstat`、WindowsではPowerShellのNetAdapterとNetTCPIPのActiveStoreを使う。稼働中に新しいインターフェース、計画した自端末の /32、MTU、各相手への直結ホスト経路が1つずつあることを確認する。Windowsでは経路メトリック321を確認する。macOSで `utunN` が指定された場合は自端末のアドレスから自動割り当てされたインターフェースを特定する。稼働中と終了後の両方でIPv4の既定経路を比較する。終了後はVPN用インターフェース、アドレス、経路が残っていないか確認し、正規化したインターフェース、IPv4アドレス、経路の一覧を起動前と比較する。

| 結果 | 終了コード | 対応 |
|---|---|---|
| `ready` | 0 | 開始条件を確認済み。復元試験を行う。 |
| `pass` | 0 | 観測した検査項目に合格。報告を保管する。 |
| `fail` | 1 | falseの項目を確認する。検証環境を隔離して原因を調べてから再試験する。 |
| `inconclusive` | 2 | 計画ファイル、必要なコマンド、権限、入力を確認する。他のネットワーク変更でも完全一致しなくなるため、安定した環境で再試験する。 |

出力なし、中断、未対応のOS情報は合格として扱わない。不一致時に経路やアダプターを自動削除しない。報告には試験種別、プラットフォーム、UTC時刻、各判定を含める。アドレス、アダプター名、端末ID、未加工の出力は含めない。別途検証した配布物のハッシュ、OSバージョン、担当者の記録と合わせて保管する。ローカルでの観測結果であり、改変は可能。

**T18は部分検証。** 観測の合間に一時的な変更が起きる可能性がある。DNS、ファイアウォール、経路ポリシー、実通信、権限分離、ドライバー署名、保存先の権限、再起動時の動作は個別に確認する。特にインターフェースの所有者や実通信が通った経路までは証明できない。Linuxでの情報取得とデスクトップ向けの模擬データだけでは、Windows・macOSの実機での復元は未確認のままになる。
