# Linuxの変更計画と検証用TUN

[English](README.md) · **日本語**

`nagiori-net` はLinuxの `iproute2` を絶対パスから読み取り専用で呼び出す。標準のIPv4ルール3本以外のポリシールーティング、VRF、仮想IPに重なる既存経路・アドレス、TUNを通る外側の経路を検出した場合は処理を止める。`Plan::inspect` が提案する経路はピアごとの /32 に限定する。外側IPv4のMTUはインターフェースと既知の経路情報から上限を確認する。実際のパス全体の到達性は別途試験が必要。

`verify_active` は標準入力と標準出力の両方に渡されたTUNを `/proc/self/fdinfo` で照合する。さらに非永続、ヘッダーなし、単一キュー、MTU、自端末の /32、各ピア宛の経路と送信元アドレスを検証する。起動後に他プロセスが変更した経路を監視する機能はない。

## 既に隔離した検証環境での例

通常はリポジトリ直下の `tests/netns.py` で試験する。個別の端末を手動で動かす場合は、以下のランチャーも利用できる。対象は Linux x86-64 / AArch64、`/dev/net/tun`、`/usr/sbin/ip`、Python 3.10以降。事前に専用の使い捨てネットワーク名前空間、外側IPv4の疎通、専用の一般ユーザーと署名済みの設定を準備する。

この例では名前空間を `lab-admin`、専用ユーザーを `nagiorilab` とする。スクリプトと実行ファイルは管理者が内容を確認し、一般ユーザーから改変できない絶対パスに配置する。まず専用ユーザーとして同じ名前空間で計画を確認する。

```sh
sudo ip netns exec lab-admin runuser -u nagiorilab -- \
  /opt/nagiori/nagiori up --state /var/lib/nagiorilab/admin \
  --snapshot /var/lib/nagiorilab/snapshot.json --interface mesh0 \
  --listen 0.0.0.0:51101 --dry-run
```

署名済みの構成と計画を照合し、自分の仮想IP、全ピアの仮想IP、接続先の外側IP、MTUを手動で指定する。例のアドレスは文書用で、外部ホストには接続しない。

```sh
sudo ip netns exec lab-admin /usr/bin/python3 -I /opt/nagiori/run-lab.py \
  --user nagiorilab --interface mesh0 --mtu 1380 \
  --address 10.250.0.2 --peer 10.250.0.3 --peer 10.250.0.5 \
  --endpoint 192.0.2.3 --endpoint 192.0.2.5 \
  -- /opt/nagiori/nagiori up --state /var/lib/nagiorilab/admin \
  --snapshot /var/lib/nagiorilab/snapshot.json --interface mesh0 \
  --listen 0.0.0.0:51101
```

ランチャーはPID 1と同じネットワーク名前空間を拒否する。ただし名前空間の隔離や安全性を保証する検査ではない。ローカルで指定した値と既存経路を確認してから、TUNを排他作成し、当該リンクだけにアドレスとピア経路を追加する。補助グループと管理権限を捨て、追加の権限取得を禁止してからエンジンに処理を渡す。標準入出力はTUN専用で、診断は標準エラー出力に表示される。最後のFDが閉じるとTUNとリンクに結び付いた経路が消える。

この検証用ランチャーには署名の独立検証と常駐監視を実装していない。署名は権限を落としたエンジンが検証する。ランチャーを常設の特権サービスやsudoの権限委譲に使用しない。VPN停止後に別の経路が選択される場合がある。

### v3で中継を使うとき

[中継の導入手順](../../docs/relay.ja.md)で署名済みの中継先を確認する。上の事前確認の `nagiori up` にも `--ticket /var/lib/nagiorilab/admin.ticket` を加える。ランチャーの `--relay` は外側のMTU検査用で、中継のIPだけを `--endpoint` に渡す。中継を使用するかどうかはエンジンが署名済み設定に従って判断する。

```sh
sudo ip netns exec lab-admin /usr/bin/python3 -I /opt/nagiori/run-lab.py \
  --user nagiorilab --interface mesh0 --mtu 1280 \
  --address 10.250.0.2 --peer 10.250.0.3 --peer 10.250.0.5 \
  --relay --endpoint 192.0.2.1 \
  -- /opt/nagiori/nagiori up --state /var/lib/nagiorilab/admin \
  --snapshot /var/lib/nagiorilab/snapshot.json --interface mesh0 \
  --ticket /var/lib/nagiorilab/admin.ticket
```
