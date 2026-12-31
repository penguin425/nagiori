# v3 自動鍵交換モードの運用手順

[English](auto.md) · **日本語**

検証版 v0.4.1 の `--pq auto` は、参加端末同士でWireGuard用の事前共有鍵（PSK）を作り、ペアごとに定期更新する。端末の登録、初回配布と期限証明の更新は管理者が行う。初回受理後は[署名済み構成の自動取得と接続要求の通知](sync.ja.md)を利用できる。権限を広げる変更には、影響を受ける端末での承認も必要になる。

開発版で既存のv3ネットワークに端末を追加する場合は[ワンタイム招待の手順](enrollment.ja.md)を参照する。VPNの鍵とは別に、認証局で検証できる専用のmTLSリーフ証明書と秘密鍵を用意し、証明書は `clients` に登録しない。所有者は申請の指紋を照合し、オフラインで新世代と登録許可に署名する。招待された端末は `join-status --snapshot` で初回の設定を取得し、`review` と `approve` で確認・承認する。ネットワークの初期構築には以下の手動手順を引き続き使える。

**機密データを扱わない隔離環境で試す。** 鍵交換とWireGuardを結び付ける手順は実験的な実装で、外部監査を受けていない。試験の実施結果と制約は[検証記録](verification.ja.md)を参照する。

以下の例はLinuxの固定接続を扱う。中継構成とNAT越えは[中継サーバーの手順](relay.ja.md)、ローカルのルール編集は[管理画面](console.ja.md)、WindowsとmacOSの設定は[デスクトップ接続](desktop.ja.md)を参照する。

開発版では、承認済みの1組に対して[IPv4 NAT配下での直接鍵交換](direct.ja.md)も使える。署名済みの `direct-only` 方針と初回探索用の観測サーバーを用意し、鍵交換にはUDPを使う。以下の固定接続に関するTCPの説明は既定モードに適用する。

## 1　まず1台で構成を確認する

配布物の `nagiori` ディレクトリで、一般ユーザーとして実行する。以下の例ではJSONを読むために `jq` を使う。GitHub Releases の配布版にはOpenSSLが組み込まれている。システムのライブラリを使うビルドにはOpenSSL 3.5以降が必要。ソースからビルドする場合は [README](../README.ja.md) を参照し、`bin/nagiori` を `target/release/nagiori` に読み替える。

```bash
umask 077
lab="$(mktemp -d)/lab"
bin/nagiori demo --pq auto --dir "$lab"
bin/nagiori status --state "$lab/admin" |
  jq '{pq, generation, rekey_seconds, local_policy_accepted, lease_seconds_left}'
bin/nagiori eval --config "$lab/network.json" --from admin --to server --port 22
bin/nagiori eval --config "$lab/network.json" --from laptop --to server --port 443
bin/nagiori eval --config "$lab/network.json" --from laptop --to server --protocol udp --port 5300
```

各端末が第1世代を受理し、adminの `pq` が `auto`、`rekey_seconds` が120、`local_policy_accepted` が `true` であることを確認する。上の3件は許可される。次の操作は拒否され、終了コード1を返す。

```bash
bin/nagiori eval --config "$lab/network.json" --from laptop --to server --port 22
```

`demo` は使い捨ての鍵と署名文書を作成して各端末の初回登録まで行う。`eval` は草案に対する新規通信の判定で、どちらもVPN通信を始めない。所有者・更新者・全端末の秘密鍵が同じディレクトリに残るため、デモ環境を配布しない。

## 2　隔離した3端末で自動更新を試す

実通信試験にはPython 3.12以降、iproute2、util-linux、`/dev/net/tun`、非特権ユーザー名前空間とネットワーク名前空間が必要。前項のデモとは独立した一時環境を作る。通常ユーザーで実行する。

```bash
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/netns.py --auto bin/nagiori
```

この試験の更新間隔は5秒。全3ペアの両端で鍵が切り替わり、確立済みのTCP通信が続くかを調べる。次に署名済みの新世代でTCP 22の許可を取り消し、既存接続と新規接続の両方を確認する。UDPの戻り通信、期限切れ、TUN撤去と経路復元も検査する。ポート22・443には試験用のTCPリスナーを使う。

次の例ではadminとserver間の鍵交換用TCPだけを一時的に遮断する。影響を受けるペアの停止、他ペアでの通信継続、遮断解除後の復旧を確認する。

```bash
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/netns.py --auto --outage bin/nagiori
```

権限の追加を試すには次のコマンドを使う。署名済みの新しい許可を受け取った2台のエンジンが停止し、両端の承認と再起動でTCP 22番が通ることを試験する。デモ用の一時環境では端末ごとの承認操作を自動で模擬する。

```bash
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/netns.py --guard bin/nagiori
```

試験スクリプトのv3選択は `--auto`。スクリプトの `--pq` は[v2の手動方式](post-quantum.ja.md)を選ぶ。ソース一式がある場合は、TUNなしでも `cargo test --locked --test auto_cli` で個別登録、署名検証、世代と権限の扱いを検査できる。

## 3　端末ごとに登録する

以下はデモと独立したネットワーク `office` の例。v1・v2の状態を自動変換する機能はない。全役割を新規登録し、移行中に併用する場合はネットワークID、状態ディレクトリ、仮想IP範囲を分ける。初期化時の `--pq auto` を省略するとv1になる。

各役割の作業場所を分離して `umask 077` を設定し、`--state` にはまだ存在しないパスを指定する。公開情報や署名文書の受け渡しには認証と暗号化がある経路を使用する。状態ディレクトリは端末外へ送らない。

### 所有者と更新者の公開鍵を固定する

オフラインの所有者端末で実行する。

```bash
bin/nagiori init --role owner --state owner --network office --pq auto > owner-public.json
```

更新者と各参加端末に `owner-public.json` を届ける。両公開鍵が所有者の画面に表示したものと一致することを別経路で照合してから、各端末で以下の変数を設定する。

```bash
owner_ed="$(jq -er .public_key owner-public.json)"
owner_pq="$(jq -er .pq_public_key owner-public.json)"
```

更新者は配布サーバーから隔離した環境で実行し、出力した公開情報を所有者へ返す。

```bash
bin/nagiori init --role renew --state renew --network office --pq auto \
  --owner-key "$owner_ed" --owner-pq-key "$owner_pq" > renew-public.json
```

### 参加端末の公開鍵を照合する

各端末で `id` をそれぞれ `admin`、`laptop`、`server` として実行する。端末ごとにローカルの状態ディレクトリ名は `node` とする。出力した公開情報だけを所有者へ返す。

```bash
id=admin
bin/nagiori init --role node --state node --node "$id" --network office --pq auto \
  --owner-key "$owner_ed" --owner-pq-key "$owner_pq" > "$id-public.json"
```

所有者は更新者と各端末のID・公開鍵を別経路で照合する。フィールド名は同じでも役割によって内容が異なる。すべて小文字の16進表記で、下の長さは16進表記に変換する前のバイト数を示す。

| 役割 | `public_key` | `pq_public_key` |
|---|---|---|
| 所有者・更新者 | Ed25519、32バイト | ML-DSA-87、2,592バイト |
| 参加端末 | WireGuard、32バイト | 本人確認用のEd25519とML-DSA-87、合計2,624バイト。全体をそのまま `auth_key` に設定 |

### 接続先と通信規則を決める

所有者が[設定例](../crates/policy/examples/network.json)に公開鍵を入れる。次の例では、隔離された外側ネットワークに `192.0.2.2`、`192.0.2.3`、`192.0.2.5` が割り当て済みとする。別の検証環境では実際の固定IPv4アドレスに合わせる。

```bash
jq --slurpfile a admin-public.json --slurpfile l laptop-public.json \
   --slurpfile s server-public.json '
  {admin:$a[0], laptop:$l[0], server:$s[0]} as $keys |
  {admin:"192.0.2.2:51101", laptop:"192.0.2.3:51102", server:"192.0.2.5:51103"} as $ep |
  .nodes |= map(.public_key = $keys[.id].public_key |
                .auth_key = $keys[.id].pq_public_key |
                .endpoint = $ep[.id])
' crates/policy/examples/network.json > network.json
bin/nagiori review --state owner --config network.json
```

- 各端末の `endpoint` に同じ番号のTCPとUDPを用意する。TCPは鍵交換、UDPはWireGuardの通信に使う。各ペアでASCII順の端末IDが先の側からTCP接続する。たとえばadminはlaptopとserverへ、laptopはserverへ接続する。アプリのACLで全拒否していても鍵交換は発生する。
- 上記の設定例はTCP 22と443を対象とする。v3デモではさらに `group:users` から `group:servers` へのUDP 5300が初回から許可される。手動構成で同じ試験が必要なら、署名前にその許可規則を追加する。
- v3の端末数は2〜64台。文書ごとの上限は1 MiB。すべての端末が固定の接続先と `auth_key` を持つ。v2の `kem_key`、`offer`、`pin-offer` は使用しない。

### 署名、期限証明、初回受理

所有者は `review` の `identities` でID・仮想IP・接続先・鍵の指紋を確認する。`changes` は前回署名した構成との実効権限の差分。初回は全拒否を基準に表示する。内容を確認してから署名し、更新者へ `manifest.json` を渡す。

```bash
renew_ed="$(jq -er .public_key renew-public.json)"
renew_pq="$(jq -er .pq_public_key renew-public.json)"
bin/nagiori sign --state owner --config network.json --generation 1 \
  --renew-key "$renew_ed" --renew-pq-key "$renew_pq" \
  --rekey-seconds 120 --out manifest.json
```

更新者は所有者の署名を検証し、期限証明付きの `snapshot.json` を各端末へ配布する。設定と期限証明の両方でEd25519とML-DSA-87の署名がすべて必要になる。

```bash
bin/nagiori renew --state renew --manifest manifest.json --out snapshot.json
```

各端末で初回の許可範囲を確認する。`initial: true` のときは追加承認を求められない。**最初に受理する内容が、その端末の権限上限になる。** 次の確認と受理を分け、意図しない通信が許可されていれば所有者に設定の修正を依頼する。

```bash
bin/nagiori review --state node --snapshot snapshot.json
```

```bash
bin/nagiori accept --state node --snapshot snapshot.json
bin/nagiori up --dry-run --state node --snapshot snapshot.json
```

`accept` は設定を保存し、`up --dry-run` はLinuxでの変更計画を表示する。実際に起動するには[隔離環境用TUNランチャー](../crates/net/README.ja.md)で、状態パスを上記の `node` に、待受ポートを自端末の `endpoint` に合わせる。エンジンは標準入出力に非永続TUNを受け継いで動作する。

## 4　権限の追加を端末で承認する

例として、laptopからserverへのTCP 22を新しく許可するとする。所有者は全員のTCP 22を拒否する規則より前に許可規則を入れ、`bin/nagiori review --state owner --config network.json` を再実行する。次の差分が意図した変更と合うかを確認する。

```json
{"src":"laptop","dst":"server","protocol":"tcp","port_start":22,"port_end":22,"granted":true}
```

問題がなければ前項の署名手順で `--generation 2` を指定し、更新者が新しい期限証明を発行する。各端末では受け取った新しいファイルを `next.json` として別に保管する。端末での確認と承認はエンジンの停止中に行う。

```bash
bin/nagiori review --state node --snapshot next.json > review.json
jq '{node, generation, rekey_seconds, identities, changes, approval_required, digest}' review.json
```

`changes` はその端末が送受信に関わる差分を示す。ポートの両端は範囲に含む。`granted: true` は新しい許可、`false` は取り消し。この例ではlaptopとserverでそれぞれ `approval_required: true` になる。**その端末で内容を確認し、許可する場合だけ**次を実行する。

```bash
digest="$(jq -er .digest review.json)"
bin/nagiori approve --state node --snapshot next.json --digest "$digest"
bin/nagiori status --state node | jq '{generation, local_policy_accepted}'
```

承認対象は実効的な通信許可の拡大。外側の接続先や鍵更新間隔だけを変更しても追加承認を求めないため、これらの値も別途確認する。ダイジェストは当該端末の基準、変更後の構成と署名対象に結び付いている。所有者の出力や他端末の値、ファイル全体のSHA-256は代用できない。内容が変わった場合は再確認する。確認を省いて自動承認する処理は組まない。

- **影響がない端末、権限の縮小だけの場合**　`approval_required: false` なら `bin/nagiori accept --state node --snapshot next.json` で受理する。受理した制限を後から緩める操作には再び承認が必要になる。
- **承認前に受理を試した場合**　新しい許可があれば、有効な署名があっても `accept` は失敗し、稼働中のエンジンが読み込んだ場合は転送を停止する。最高世代は更新され、元の世代へは戻せない。承認済みの上限は変わらない。同じ構成を確認して承認するか、所有者に権限を絞った新しい世代を依頼する。`review` と `up --dry-run` は受理状態を変更しない。
- **再開**　承認または受理したファイルを起動時の `--snapshot` に指定する。更新は同じファイルシステムで原子的に行う。`status` の世代や承認済み表示だけでは疎通を確認できない。両端で許可されているサービスを使って確認する。

## 5　更新の見方と制約

| 事象 | 確認すること |
|---|---|
| 通信鍵の自動更新 | `--rekey-seconds` は署名する値で、5〜3,600秒、既定120秒。正常に更新できれば既存フローを維持する。初回の鍵交換が終わるまで該当するペアの通信はできない |
| 鍵交換が続けて失敗 | 最後に成功した交換の開始時点から更新間隔の3倍、既定360秒で該当ピアを停止する。固定TCP宛先と署名済み世代の一致を確認する。再試行で鍵を確立できれば再び通信できる |
| 設定世代が変わった | すべてのピア鍵とフローを再設定する。既存TCPは再接続が必要。アドレスや経路も変わる場合はTUNを作り直す |
| 期限証明が切れた | 全体が停止する。更新者は期限前に同じ構成で `renew` を再実行し、新しい証明を配布する。証明の有効期間は最長24時間、設定本体は最長30日。通信鍵の自動更新では延長されない |

鍵交換はTLS 1.3の `SecP384r1MLKEM1024` に限定する。登録済みのEd25519公開鍵による相互認証に加え、双方が接続ごとにML-DSA-87で設定ハッシュと端末ペア、方向に結び付けた証明を検証する。認証とPSKには別々のTLSエクスポーター出力を使う。セッション再開は使わず、ペアごとのPSKはメモリだけに保持する。更新時はWireGuardのセッションを作り直すため、切替中のパケットが失われることがある。UDPの再送はアプリ側の責任となる。

この仕組みは将来の長期鍵漏えいが過去の通信に与える影響を抑えることを目指す。量子攻撃に対する前方秘匿性は保証しない。長期秘密鍵と承認履歴はローカルに保存される。初回の過大な許可、端末の管理者権限の侵害、状態の削除や巻き戻しは端末の承認機構では防げない。運用上の制約は[失効と障害対応](operations.ja.md)も参照する。
