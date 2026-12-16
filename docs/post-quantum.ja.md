# v2 手動鍵交換モードの導入手順

[English](post-quantum.md) · **日本語**

v0.3.0で追加した [v3自動鍵交換モード](auto.ja.md) とは登録方式が異なる。

Linux検証版 0.2.0 の `--pq required` は、新規登録時にネットワーク全体で選ぶ。WireGuardのX25519に加え、ML-KEM-768から導出した端末ペア別の32バイトの事前共有鍵（PSK）を使う。設定と期限証明のそれぞれにEd25519とML-DSA-65の署名が必要。署名や鍵を確認できないときに互換モードへ自動で切り替わることはない。

対象は2〜24台、各配布文書は最大1 MiB。暗号文の配布手順は本検証版独自で、外部監査もFIPS認証も受けていない。機密データを扱わない隔離環境で試す。

## まず1台で試す

展開後の `nagiori` ディレクトリで実行する。次の操作で使い捨ての3端末と所有者・更新者を作り、鍵生成、署名、検証を行う。通信は開始しない。

```bash
lab="$(mktemp -d)/lab"
bin/nagiori demo --pq required --dir "$lab"
bin/nagiori status --state "$lab/admin"
bin/nagiori eval --config "$lab/network.json" --from admin --to server --port 22
```

3台とも `accepted` と表示され、admin の `pq` が `required`、`generation` が 1 であることを確認する。デモは全役割の秘密鍵を同じ場所に保管し、指紋を自動で固定する。このディレクトリは配布しない。

実通信を試すには [READMEの動作条件](../README.ja.md) を満たす環境で次を実行する。この試験は独立した一時環境で動く。実行前に上のデモを作る必要はない。

```bash
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/netns.py --pq bin/nagiori
```

## 別々の端末で鍵を用意する

以降はデモと独立した新規ネットワークの例。各操作は指定した役割の端末で実行し、`--state` にはその端末だけが管理する新規ディレクトリを指定する。親ディレクトリも保護する。ファイルの受け渡しは認証された機密性のある経路で行う。

### 1　所有者の鍵を固定する

オフラインの所有者端末で次を実行する。

```bash
bin/nagiori init --network office --state owner --role owner --pq required
```

出力JSONの `public_key` と `pq_public_key` は公開鍵の小文字16進表記。更新者と各参加端末は両方の値を所有者と別経路で照合し、自分のシェル変数 `owner_ed` と `owner_pq` に設定する。下記の各変数には引用符を除いた値を使う。秘密鍵のコピーは不要。

更新者端末で次を実行する。同様に、出力の2つの公開鍵を所有者が照合し、所有者側で `renew_ed` と `renew_pq` に設定する。

```bash
bin/nagiori init --network office --state renew --role renew --pq required \
  --owner-key "$owner_ed" --owner-pq-key "$owner_pq"
```

各参加端末で次を実行する。`id` はそれぞれ `admin`、`laptop`、`server` にする。

```bash
id=admin
bin/nagiori init --network office --role node --state "$id" --node "$id" \
  --pq required --owner-key "$owner_ed" --owner-pq-key "$owner_pq"
```

### 2　公開鍵を組み込み、暗号文を用意する

所有者は [設定例](../crates/policy/examples/network.json) を `network.json` にコピーし、端末IDごとに両方の公開鍵を別経路で照合して設定する。端末の出力 `public_key` を同名の欄に入れ、`pq_public_key` は新しい **`kem_key`** 欄に入れる。外側のUDP宛先、仮想IP、グループ、ACLも確認し、署名前の同じ設定を各端末に渡す。

端末ペアのうちIDがASCII順で先の端末が暗号文を作る。この例ではadminとlaptopがそれぞれ次を実行する。serverは受信側のみ。通信開始の向きはACLで決まる。

```bash
bin/nagiori offer --state "$id" --config network.json --epoch 1 --out "$id.json"
```

所有者端末に `mkdir -m 700 offers` でディレクトリを作り、出力ファイルを `offers/admin.json` と `offers/laptop.json` に配置する。

**公開鍵さえあれば第三者も暗号文を生成できる。** 所有者は送信端末の画面に表示された64桁の指紋を、ファイル配布とは独立した信頼できる経路で確認する。指紋はプログラムが整形したJSONのSHA-256で、末尾の改行を含むファイル全体のハッシュとは異なる。確認した値をそれぞれ `admin_digest`、`laptop_digest` に設定し、所有者端末で固定する。

```bash
bin/nagiori pin-offer --state owner --node admin --epoch 1 --digest "$admin_digest"
bin/nagiori pin-offer --state owner --node laptop --epoch 1 --digest "$laptop_digest"
```

### 3　署名して配布する

所有者が署名し、`manifest.json` を更新者に渡す。

```bash
bin/nagiori sign --state owner --config network.json --generation 1 \
  --renew-key "$renew_ed" --renew-pq-key "$renew_pq" \
  --offers offers --out manifest.json
```

更新者が所有者の署名を検証して期限証明を発行し、`snapshot.json` を各参加端末に渡す。

```bash
bin/nagiori renew --state renew --manifest manifest.json --out snapshot.json
```

各参加端末が受理し、Linuxの経路を変更する前に計画を確認する。実際に通信する場合は [TUNランチャーの説明](../crates/net/README.ja.md) も参照する。

```bash
bin/nagiori accept --state "$id" --snapshot snapshot.json
bin/nagiori up --dry-run --state "$id" --snapshot snapshot.json
```

## 更新と障害への対応

| 目的 | 操作 |
|---|---|
| 期限だけを延長 | 更新者が同じ構成で `renew` を再実行し、最新のスナップショットを原子的に置換する。構成本体の期限を超える延長はできない |
| ACLだけを変更 | オファーと指紋を保持し、`generation` を上げて手順3を繰り返す。既存接続は再接続が必要 |
| 鍵更新・端末増減・仮想IP変更 | 全送信者で `epoch` を上げ、別ディレクトリに全オファーを作り直す。指紋を再照合し、`generation` も上げる。経路変更時はTUNを再作成する |
| 秘密ファイルを紛失 | 古い状態に戻さず、鍵を更新する。紛失した端末には先に双方向の拒否規則を配布する。詳細は [失効と障害](operations.ja.md) を参照 |
| v1からの移行 | ネットワークID、状態、鍵、重複しない仮想IP範囲を新たに用意して全員を再登録する。移行後に旧構成を停止する |

`nagiori up` は状態を排他使用する。オファーは起動前または保守停止中に生成する。稼働中に切り替える場合は次のオファーを事前生成し、切替時に指紋の固定・署名・配布を行う。新しい指紋を固定した後は同じ端末の旧オファーで再署名できない。更新先の鍵が揃うまで端末間の通信は途切れ得る。

署名済みの新構成を受理すると、秘密ファイルの不足で起動できない場合も最高世代を記録する。`status` の `checkpoint_member` は所属の記録なので、実際の接続は許可された通信で確認する。

## 秘密の保管と保証範囲

- 状態ディレクトリは0700、ファイルは0600を使用する。`pq-secret` は署名用の32バイトまたは端末用の64バイトのシード。`pair-*` は送信側で保存する32バイトの中間鍵。平文で保存されるため、保管先とバックアップを同じ水準で保護する。
- 古い中間鍵は自動削除されない。送信側の当時の中間鍵、または受信側の長期秘密鍵と過去の暗号文が漏れると、当時のPSKを復元できる。量子攻撃に対する前方秘匿性は保証しない。
- この版ではペア鍵の自動更新を行わない。標準のWireGuardパケット形式を維持し、専用の登録・署名・鍵配布処理を通信の開始前に行う。[検証記録](verification.ja.md) に試験範囲を記載した。
