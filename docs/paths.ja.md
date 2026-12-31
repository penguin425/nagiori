# UDPの経路選択と中継

[English](paths.md) · **日本語**

v3の署名済み設定に中継先があるときに使用する。端末は鍵交換用のTCPと、経路探索・中継用のUDPで同じ中継IP・ポートを使う。[鍵交換用のTCP中継](rendezvous.ja.md)が完了した各端末対に対し、UDPは中継経由で通信を開始する。直接経路を確認できた組だけが切り替わる。UDP自体が遮断された環境ではデータ通信は成立しない。

中継なしで疎通を調べるには[G08のUDP到達性確認](traversal.ja.md)、開発版で指定した1組の端末をつなぐには[G09の直接鍵交換](direct.ja.md)を使う。どちらも初回の探索には観測サーバーを使う。G09の鍵更新は端末間だけで行う。以下の登録・転送規則はVPNの中継構成に適用する。

## 登録と経路の確認

1. 端末は自身のチケットで認証した登録要求を送る。中継は要求の乱数と、中継で新たに生成した128ビットの乱数、観測した送信元IPv4・ポートを返す。端末が同じソケットから応答し、中継が乱数と送信元の一致を確認して初めて登録が成立する。
2. 端末は登録済みの相手をIDで指定して、UDPの送信元として観測された相手のアドレスを問い合わせる。中継が転送先として使えるのは、有効な登録を持つ端末の送信元だけ。端末が転送先IPを自由に指定する機能はない。
3. 両端末は登録と同じUDPソケットから相互に確認パケットを送る。認証には端末間のTLSで得た専用鍵を使う。候補アドレスと送信元、両端のID、HMAC、シーケンス番号を確認し、送った乱数に対する有効な応答を得た端末が直接経路を選ぶ。
4. 直接経路を確認できなくなると、暗号化済みのWireGuardパケットを中継経由で送る。確認は継続し、成功すれば直接経路へ戻る。経路が変わっても通信エンジンに渡す相手のエンドポイントは署名済み設定の値に固定する。再鍵交換で経路確認鍵が変わると、直接経路をあらためて確認する。

両端末が異なる時間に経路を切り替える場合や、NATの割り当てが変わった場合は一部のパケットが失われる。再送キューは設けない。対称型NATなどで相手向けの割り当てが中継向けと異なる場合は中継を使う。

## 時間と上限

| 対象 | 動作 |
|---|---|
| 初回登録・再登録 | 登録が完了するまで1秒ごとに別の乱数で試行。中継は端末ごとに最新の確認要求を最大4秒保持 |
| 登録の維持 | 端末から4秒ごとに確認。応答が15秒間なければ再登録。中継は受信のない登録を30秒で無効化 |
| 候補の更新 | 候補取得まで1秒ごと、取得後は4秒ごとに問い合わせる。各問い合わせの期限までに受け付ける候補通知は1件まで。未確認の候補は最終通知から15秒で破棄。再登録で自端末の外側アドレスやポートが変わった場合は候補を破棄 |
| 直接経路 | 相手ごとに2秒に1回まで、新しい乱数で93バイトの確認パケットを送る。認証後に同サイズで返信し、相手ごとに毎秒4件まで。候補変更・鍵更新時にも上限を維持する。直近の応答から6秒経過すると中継に戻る。端末間の鍵の期限が先に来れば両経路で停止 |
| 中継の処理量 | 1秒の集計区間ごとに全体で65,536件。端末ごとに登録関連8件、通常受信8,192件、転送先ごとに8,192件まで |
| 経路の規模 | IPv4、2〜16台。内側MTUは最大1,280。UDPペイロードは経路用の93バイトを含め最大1,420バイト |

Linuxではサスペンドを含む起動後経過時間を使い、次回の処理周期で判定する。状態の変化は `path peer=server mode=relay` または `path peer=server mode=direct` の形式で表示する。

## 信頼と制約

経路用のヘッダーは識別子 `MSP1`、種別、送信元・宛先IDのハッシュ各16バイト、乱数16バイト、シーケンス番号8バイトを含む。ヘッダーと内容にHMAC-SHA256を付ける。中継区間は端末別のチケットで認証し、直接通信は両端だけの鍵で認証する。登録後の中継通信と直接通信は128件の受信窓で重複と古い番号を拒否する。端末はさらにWireGuardと受信ACLで内側のパケットを検証する。

中継は端末の対応関係、外側アドレス、時刻、通信量を把握でき、候補の虚偽通知や通信妨害もできる。端末ではポートが1,024未満の候補、オーバーレイ内、リンクローカル、マルチキャスト、末尾が `.255` のアドレス、中継が観測した自端末のアドレスとポートの組を除外する。候補は中継と同じ分類のアドレスに限る。

| アドレスの分類 | 直接経路の確認に関する条件 |
|---|---|
| 公開IPv4 | NAT越えのため、観測値が署名済みのIP・ポートと異なる場合も候補にできる。 |
| RFC 1918・共有アドレス空間 | 私設網の各範囲と共有アドレス空間を別々に扱う。相手の署名済みIP・ポートの両方と一致すること。変換で異なる値になれば中継を使う。 |
| ループバック試験 | 相手の署名済みエンドポイントと一致すること。自端末の署名済みループバックIP・ポートに `--listen` で明示的にバインドする。 |
| TEST-NET試験 | 文書用のアドレス範囲同士で変換を試せるよう、これらを1つの分類として扱う。 |

ループバック試験以外では自端末の署名済みIP、明示的にバインドしたIP、中継IPも候補から除外する。ワイルドカードでバインドした場合、端末のすべてのインターフェースのIPは把握できない。中継の観測値だけでは公開アドレスが相手のものか確定できない。直結の試行をすべて止めるには `--relay-only` を指定する。

`nagiori up` に `--relay-only` を指定すると、端末は直接経路の探索と利用を止め、正規の中継は相手への候補通知も止める。中継自体には引き続き接続元が見える。チケットが第三者に渡ったときは中継の登録を更新し、該当する資格情報を交換する。

## 署名済み経路方針

所有者はauto構成の `sign` または `demo` に `--path-policy` を指定できる。以下のオフライン例では使い捨ての鍵と署名済み設定を作り、トンネルは起動しない。[実際に中継を使う](relay.ja.md)場合は例示用アドレスを置き換える。

```sh
bin/nagiori demo --pq auto --dir lab --relay 192.0.2.1:52200 --path-policy adaptive
bin/nagiori review --state lab/admin --snapshot lab/snapshot.json
bin/nagiori status --state lab/admin
```

| 署名する値 | 中継先の指定 | 動作 |
|---|---|---|
| `direct-only` | 禁止 | 既定は固定エンドポイントでTCP鍵交換とUDP通信を行う。実験機能の `up --nat-peer` では確認済みの1経路で両方にUDPを使う。経路の自動移行や中継への切替は行わない。 |
| `relay-allowed` | 必須 | 鍵交換は指定した中継を使う。UDPは確認済みの直結を優先し、直結できない間は中継する。 |
| `relay-only` | 必須 | 直結候補の共有、直結確認、直結での送受信を禁止する。 |
| `adaptive` | 必須 | `relay-allowed` と同じ初期動作に加えて、中継経由の端末間品質を測定する。送信側ごとに中継を優先できる。 |

### 導入と端末での承認

既存のv3マニフェストの本文に `payload_version: 4` と `path_policy` を含めて署名する。端末中継も許可する場合はv5を使う。外側の形式、ハイブリッド鍵交換、署名方式、WireGuard、ACL検証は維持する。旧版のRustクライアントは新しい項目を拒否するため、配布前に[Workerと端末](sync.ja.md)、署名・更新ツールを更新する。**各世代の署名時**にオプションを省略すると従来形式になる。従来形式で中継先がなければ固定直結、中継先があれば直結優先で動く。

最初の登録前に別経路で設定を照合する。その時の許可内容が端末での承認基準になる。新形式への移行時と移行後は、ACLが同じでも、中継先の追加・変更、直結禁止の解除、自動切替の有効化に端末の承認が必要。新世代を従来形式に戻しても承認基準は残る。従来形式だけを使い続ける場合は従来の承認規則を維持する。

対象端末ごとに署名済み設定を読み、`previous_path`、`path_policy`、`relay`、`path_approval_required` とアクセス権の差分を確認する。承認が必要で、内容を許可する場合だけ、確認したダイジェストを `REVIEWED_DIGEST` に設定して2行目を実行する。

```sh
bin/nagiori review --state admin --snapshot snapshot.json
bin/nagiori approve --state admin --snapshot snapshot.json --digest "$REVIEWED_DIGEST"
```

更新を拒否しても巻き戻し防止用の世代は進み、承認済みの基準は保持される。再試行だけでは許可されない。署名した方針と承認状態は管理画面と `status` で確認できる。中継先の変更時は再起動と対応するチケットも必要。

### 送信側の切替条件

`adaptive` では通常の `up --ticket …` で、ログ出力がなくても測定と切替を行う。記録には `--path-stats` を追加する。端末で `--compare-paths` を指定すると、その端末は品質による自動切替を停止し、測定を続ける。署名または端末側の中継限定が常に優先される。中継関連のオプションには署名済みの中継先が必要。

1. 直結優先で開始する。後述の比較基準で中継が連続2回有利なときに切り替える。各回で**両経路とも**新たな応答かタイムアウトの確定が必要。同じ結果を読み直しても回数は増えない。
2. 両経路が有効な間は、品質による切替後に最低8秒間維持する。十分な測定結果で中継優位が連続2回なくなり、維持時間を過ぎれば直結に戻す。鍵更新や直結候補の変更で判定をリセットする。逆方向の確認済み直結は引き続き受信できる。
3. 有効期限は維持時間に優先する。中継登録が失効するか、中継経由で相手端末から6秒間応答がなければ、品質による中継優先を解除する。中継サーバーのPONGでは延長できない。直結確認が切れた場合は通常どおり登録済みの中継を使う。端末間の鍵が切れれば両経路とも停止する。

`direct_verified=true` のときに `mode=relay reason=quality` を確認できる。直結受信の有効性と送信経路の選択は独立している。比較に使うのは往復の計測値なので、どちらの方向で遅延したかは特定できない。

## 端末中継

2台が直接つながらなくても、双方が別の1台に直結できれば、その端末が暗号化済みのWireGuardパケットを転送できる。専用中継は引き続き鍵交換・鍵更新・登録・候補探索と障害時の予備に使う。専用中継のデータ転送量を減らせる一方、中継端末の上り回線を消費する。UDPが全面的に遮断された環境には対応しない。

### 許可と起動

同じ信頼範囲の3〜16台でauto構成を使い、専用中継先も署名する。所有者は中継役1台と全体の転送量上限を指定し、`relay-allowed` または `adaptive` を選ぶ。次の例では使い捨ての設定を作って承認内容を確認する。転送は開始しない。

```sh
bin/nagiori demo --pq auto --dir peer-lab --relay 192.0.2.1:52200 \
  --path-policy relay-allowed --peer-relay admin --peer-relay-bytes-per-second 1048576
bin/nagiori review --state peer-lab/laptop --snapshot peer-lab/snapshot.json
bin/nagiori status --state peer-lab/admin
```

1. 導入時は[中継の設定手順](relay.ja.md)に従い、所有者が各世代の `sign` に同じ `--path-policy`、`--peer-relay`、`--peer-relay-bytes-per-second` を追加する。例示用のアドレスと端末名は置き換える。配布前にWorker、署名・更新ツール、全端末を更新する。外側はv3形式を維持し、署名対象のv5本文に `peer_relay.node` と `peer_relay.bytes_per_second` を含める。
2. 登録前に中継端末の識別子、公開鍵の指紋と上限を確認する。登録後の中継端末の追加・交代、鍵の変更、上限引き上げには、ACLが同じでも[端末での再承認](#導入と端末での承認)が必要。管理画面は署名された許可内容を表示する。転送への同意は中継役の起動時に指定する。
3. 中継役だけ、[Linuxランチャー](../crates/net/README.md)の `--` より後の `nagiori up --ticket …` に `--host-peer-relay 524288 --path-stats` を追加する。この例では所有者が毎秒1 MiBを許可し、端末側は毎秒512 KiBに制限する。どちらの設定も毎秒8,192〜16,777,216バイトの範囲。起動時の同意がなければ通常端末として動作する。
4. 利用端末は `--path-stats` で経路を記録できる。利用を辞退する場合は `--no-peer-relay` を付ける。`--relay-only` は端末中継とすべての直結確認を止める。どちらも中継役への同意とは併用できない。中継役を辞退するときは停止し、同意の指定を外して再起動する。全体の許可を取り消すには経路方針を残し、端末中継の2オプションを外して新世代に署名する。

### 経路選択と保護

- 直結できない相手には確認済みの端末中継を優先し、使えない場合は専用中継を使う。直結を再確認したら直結へ戻す。直結が有効な間、`adaptive` が品質を比較する対象は直結と専用中継の2経路。`--compare-paths` で品質による切替を止めても、障害時の通常の経路切替は行う。複数の中継端末を連鎖させることはできない。
- 待機中も各端末から相手ごとに最大2秒に1回、中継端末経由で短い確認要求を送る。中継役は両端への直結が確認済みで、双方から互いを宛先とする最近の要求がある場合だけ転送する。端末は送信後2秒以内に未処理の乱数に一致する認証済み応答を受けて経路を確認する。経路の確認と転送要求の有効期間は6秒。鍵の期限切れや必要な直結の失効が優先される。
- 相互認証済みの端末対ごとに、設定世代に結び付いた専用鍵を `EXPORTER-mesh-vpn-v3-peer-relay` から得る。MSP1種別22は転送要求、23は転送先への配信。中継役は送信元端末、アドレス、認証タグ、連番を検査し、パケットを大きくせずに外側の認証情報を入れ替える。内容はWireGuardデータグラムか固定長の端末間確認（種別24・25）に限定する。中継役の鍵だけでは両端末間の確認応答を作れない。データは本来の相手のWireGuard検証とACL検査を通す。
- 中継役には外側のアドレス、端末識別子、時刻、通信量が見える。通信を遅延・破棄できる。両端末間の鍵は渡さない。検証済みの所有者と同一の署名済みネットワークを信頼の境界とする。複数組織の分離は未実装。
- 2つの上限の小さい方を全転送の合計に適用する。確認パケットや外側のIPv4・UDPヘッダーも含む。固定の1秒単位で集計するため、境界では短い集中送信が起こり得る。送信失敗も枠を消費し、上限を超えた分は待ち行列に入れず破棄する。受信量や中継役自身の通常通信は制限の対象外。
- 端末中継は従来と同じMSP1ヘッダーを使う。`--discover-mtu` の測定対象は直結と専用中継で、端末中継を選択中は `path_mtu_bytes` を未確認とする。大きなパケットの到達は両方向で確認する。

### 観測方法

```sh
grep '^path-stats ' node.log | cut -d' ' -f2- | jq -c \
  '{local, peer, selected, peer_relay_verified, peer_relay_probes, peer_relay_host}'
python3 -B scripts/path_metrics.py < node.log | grep -E 'peer_relay|path="peer-relay"'
```

`selected="peer-relay"` が実際の選択を示す。`peer_relay_verified` は待機中の経路確認も含む。`peer_relay` で端末の通信量、`peer_relay_probes` で中継端末経由の往復時間を確認する。`peer_relay_host` は同じ端末合計が相手ごとの行に繰り返し出るため、合算しない。エクスポーターでは `nagiori_peer_relay_host_forwarded_bytes_total` や `nagiori_peer_relay_host_quota_drops_total` などの最新値を端末ごとに1回出力する。

## 適応型FEC

Phase 7の実験機能。前方誤り訂正（FEC）を試すには、既存の `up --ticket …` 構成で**両端末**の起動引数に `--adaptive-fec` を追加する。Linuxでは[ランチャー](../crates/net/README.md)の `--` より後に指定する。経路統計も有効になる。停止するにはこの引数を外して再起動する。署名文書や中継サーバーの更新は不要。

対象は確認済みのMSP1直結と署名済みの専用中継。既存の送信経路を使い、経路の許可と有効期限は変えない。署名または端末で中継限定を指定した場合もその制約を守る。固定直結構成と端末中継は対象外。署名済みの経路方針 `adaptive` や `--compare-paths` とは独立して設定できる。

### 冗長パケットを送る条件

受信側は経路とWireGuard受信インデックスごとに、直近16〜64個分のカウンターの欠番を調べる。WireGuardと受信ACLを通った元パケットだけを受信済みとして数える。報告前に遅れて届けば欠番は埋まる。キープアライブ、ACLによる破棄、送信失敗、到着遅延も欠番の原因になるため、回線損失の推定値として扱う。

| 欠番の割合 | 認証済みの報告に応じた動作 | グループ完成時の追加パケット数の割合 |
|---|---|---|
| 3%未満、観測不足、報告期限切れ | 元パケットのみ | 0 |
| 3%以上10%未満 | 元の4個につきXORパリティ1個 | 25% |
| 10%以上 | 元の2個につきXORパリティ1個 | 50% |

元パケットは待たずに送る。空でない暗号化済みデータが同じ受信インデックスで80ミリ秒以内に連番で揃うと、パリティを1個追加する。復元できるのは**1グループにつき欠損1個**まで。同じグループで2個失った場合や、パリティ自体が届かない場合、送信間隔が長い場合、グループ未完成の場合には損失が残る。復元後にアプリの再生期限に間に合わないこともある。再送やHARQは未実装。混雑時には追加通信で状況が悪化する可能性がある。

### 認証と上限

- 双方の本人確認後、有効化した端末は `EXPORTER-mesh-vpn-v3-fec` で専用鍵を導出する。パリティ（MSP1種別26が直結、27が中継）と報告（28が直結、29が中継）は端末間で認証し、専用のシーケンス番号で再送を拒否する。中継では通常のFORWARDとDELIVERYに内包する。中継用チケットだけでは有効なFECフレームを作れない。鍵更新時は状態を破棄し、経路変更時はリプレイ防止を保ったまま該当経路の状態を消去する。
- 損失を検出した受信側は相手ごとに最大毎秒1回報告し、正常化したときに解除を通知する。旧版の相手にも報告が届く場合がある。報告は認証付きで、受信インデックス、最大カウンター、観測範囲、欠番数は経路上から見える。送信側はその経路の直近の送信と照合し、有効な報告が3秒間途絶えたらパリティ送信を停止する。片側だけの有効化ではパリティは流れない。
- パリティは受信インデックス、先頭カウンター、グループ数、各ペイロード長のXOR、認証タグを含む暗号文をゼロ埋めしたXORで構成する。復元用に保持するのは相手ごとに元パケット64個、パリティ16個までで、利用期限は250ミリ秒。復元した暗号文も通常のWireGuard認証、再送防止、フロー検査、ACLを通す。復元結果を別の復元に使わない。
- パリティには相手ごとに送受信それぞれ固定1秒枠で128個かつ64 KiBの上限を設ける。MSP1を含むUDPペイロードで計算し、枠の境界では送信が集中し得る。報告は別枠で1区間あたり直結107バイト、中継200バイト。専用中継側の上限も引き続き適用する。Cloudflareへの計測結果の送信はない。
- 最大のWireGuardデータグラムを `L` バイトとすると、パリティは `L - 1` バイトに直結で93バイト、中継で186バイトを加えたサイズになる。署名済みMTUから計算したパディング込みの上限や、確認済みのより小さい経路上限を超えればパリティを省く。内側MTU 1,280、外側上限1,433の場合、中継では `L = 1220` バイトまで。大きな元パケットはそのまま送る。経路MTU不足はFECでは解消できない。

### 復元結果の確認

```sh
grep '^path-stats ' node.log | cut -d' ' -f2- | jq -c \
  'select(.fec != null) | {local, peer, selected, fec}'
python3 -B scripts/path_metrics.py < node.log | grep 'nagiori_path_fec_'
```

[端末の非公開ログ](#端末ごとに記録する)で相手ごとの `fec` を参照する。`group_size` は現在の送信グループ数（0、2、4）。送信側の `parity_sent_total`、`parity_bytes_total`、`skipped_total` と、受信側の `parity_received_total`、`recovery_attempts_total`、`recovered_total`、`rejected_total` を照合する。`recovered_total` はエンジンがTUN向けに出力した件数。アプリでの受信は別に確認する。`send_errors_total` はパリティと報告のローカル送信エラー。通常のデータ統計にはパリティと報告を含めない。

## 端末での経路診断

診断結果は端末内に保持する。直結確認の上限とACLは維持する。比較モードと自動切替では中継経由の確認を追加する。中継先を指定した場合は鍵交換と鍵更新に引き続きTCP中継が必要。

### 必要なMTUをオフラインで計算する

```sh
bin/nagiori path-mtu --outer-mtu 1400
bin/nagiori path-mtu --outer-mtu 1400 --inner-mtu 1232
```

IPv4のMSP1では、内側MTUを16バイト単位で切り上げ、IPv4の20、UDPの8、MSP1の93、WireGuardの32の計153バイトを足して事前検査する。内側1,280バイトには外側1,433バイトが必要。外側が1,500、1,433、1,432、1,400バイトなら、内側の上限はそれぞれ1,280、1,280、1,264、1,232バイト。外側が729バイト未満の場合は最小の内側MTUも収まらない。

判定にはJSONの `fits` を使う。計算が正常終了しても収まらなければ `false` になり、`max_inner_mtu` に上限または `null` を示す。入力値に基づく計算であり、`measured` は `false`。署名済み設定、経路、インターフェースは変更しない。起動時の中継宛ての事前検査では、その後見つかる直結経路のMTUは確認できない。

### 経路MTUの自動探索

小さな通信は通るのに転送が止まるときは、**両端末**の[Linuxランチャー](../crates/net/README.md)で、端末側の `up --ticket …` に `--discover-mtu` を追加する。`--path-stats` も有効になるので、標準エラーを非公開のログに保存する。品質による切替を行わず観測する場合は両端末で `--compare-paths` も指定する。ドライランでは送信しない。

[RFC 8899](https://www.rfc-editor.org/rfc/rfc8899)を参考にした試験機能で、IPv4のMSP1直結・中継が対象。中継経路の測定には更新済みLinux中継を使う。中継側にオプションは不要。旧版中継は新しい探索要求を無視する。Windows・macOS端末ではこのオプションを拒否する。署名した中継先を持たない固定直結では前節のオフライン計算を使う。

```sh
grep '^path-stats ' node.log | cut -d' ' -f2- | jq -c \
  'select(.peer == "server") | {selected, required_outer_mtu, path_mtu_bytes, mtu_discovery}'
python3 -B scripts/path_metrics.py < node.log | grep '^nagiori_path_mtu_'
```

送信端末ごとに `mtu_discovery.direct` と `mtu_discovery.relay` を読む。有効な確認応答がない間はサイズ不明。相手が探索を有効にしていない場合や中継が旧版の場合、短い応答が失われた場合、フィルターで破棄された場合にもタイムアウトし得る。

| 項目 | 意味 |
|---|---|
| `confirmed_outer_bytes` | 現在の探索で確認できた最大の外側サイズ。IPv4・UDPを含み、署名された設定に必要なサイズまでを測る。実際に通る最大サイズの下限値。 |
| `confirmed_inner_bytes` | 上記の結果からパディングを考慮して求めた内側サイズ。署名したMTUを超えない。 |
| `state` | `base` は外側729バイトから開始、`search` は絞り込み中、`confirmed` は設定上限を確認済み、`limited` は上限未満で収束。`unavailable` は経路が未許可・未確認または最小サイズでも応答がない。 |
| `sent_total`、`ack_total`、`timeout_total` | ソケットが受け付けた要求、認証済み応答、応答期限切れの件数。経路や鍵の変更に伴う取り消しはタイムアウトに含めない。 |
| `send_errors_total`、`mtu_errors_total` | 手元の探索送信失敗件数と、そのうち `EMSGSIZE` の件数。タイムアウトと分けて数える。 |

最上位の `path_mtu_bytes` は選択中の送信経路の値。Prometheusには有効な証跡がある間だけ、相手と経路ごとの `nagiori_path_mtu_bytes`、`nagiori_path_mtu_inner_bytes` を出力する。カウンターの接頭辞は `nagiori_path_mtu_probe_`。測定に伴うWorker呼び出しやD1操作は発生しない。

**読み方の例**　内側1,280バイトには外側1,433バイトが必要。外側1,400バイトまで通る場合、確認済みの最大値は1,385、その次の1,401は届かない。内側は1,232バイトと表示する。これは各方向で確認できたサイズで、物理回線の正確なMTUを示すものではない。

**送信経路への反映**　片方で小さなサイズは通っても大きなサイズが繰り返し失敗し、もう片方が署名された上限まで確認済みなら、署名済みの `adaptive` では小さなパケットの品質よりも上限まで通る経路を優先する。従来の鮮度検査、連続2回の判定、最低8秒の維持時間は適用する。逆方向の受信条件は変えない。中継限定では直結を探索しない。どちらも上限まで通らなければ大きな転送は止まり得る。両方向を調べ、共通で使える小さなMTUで次世代に署名してTUNを再設定する。端末はTCP MSS、署名済み設定、インターフェースMTUを自動変更しない。

#### 探索の保護と間隔

- 端末間のTLS相互認証後、専用の `EXPORTER-mesh-vpn-v3-mtu-probe` 鍵を取り出す。種別、両端末のID、乱数、連番、サイズ、ゼロ埋め部分をMSP1で認証する。受信側は確認済みの相手アドレスまたは中継登録を照合し、サイズや経路の不一致を拒否する。送信後1秒以内で未処理の乱数とサイズが一致する応答だけを受理する。探索パケットをWireGuardのデータ処理やTUNに渡さない。
- 直結の要求・応答は種別16・17、中継の要求は内側18と外側20・21、短い応答は通常転送の内側19を使う。送信時にLinuxの `IP_PMTUDISC_PROBE` でIPv4のDFを指定し、中継から先の送信でもDFを指定する。通常通信の前にソケット設定を戻す。中継とネットワークがDFを守ることを前提とする。相手の認証済み応答だけで途中の断片化の有無までは証明できない。
- 要求は相手・経路ごとに最大毎秒1回、応答は500ミリ秒以上の間隔を空ける。応答は直結で外側123バイト、中継では各区間216バイト。両端末が直結と中継で最大サイズを最短間隔で測ると、全区間合計で端末対あたり毎秒約9,708バイトのIPv4通信が加わる。安定時は間隔を広げる。鍵が有効な間はアプリ通信がなくても探索する。
- 内側576バイトから開始し、署名された上限を試して16バイト単位で絞り込む。同じサイズで3回応答がない場合、または手元で `EMSGSIZE` が発生した場合に探索範囲を狭める。安定時は4秒後に再確認し、上限未満で収束したら12秒後に上限を再試行する。確認が更新されず24秒経過すると失効する。切替時は再確認を早める。直結候補の変更・直結確認の失効・中継の再登録で該当する経路をリセットし、鍵更新では両経路をリセットする。鍵更新間隔が短いと収束しない場合がある。

### 端末ごとに記録する

[中継を使うv3端末](relay.ja.md)の起動時に `up --ticket` の引数に `--path-stats` を加える。[Linuxの起動例](../crates/net/README.ja.md)では `--` より後の端末コマンドに指定する。標準入出力はTUNに接続したまま、起動コマンドの末尾に `2>node.log` を付けて標準エラーだけを保存する。非公開ディレクトリで `umask 077` を設定し、プロセスごとに別のファイルを使う。試験後は収集を止めるかログをローテーションする。ログと統計には署名済み端末ID、時刻情報、通信量が含まれる。標準エラーの他の行にはアドレスが含まれることもある。

約2秒ごとに相手別のJSON（スキーマ1）を `path-stats ` で始まる行に出力する。`elapsed_ms` はそのプロセスの最初の測定からの経過時間。出力が遅いと一部の回が抜ける。累計はプロセス再起動または署名済み設定の世代変更でリセットする。`--relay-only` では直結確認は停止したまま。ドライランでは出力しない。

| 項目 | 読み方 |
|---|---|
| `selected`、`switch_total`、`active_seconds` | 自端末の送信経路（直結・端末中継・専用中継・利用不可）、利用可能な経路間の切替回数、有効期限までの選択時間。初回選択は回数に、利用不可の時間は選択時間に含めない。 |
| `effective_path_policy`、`direct_verified` | 端末で制限を適用した後の方針と、直結確認が有効かどうか。Prometheusでは `nagiori_path_effective_policy` と `nagiori_path_direct_verified`。 |
| `probes.rtt_ms`、`jitter_ms` | 期限内に届き、乱数が一致した認証済み直結ECHOの直近RTT。ジッターは連続するRTTの絶対差で初期化し、以後は新しい絶対差との開きの1/16ずつ更新する。6秒で両方とも失効する。 |
| `probes.response_ratio`、`window_samples` | 結果が確定した直近最大16件の直結確認のうち応答した割合。鍵や候補の変更時は保留中の測定を取り消し、集計窓とRTT、ジッターをリセットする。ローカル送信失敗と取消はタイムアウトに含めない。この値からデータの損失率は求められない。 |
| `relay_contact_age_ms`、`relay_control_errors_total` | 登録ACKまたはPONGからの経過時間と中継制御のローカル送信エラー。端末共通の値を相手ごとに表示するため合算しない。PONGは個々のPINGに対応付けられず、中継との疎通のみを示す。 |
| `direct`、`relay` | ハンドシェイクを含むWireGuardデータグラムのローカル送信成功分。`tx_bytes_total` はMSP1を含むUDPペイロードのバイト数。直結PROBE・ECHOは `direct_control` に分ける。 |
| `send_errors_total`、`mtu_errors_total`、`min_rejected_outer_bytes` | 短い書き込みを含むローカル送信エラー、そのうちサイズ超過の件数、サイズ超過で拒否された最小の外側IPv4長。OSが受け付けた後の損失は送信エラーに含まれない。 |
| `tx_by_size`、`verified_rx_by_size` | 外側IPv4長（UDPペイロード＋28バイト）を0〜512、513〜1,200、1,201〜1,400、1,401以上に分けて集計。受信はWireGuardと受信ポリシーを通過し、TUNへ渡す直前のものだけ。ハンドシェイクやポリシーによる破棄でも送受信数はずれる。 |
| `max_tx_outer_bytes`、`max_verified_rx_outer_bytes` | 同一世代・相手・経路種別で観測した最大値。候補変更前の値やIP再構成後の長さを含み得る。`required_outer_mtu` は計算値。`path_mtu_bytes` は自動探索で確認した選択中の経路の外側サイズで、未確認の場合は `null`。 |

次のコマンドは端末1台のログを最後まで読み、最大の世代における相手ごとの最新値をPrometheus形式に変換する。サーバーは起動せず、未確認のRTT・ジッター・PMTUは出力しない。`nagiori_relay_bytes_total` は相手別の中継送信量。`nagiori_path_tx_bytes_total` の中継分との二重計上に注意する。

```sh
umask 077
python3 -B scripts/path_metrics.py < node.log > node.prom
```

### 直結と中継の品質を比較する

品質による自動切替をせずに比較するには、**両端末**の既存の `up --ticket …` に `--compare-paths` を追加する。`--path-stats` も有効になり、データが直結中でも署名済み中継を通して小さな診断パケットを送る。中継側に追加オプションは不要。応答するのは測定を有効にした端末のみ。応答がない場合、相手の停止、測定の無効化、旧版の利用も考えられるため、中継の品質を断定しない。`--relay-only` と併用すると中継経由の測定だけを行い、直結確認も候補の提示も行わない。

```sh
grep '^path-stats ' node.log | cut -d' ' -f2- | jq -c \
  'select(.peer == "server") | {selected, direct_ms: .probes.rtt_ms, relay_ms: .relay_probes.rtt_ms, comparison}'
```

実際の送信経路は `selected` で確認する。例えば `selected="direct"` で `comparison.candidate="relay"` なら、この期間は中継が有利と判定し、実通信は直結を維持している。診断用スレッドは統計のコピーのみを比較し、経路切替、到達性の承認、ACLの変更、リースの延長には関与しない。直結の確認が6秒間途絶えれば従来どおり中継に戻る。

| 項目 | 読み方 |
|---|---|
| `relay_probes` | 中継経由で相手端末まで往復した結果。`probes` と同じカウンター、期限、直近16件の応答率を使う。この測定のローカル送信量とエラーは `relay_probe_control` に分け、WireGuardや登録・照会の通信量に含めない。 |
| `comparison` | 各経路で過去18秒以内に送信し、結果が確定した直近最大8件を使う。`direct_samples`、`direct_replies`、`direct_median_ms` と中継側の `relay_*` を記録する。中央値は応答分のみで算出する。 |
| `reason="response_rate"` | 応答率が20ポイント以上高く、RTT中央値の悪化が10ms以内の経路を候補とする。悪化が大きければ `conflicting` として候補を出さない。 |
| `reason="latency"` | 応答率の差が20ポイント未満なら、RTT中央値が15ms以上かつ20%以上小さく、応答率も同等以上の経路を候補とする。該当しなければ `similar` とする。 |
| `candidate=null` | 優劣が不明か比較できない。比較には有効な中継登録と確認済みの直結経路が必要。両経路とも結果確定5件以上、応答3件以上、最後の応答から6秒未満を条件とする。鍵更新の間隔が短いと必要数に達しないことがある。 |

しきい値は試験用の暫定値。経路ごとに確認パケットのサイズが異なり、中継が診断パケットを優先する可能性もある。測定できるのは小さなパケットの往復時間と応答率で、帯域、アプリの損失率、片方向の遅延は分からない。Prometheusでは相手と経路ごとに `nagiori_path_selected`、`nagiori_path_candidate`、`nagiori_path_median_rtt_ms`、`nagiori_path_rtt_ms` を比較する。受動計測では中継確認と候補のメトリクスは出力しない。

#### 認証と追加通信量

v3の相互認証後、測定を有効にした端末は既存の端末対・世代に紐づくコンテキストとTLSエクスポーターの専用ラベル `EXPORTER-mesh-vpn-v3-relay-probe` から、メモリ上に測定専用鍵を得る。TLSハンドシェイクの通信内容は変えない。HMACで認証した93バイトのMSP1要求・応答（種別14・15、本文なし）を既存のFORWARD・DELIVERYで運ぶ。1区間あたりUDPペイロード186バイト、オプションなしのIPv4で214バイト。1往復は4区間で、両端が2秒ごとに要求して全件応答すると、端末対あたり全区間合計で毎秒約856バイトのIPv4通信が増える。アプリの通信がない相手も含め、端末間の鍵が有効な全相手を測定対象とする。

受信時は中継の登録セッションと外側のチケット、内側の端末IDとHMAC、独立した再送防止窓、ゼロ以外の乱数を検証する。応答は2秒の期限内で、未完了の要求の乱数と一致する場合だけ採用する。相手ごとに要求は2秒に1回まで、同サイズの返信は1秒の集計区間に1回まで。中継への再登録では保留中の測定を取り消し、中継側の測定窓をクリアするが、端末間の再送防止窓は維持する。鍵更新で両経路の測定窓をクリアする。どちらの場合も送信頻度の制限は維持する。更新済み端末は診断パケットをWireGuardへ渡さない。通常のデータには引き続きWireGuardとACLの検証が必要。

### 片方向のサイズ別障害を調べる

同じ試験ネットワーク・世代で、経路が安定してから両端でログを切り出す。最初の完全な記録を含め、許可済みの通信で試験データを送り、最後の受信後にもう一度記録してから終了する。他の通信や鍵更新を避ける。各ログに相手の記録が最低2件必要。比較にはカウンターの差分を使う。異なる試験時間帯を自動では照合できない。

```sh
python3 -B scripts/path_metrics.py --check-sizes laptop.log server.log
python3 -B scripts/path_metrics.py --check-sizes server.log laptop.log
```

最初のファイルが送信側。まず `local_mtu_error` と `local_send_error` を確認する。上位2区分を各3件以上送り、1,201〜1,400バイトが全件届き、1,401バイト以上だけが0件なら `possible_size_selective_loss`、大きい区分も全件一致すれば `large_packets_observed` を返す。証拠不足、経路変更、集計期間の不整合などは `inconclusive`。アプリへの到達、ポリシー、逆方向の結果も確認する。この比較や93バイトの確認パケットの成功だけでは経路MTUを確定できない。

### G10・G12の今後の設計

[Rev. 0.5](nagiori-design.ja.md#connection-gaps)に沿い、Phase 4では中継先を1台に限定した構成と固定直結について、経路の許可・到達性の確認・送信経路の選択を分離した。開発版ではG08を[隔離Linux環境のT14試験](traversal.ja.md#t14の検証)で確認した。同じ隔離環境での[G09試験](direct.ja.md)では、観測サーバー停止後に鍵を2回更新し、同一のTCP接続を維持した。Linux試験はT19の部分検証にあたり、実機NATでの可用性は未検証。

Phase 5はLinuxのIPv4 MSP1経路を対象とするG12の部分実装。IPv6、固定直結の探索、他OS、実機での受入試験は残っている。Phase 6は端末中継（G11）を部分実装した。HTTPS中継と実回線の検証は未完了。Phase 7では[適応型FEC](#適応型fec)を任意で有効にできる。HARQと実回線での検証は未完了。

## 試験

`cargo test --locked --bin nagiori relay::path` で候補制限、パケット長、再送拒否と処理上限を確認する。ループバックUDPを利用できる環境では `cargo test --locked --bin nagiori relay::path -- --ignored` も実行する。こちらは登録元の照合、中継転送、直接経路の双方向確認と切り替えを検証する。外部のNAT機器は使用しない。

Linuxの隔離試験には[中継の試験要件](relay.ja.md)を満たす環境で、次の2通りを実行する。

```sh
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py target/debug/nagiori --path-quality
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py target/debug/nagiori --path-quality --relay-only
```

UDP/5300で内側64・1,232・1,280バイトを双方向に各3件送る。直結のlaptopからserverへの外側1,400バイト超だけを破棄すると、確認応答が続いていても内側1,280だけが0/3になる。逆方向・中継限定・制限解除後は全サイズで3/3が合格条件。実データと両端の統計、診断結果を照合する。T19の部分検証とT20のサイズ別障害の再現に限り、経路MTU探索や実回線の受入試験は含まない。

比較試験ではiptablesのlength・u32・statisticが必要。直結ECHOだけを3回に1回破棄し、中継が候補に上がっても実通信は直結のままで、復旧後に候補が解除されることを確かめる。中継限定では直結通信がゼロであることも確認する。旧版との混在試験には、直結のコマンドに `--legacy /path/to/older/nagiori` を加え、v3に対応した旧版を中継とadminに使う。

```sh
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py target/release/nagiori --compare-paths
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py target/release/nagiori --compare-paths --relay-only
```

新形式の試験には更新済みビルドを使う。adaptiveの試験では片方向の直結ECHOだけを3回に1回破棄し、片側だけの中継切替と直結復帰を通じて既存のTCP接続が継続するか検証する。さらに稼働中に中継限定の設定に更新し、鍵更新を挟んで全6方向で直結通信がゼロになることを確認する。次の世代で直結を再許可すると、ACLが同じでも3端末すべてが停止して承認待ちになることを確認する。比較のみの2例では部分損失中も直結を維持し、中継限定の2例では直結通信ゼロを確認する。最後の例は固定直結での鍵更新障害と復旧の試験。

```sh
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py target/release/nagiori --path-policy adaptive
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py target/release/nagiori --path-policy adaptive --compare-paths
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py target/release/nagiori --path-policy relay-allowed --compare-paths
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py target/release/nagiori --path-policy relay-only
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py target/release/nagiori --path-policy adaptive --relay-only
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/netns.py target/release/nagiori --auto --outage --path-policy direct-only
```

自動探索の試験では、片方向の外側1,400バイト超だけを破棄する。直結または中継から相手までの制限区間で1,385、逆方向で1,433を確認する。内側1,232は通り、制限区間の1,248と1,280は失敗する。adaptiveでは大きいサイズも中継に切り替えて届ける。制限解除後は1,433への復帰を確認する。DF、TCP継続、探索無効の端末、Prometheus出力も照合する。T19とT20の部分検証。

```sh
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py target/release/nagiori --discover-mtu
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py target/release/nagiori --discover-mtu --path-policy adaptive
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py target/release/nagiori --discover-mtu --path-policy adaptive --compare-paths
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py target/release/nagiori --discover-mtu --path-policy relay-only
```

次の5ケースで端末中継を検証する。最初のケースでは稼働中に署名済みの許可を取り消し、3台で端末中継が無効になり、直結障害中も専用中継を使えることを確認する。直結・端末中継・専用中継を往復する間の同一TCP接続、ACL、両方向のUDP、同意なし、利用辞退、帯域制限、専用中継限定を確認する。G11・T20の部分検証。

```sh
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py target/release/nagiori --peer-relay
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py target/release/nagiori --peer-relay no-consent
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py target/release/nagiori --peer-relay opt-out
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py target/release/nagiori --peer-relay limited
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py target/release/nagiori --peer-relay --relay-only
```

Phase 7はreleaseビルドと上記の隔離Linux環境を使い、iptablesのlength、u32、statisticを有効にする。片方向の元パケットを20個ごと、次いで5個ごとに1個落とす。切替後の各測定で100個中99個以上の異なるペイロードの受信を要求し、カーネルの破棄数と検証済み復元件数を照合する。損失解除後は最大MTUの100個がすべて届くこと、パリティ停止、未参加のadmin、ACL、TCP接続維持、中継限定時の経路制限も確認する。規則的な損失での結果からランダム損失や連続損失での性能は推定できない。

```sh
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py target/release/nagiori --adaptive-fec
unshare --user --map-current-user --keep-caps --net -- \
  python3 -B tests/nat.py target/release/nagiori --adaptive-fec --relay-only
```
