# ネットワークの隔離と復旧（G05、T17）

[English](recovery.md) · **日本語**

[組織管理](organizations.ja.md)で、同じ版のWorkerとD1スキーマを使う場合の手順。**独立した記録との照合がすべて終わるまで隔離を維持する。** ツールは復元したDBと基準の完全一致を確認し、新しい復旧識別子を用意する。消えた判断記録の再構成、既存VPNの期限証明の取り消し、侵害された端末の修復、Cloudflare Time Travelの実行は行わない。

## Cloudflareアカウントを使わずに演習する

Linux上で、ソースの非公開コピーとNode.js 24系の24.22以降を用意する。ロックファイルでWrangler 4.173.1に固定している。演習は非公開の一時ディレクトリに試験用の鍵とローカルD1を作成し、終了時に削除する。

```sh
umask 077
cd control
npm ci --include=dev --ignore-scripts
npm test
npm run test:d1
```

終了コード0と4行の `PASS` を確認する。D1を書き出し、独立した照合用の記録を保存する。別々に復元したDBで、失効済み証明書の再有効化と使用済み招待の記録消失を再現し、どちらも復旧計画の作成前に拒否できることを確認する。3回目の復元で記録との一致、新しい復旧識別子の適用、再取得と照合を確認する。最後に複数のSQL文を使って期限切れの期限証明を更新する。証跡には試験対象のリビジョンと判定行だけを残す。実際のTime Travelは別途検証が必要。Node.jsのテストでは古いDB、判断記録の欠落、別ネットワークへの誤適用、WebSocketの通知停止、許可しないSQLの拒否、別ネットワークの継続動作も確認する。

## 1. 信頼できる状態を別保管する

単一ネットワークを含む**すべてのWorkerの更新前**に [schema.sql](../control/schema.sql) を再適用する。初回演習までは `recovery_seal` を空にしておく。サーバーはリクエストごとにこのテーブルを確認する。復旧識別子を記録したDBには対応するWorker設定が必要。従来の単一ネットワーク構成ではこの設定を使えない。

復旧基準とする時点のDBを別経路で確認し、書き込みを停止して整合性のあるコピーを取得する。D1のブックマークと時刻も別に保存する。[WranglerによるD1の完全なエクスポート](https://developers.cloudflare.com/d1/best-practices/import-export-data/)を `trusted.sql` として用意するか、確定した全データを含む停止中のSQLiteコピーを使う。WALへの書き込み中に本体だけをコピーしない。以下は非公開の `control/` ディレクトリで実行する。

```sh
node tools/recovery.js record trusted.sql alpha-owner-public.json checkpoint.json
node tools/recovery.js check trusted.sql alpha-owner-public.json checkpoint.json
```

現在有効なv3署名済み設定と期限証明がある場合に限り、新規の照合記録を作れる。両署名、所有者の公開鍵、端末の所属、ETagを確認し、組織情報、期限証明、監査記録の最新ID、MFAの有無、復旧識別子、スキーマと対象テーブルのハッシュを記録する。SQLは信頼できる完全なUTF-8のエクスポートに限り、上限は64 MiB。権限を制限したメモリ内SQLiteに読み込み、未対応の命令やスキーマの違いがあれば停止する。SQLiteファイルは読み取り専用で開く。旧版の照合記録（version 1）は旧スキーマのコピーに対する `check` のみ利用できる。

照合記録、所有者の公開鍵、現行のWorker設定はD1とは別に、改ざんを防止して保存する。照合記録自体に署名機能はない。ダンプ、作業計画、DB識別情報、証跡をログやGitに含めない。記録作成以降の承認・失効・消費済み招待・監査イベント・リプレイ防止履歴も独立して保管する。

## 2. 復元の前に隔離する

1. `DB_ALPHA` の場合、**Worker側**の `RECOVERY_DB_ALPHA` を文字列 `quarantine` に設定する。他のネットワークの設定は維持する。すべての稼働環境に反映されるまで待ち、処理中の要求が完了した後に、有効な証明書でもデータなしのHTTP 503になることを確認する。他組織への接続は維持されることも確認する。判断できない場合はエッジ側でも対象ホストを隔離する。
2. Workerは対象ネットワークのAPIを停止し、定期削除を見送る。接続済みの通知用WebSocketは次の照合時に閉じる。実行中の要求やアラームの遅延を考慮する。有効な期限証明を持つ端末間のVPN転送は続き得るため、紛失端末の封じ込めは別途行う。
3. 事故時点の状態を保存してから、管理下で[D1を復元](https://developers.cloudflare.com/d1/reference/time-travel/)する。DBのUUID、ホスト名、証明書発行元、最低世代、所有者、復元時点を独立した記録と照合する。隔離中の復元先から `restored.sql` を取得する。未検証の復元先を新たな信頼基準にしてはいけない。

## 3. 1回限りの変更を準備する

期限内なら完全一致を確認してから進む。

```sh
node tools/recovery.js check restored.sql alpha-owner-public.json checkpoint.json
node tools/recovery.js prepare restored.sql alpha-owner-public.json checkpoint.json plan
```

**期限証明だけが失効した場合**、通常の検査は失敗する。元のマニフェストが有効で引き続き承認されている場合に限り、信頼できる更新担当者が次のコマンドで新たな署名済み設定を発行する。秘密鍵は更新用マシンに保管する。

```sh
nagiori renew --state renew --manifest manifest.json --ttl 3600 --out renewed.json
```

署名済み設定だけを安全に転送する。復旧側では、期限内に実行する上記2つのコマンドに代えて次を実行する。

```sh
node tools/recovery.js prepare restored.sql alpha-owner-public.json checkpoint.json plan renewed.json
```

この場合に限り、古い設定は署名された発行時刻を基準に検証し、別保管の記録との完全一致を要求する。新しい期限証明は現時点で有効で、同じ世代・同じマニフェストのハッシュに対して発行時刻が進んでいる必要がある。マニフェスト自体の失効、鍵の侵害、後続の所属変更がある場合は中断し、現在承認されている構成を別途確認する。時刻の手動書き換えは禁止する。

## 4. 隔離中に適用し、再取得したデータを検証する

`prepare` は新しい非公開ディレクトリに `plan.json` と対象を限定した1回限りの `apply.sql` を作る。対象DB、識別情報、照合記録とファイルの完全性を再確認する。32バイトのランダムな復旧識別子と、必要な場合は検証済みの期限証明を一緒に確定する。失敗時は準備用のテーブルなどが残る可能性がある。隔離を維持し、検証済みのクリーンなコピーから演習をやり直す。

下記のコマンドで変更するのは**ローカル演習用DBだけ**。`restored.sql` の取得に使ったWrangler設定と既定の保存先をそのまま使う。実環境で別途実施する場合は、権限のあるD1管理手段で確認済みSQLのみを適用し、そのDBから改めて書き出す。ローカルと実環境の証跡を混ぜない。

```sh
cfg=generated/wrangler.toml
npx wrangler@4.173.1 d1 execute DB_ALPHA --config "$cfg" --local --file plan/apply.sql
npx wrangler@4.173.1 d1 export DB_ALPHA --config "$cfg" --local --output after.sql
node tools/recovery.js confirm after.sql alpha-owner-public.json checkpoint.json plan
node tools/recovery.js check after.sql alpha-owner-public.json plan/next-checkpoint.json
```

再取得したコピーで検証に成功すると `plan/binding.txt` と `plan/next-checkpoint.json` が生成される。適用報告やキュー削除を含め、予定外の差があれば調査する。成功した場合も**基準取得後の全変更**を独立して照合する。CAでの失効、MFA、承認済み最新世代、保留中の判断、端末の2つのリプレイ防止履歴を確認する。端末の状態を失った場合は[同期の復旧手順](sync.ja.md#更新と復旧)に従う。不一致があれば再開しない。

同じWorker設定の `quarantine` を `binding.txt` の1行の内容で置き換える。新しい照合記録を別保管する。有効な証明書での読み取り、失効済み証明書の拒否、監査ログ、再同期、任意の端末報告を確認する。WebSocketの再接続とポーリングへの切り替えも確認する。時刻、ハッシュ、判断内容、機微情報を除いた結果を事故記録と一緒に保存する。

## 5. 通常運用で保護の下限を引き上げる

端末の失効など重要な変更の後は、**正常性を確認した稼働中のDB**から整合性のある `current.sql` を取得する。操作履歴を別経路で照合し、最新の保護済み記録を使う。

```sh
node tools/recovery.js advance current.sql alpha-owner-public.json plan/next-checkpoint.json updated
```

D1を変更せずに新しいWorker設定と照合記録を作る。新しい設定を反映し、更新した記録を保管する。所属・復旧識別子の変更、世代・監査IDの巻き戻し、同一世代の設定不一致、固定済みMFAの解除を拒否する。復元先の不一致を受け入れるために `advance` を使わない。

Workerは復旧識別子、最低世代、その世代のマニフェストのハッシュと期限証明の最低発行時刻、監査ID、MFA要件を確認する。下限更新後のすべての変更、同じ監査IDを持つ改変履歴、D1とWorker両方の侵害までは検出できない。完全照合と独立した記録は引き続き必要になる。T17の完了には実環境での復元演習と残存端末での確認が必要。
