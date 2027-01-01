# リリースの作成と検証

[English](release.md) · **日本語**

[CI and release](https://github.com/penguin425/nagiori/actions/workflows/ci.yml) は、`Cargo.toml` の `[package].version` に `v` を付けたタグを新しく push すると、テストとビルドを実行し、成功後に [GitHub Releases](https://github.com/penguin425/nagiori/releases) へ配布物と変更履歴を公開する。個人用トークンの登録は不要。

## 公開する

1. バージョンを変更する場合は、ルートの `Cargo.toml` を更新し、`cargo check` で `Cargo.lock` に反映する。両方を同じ PR に含める。
2. PR の検査と4種類のビルドが通ったら、変更を `main` にマージする。
3. 公開するコミットを確認し、タグを1つだけ push する。次の例はバージョンが `0.5.0-rc.1` で、`v0.5.0-rc.1` が未使用の場合に限る。

```sh
git switch main
git pull --ff-only origin main
git log -1 --oneline
git tag -a v0.5.0-rc.1 -m "nagiori 0.5.0-rc.1"
git push origin refs/tags/v0.5.0-rc.1
```

- `v0.4.1` は通常のリリース、`v0.5.0-rc.1` はプレリリースになる。プレリリースは Latest に指定しない。ビルドメタデータ（`+build` など）は扱わない。
- ローカルでのタグ作成、通常のブランチへの push、PR、手動実行、定期実行では公開しない。公開前に試すには Actions で **CI and release → Run workflow** を選ぶ。配布物は各実行の Artifacts から7日間取得できる。
- タグとバージョンの不一致、検査の失敗、配布物の不足、ビルド中のタグの移動・削除を検出した場合は公開しない。タグの付け替えで既存リリースを更新する処理はない。一時的な失敗は Actions から再実行し、公開途中の下書きが残っていれば先に内容を確認する。公開済みの修正には新しいバージョンを使う。
- タグの公開ジョブだけが書き込み権限を持つ。4種類のビルド成果物を確認後、GitHub Actions の OIDC と Sigstore を使い、4つのアーカイブとチェックサム一覧を対象にビルドの来歴証明に署名する。証明は GitHub がリポジトリに保存する。証明ファイルを `nagiori-<version>-attestation.jsonl` として添付する。公開前にGitHub CLIで対象5件それぞれのリポジトリ、署名ワークフロー、タグ、コミット、SLSA来歴証明v1、GitHubホストランナーを照合する。署名、来歴検証、チェックサム照合の失敗時は公開を止める。このジョブではプロジェクトのコードをチェックアウトしたり実行したりしない。
- `main` の保護とタグの保護は別設定なので、GitHub の Rulesets で `v*` タグの作成・変更・削除を制限する。来歴証明でワークフローとソースのコミットを特定できる。コードのレビュー実施や安全性までは保証しない。

## ダウンロードしたファイルを確認する

同じリリースから対象のアーカイブと `nagiori-<バージョン>-SHA256SUMS.txt` を取得する。

[検証CLIの手順](release-verification.ja.md)ではオンライン・オフラインの両方で署名とハッシュをまとめて確認できる。アーカイブを開く前に検証スクリプトを信頼できる別の経路で用意する。

### 発行元の確認

更新後のワークフローで公開したタグでは、下記の検証オプションに対応する新しい [GitHub CLI](https://cli.github.com/manual/gh_attestation_verify) を使う。シェルで `VERSION` に先頭の `v` を除いた版番号、`ARCHIVE` にダウンロードしたアーカイブ名、`COMMIT` に信頼できる別経路で確認した承認済みコミットの完全な ID を設定する。注釈付きタグでもコミット自体の ID を使う。

```sh
(
  set -eu
  for file in "${ARCHIVE:?}" "nagiori-${VERSION:?}-SHA256SUMS.txt"; do
    gh attestation verify "$file" --repo penguin425/nagiori \
      --signer-workflow penguin425/nagiori/.github/workflows/ci.yml \
      --source-ref "refs/tags/v$VERSION" --source-digest "${COMMIT:?}" \
      --deny-self-hosted-runners
  done
)
```

どちらかの検証に失敗したら作業を止める。OS 用インストーラーや GitHub が自動生成するソースアーカイブは来歴証明の対象外。**v0.4.1 はこの仕組みの導入前に公開した。** 過去の配布物への署名の追加は行っていない。チェックサムだけでは発行元を認証できない。

### SHA-256 の照合

ファイル名の例は v0.5.0-rc.1。取得したバージョンに置き換えて使う。

| 環境 | アーカイブ |
|---|---|
| Linux x86-64（Ubuntu 24.04 でビルド） | `nagiori-0.5.0-rc.1-linux-x86_64.tar.gz` |
| Windows x64 | `nagiori-0.5.0-rc.1-windows-x86_64.zip` |
| macOS 13以降・Apple Silicon | `nagiori-0.5.0-rc.1-macos-arm64.tar.gz` |
| macOS 13以降・Intel | `nagiori-0.5.0-rc.1-macos-x86_64.tar.gz` |

Linux ではダウンロードしたアーカイブだけを検証できる。

```sh
sha256sum --check --ignore-missing nagiori-0.5.0-rc.1-SHA256SUMS.txt
```

macOS では `shasum -a 256 nagiori-0.5.0-rc.1-macos-arm64.tar.gz`、Windows の PowerShell では `Get-FileHash .\nagiori-0.5.0-rc.1-windows-x86_64.zip -Algorithm SHA256` の値を一覧の該当行と照合する。違っていた場合は実行しない。

アーカイブには `nagiori/bin/` 以下の実行ファイルと第三者ライセンス一覧、ソース、設計書、利用手順が入る。OpenSSL は各バイナリに組み込む。Windows の Wintun DLL は別途必要。[デスクトップ版の注意点](desktop.ja.md)も確認する。

## CI で確認する範囲

タグ公開と手動実行ではWorkerと同期の共通試験も必須になる。ローカルでの復旧、mTLSでの登録、役割、端末報告、MFA、通知障害時のポーリングを検査する。PR、タグ、手動実行の各ビルド環境でデモと[経路の事前確認](platform-check.ja.md)を実行する。別途 Linux で行う [NAT 試験](direct.ja.md)は、隔離した名前空間内で一時的なトンネルを使用する。試験に失敗するとビルドも失敗する。実行環境に必要なカーネル機能がなければ警告を出し、T14・T15 の証跡には数えない。

[ワークフロー](https://github.com/penguin425/nagiori/blob/main/.github/workflows/ci.yml) は Rust stable を使い、Linux で書式、Clippy、ワークスペースのテスト、ループバック通信、端末承認、管理画面、梱包処理を確認する。各 OS の配布ビルドでは `nagiori --version` を検査する。TUN を使う実通信の検証範囲は[検証記録](verification.ja.md)を参照。

パケット処理のテストでは、合成した TCP・UDP の入力と破損した入力を使う。通常は各256ケース、毎週月曜日と手動実行時は実行 ID をシードに各10,000ケースを追加する。失敗時はログに出るシードと件数を使って再現できる。

```sh
NAGIORI_PACKET_SEED=12345 NAGIORI_PACKET_CASES=10000 cargo test --locked -p nagiori-packet tests::properties
python3 -B -m unittest discover -s tests -p 'test_*.py'
```

### 依存関係の監査

`cargo audit` は PR、`main` への push、タグ、手動実行、毎週の定期実行で `Cargo.lock` を検査する。新しい脆弱性の検出や監査自体の失敗は公開を止める。

現行の `curve25519-dalek 4.1.3` については [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620) が報告されている。この版で該当の AVX-512 実装が有効になるのは nightly ビルドに限られる。公式の回避策に従い、CI と配布ビルドには stable を使う。ロックファイル中の同ライブラリが 4.1.3 のみで、コンパイラが安定版のときだけ、この1件を CI に警告として表示して監査の失敗条件から外す。ローカルの `cargo audit` では引き続き検出される。修正版（5.1.0以降）への移行時にはこの例外を削除する。
