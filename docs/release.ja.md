# リリースの作成と検証

[English](release.md) · **日本語**

[CI and release](https://github.com/penguin425/nagiori/actions/workflows/ci.yml) は、`Cargo.toml` の `[package].version` に `v` を付けたタグを新しく push すると、テストとビルドを実行し、成功後に [GitHub Releases](https://github.com/penguin425/nagiori/releases) へ配布物と変更履歴を公開する。個人用トークンの登録は不要。

## 公開する

1. バージョンを変更する場合は、ルートの `Cargo.toml` を更新し、`cargo check` で `Cargo.lock` に反映する。両方を同じ PR に含める。
2. PR の検査と4種類のビルドが通ったら、変更を `main` にマージする。
3. 公開するコミットを確認し、タグを1つだけ push する。次の例はバージョンが `0.4.0` で、`v0.4.0` が未使用の場合に限る。

```sh
git switch main
git pull --ff-only origin main
git log -1 --oneline
git tag -a v0.4.0 -m "nagiori 0.4.0"
git push origin refs/tags/v0.4.0
```

- `v0.4.0` は通常のリリース、`v0.5.0-rc.1` はプレリリースになる。プレリリースは Latest に指定しない。ビルドメタデータ（`+build` など）は扱わない。
- ローカルでのタグ作成、通常のブランチへの push、PR、手動実行、定期実行では公開しない。公開前に試すには Actions で **CI and release → Run workflow** を選ぶ。配布物は各実行の Artifacts から7日間取得できる。
- タグとバージョンの不一致、検査の失敗、配布物の不足、ビルド中のタグの移動・削除を検出した場合は公開しない。タグの付け替えで既存リリースを更新する処理はない。一時的な失敗は Actions から再実行し、公開途中の下書きが残っていれば先に内容を確認する。公開済みの修正には新しいバージョンを使う。
- 公開ジョブだけがリポジトリへの書き込み権限を持つ。`main` の保護とタグの保護は別設定なので、リリース権限を限定したい場合は GitHub の Rulesets で `v*` タグの作成・変更・削除を制限する。

## ダウンロードしたファイルを確認する

同じリリースから対象のアーカイブと `nagiori-<バージョン>-SHA256SUMS.txt` を取得する。下の例では `0.4.0` を使う。

| 環境 | アーカイブ |
|---|---|
| Linux x86-64（Ubuntu 24.04 でビルド） | `nagiori-0.4.0-linux-x86_64.tar.gz` |
| Windows x64 | `nagiori-0.4.0-windows-x86_64.zip` |
| macOS 13以降・Apple Silicon | `nagiori-0.4.0-macos-arm64.tar.gz` |
| macOS 13以降・Intel | `nagiori-0.4.0-macos-x86_64.tar.gz` |

Linux ではダウンロードしたアーカイブだけを検証できる。

```sh
sha256sum --check --ignore-missing nagiori-0.4.0-SHA256SUMS.txt
```

macOS では `shasum -a 256 nagiori-0.4.0-macos-arm64.tar.gz`、Windows の PowerShell では `Get-FileHash .\nagiori-0.4.0-windows-x86_64.zip -Algorithm SHA256` の値を一覧の該当行と照合する。違っていた場合は実行しない。

アーカイブには `nagiori/bin/` 以下の実行ファイルと第三者ライセンス一覧、ソース、設計書、利用手順が入る。OpenSSL は各バイナリに組み込む。Windows の Wintun DLL は別途必要。[デスクトップ版の注意点](desktop.ja.md)も確認する。SHA-256 はファイルの整合性を調べるもので、配布元の署名は付かない。

## CI で確認する範囲

[ワークフロー](https://github.com/penguin425/nagiori/blob/main/.github/workflows/ci.yml) は Rust stable を使い、Linux で書式、Clippy、ワークスペースのテスト、ループバック通信、端末承認、管理画面、梱包処理を確認する。各 OS の配布ビルドでは `nagiori --version` を検査する。TUN を使う実通信の検証範囲は[検証記録](verification.ja.md)を参照。

パケット処理のテストでは、合成した TCP・UDP の入力と破損した入力を使う。通常は各256ケース、毎週月曜日と手動実行時は実行 ID をシードに各10,000ケースを追加する。失敗時はログに出るシードと件数を使って再現できる。

```sh
NAGIORI_PACKET_SEED=12345 NAGIORI_PACKET_CASES=10000 cargo test --locked -p nagiori-packet tests::properties
python3 -B -m unittest discover -s tests -p 'test_*.py'
```

### 依存関係の監査

`cargo audit` は PR、`main` への push、タグ、手動実行、毎週の定期実行で `Cargo.lock` を検査する。新しい脆弱性の検出や監査自体の失敗は公開を止める。

現行の `curve25519-dalek 4.1.3` については [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620) が報告されている。この版で該当の AVX-512 実装が有効になるのは nightly ビルドに限られる。公式の回避策に従い、CI と配布ビルドには stable を使う。ロックファイル中の同ライブラリが 4.1.3 のみで、コンパイラが安定版のときだけ、この1件を CI に警告として表示して監査の失敗条件から外す。ローカルの `cargo audit` では引き続き検出される。修正版（5.1.0以降）への移行時にはこの例外を削除する。
