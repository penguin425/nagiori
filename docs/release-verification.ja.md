# インストール前に発行元と配布物を確認する（G06）

[English](release-verification.md) · **日本語**

別経路で信頼性を確認したソースツリーの [verify_release.py](../scripts/verify_release.py) を使う。Python 3.11以上と新しい [GitHub CLI](https://cli.github.com/manual/gh_attestation_verify) が必要。ダウンロードしたアーカイブは検証が終わるまで展開しない。**v0.4.1 は来歴証明の導入前に公開された。** [公開手順と手動検証](release.ja.md)も参照。

## 信頼できる情報を準備する

1. ダウンロードした配布物とは別の信頼できる経路で、承認済みのバージョンとソースのコミットID全体を確認する。注釈付きタグでもコミットそのもののIDを使う。古いリリースでも署名が有効な場合があるため、そのバージョンを使ってよいか別途判断する。
2. 信頼できるローカルアカウントとツールを使う。`gh attestation verify --help` で下記のオプションに対応していることを確認する。信頼できるディレクトリで実行し、`gh` の検索先は信頼できる絶対パスに限定する。ダウンロード先、検証スクリプト、シェル設定、一時保存先は第三者による変更を防ぐ。ファイルやディレクトリのリンクは使わない。対象ファイルを一時的にコピーできる空き容量を確保する。
3. `VERSION` には先頭の `v` を除いた正確な版番号、`COMMIT` には承認済みのGitコミットIDの全桁（小文字の16進数で SHA-1 は40桁、SHA-256 は64桁）、`ARCHIVE` には対象アーカイブのローカルパスを指定する。同じディレクトリに `nagiori-<version>-SHA256SUMS.txt` を置く。ファイル名と改行は変更しない。同じディレクトリ内の複数のアーカイブを引数に指定することもできる。

| 対象 | `nagiori-<version>-` に続くファイル名 |
|---|---|
| Linux x86-64 | `linux-x86_64.tar.gz` |
| Windows x64 | `windows-x86_64.zip` |
| macOS Apple Silicon | `macos-arm64.tar.gz` |
| macOS Intel | `macos-x86_64.tar.gz` |

## オンライン検証

リポジトリの来歴証明にアクセスできる認証済みのGitHub CLIを使う。信頼できるソースツリーから次のコマンドを実行する。

```sh
python3 -I scripts/verify_release.py \
  --version "${VERSION:?}" --commit "${COMMIT:?}" "${ARCHIVE:?}"
```

指定した各アーカイブとチェックサム一覧について `gh attestation verify` を実行する。対象リポジトリは [`penguin425/nagiori`](https://github.com/penguin425/nagiori)、署名ワークフローは `penguin425/nagiori/.github/workflows/ci.yml`、ソースの参照先は `refs/tags/v<VERSION>` に固定する。承認済みコミットのダイジェストと SLSA provenance v1 の形式も指定し、`--deny-self-hosted-runners` でセルフホストランナーを拒否する。これらの検査で署名したワークフローを確認できる。コードの安全性や独立したレビューの実施までは保証しない。

すべての来歴証明の検証が成功してからチェックサム一覧を読み取る。対象4種類のファイル名が1回ずつ存在することを確認し、指定した各アーカイブのSHA-256を対応する行と照合する。最後に元のファイルを再度読み、検証中の変更を検出する。ダウンロードしたコードは実行しない。

## オフライン検証

信頼できる別のオンライン環境で [`gh attestation trusted-root`](https://cli.github.com/manual/gh_attestation_trusted-root) を実行し、最新の検証用の信頼情報を取得する。終了コードが0で、出力が空でないことを確認する。認証された独立の経路で検証端末に運び、保護して保存する。鍵の変更時は信頼情報も更新する。配布物のダウンロード先が提示する代替の信頼情報は使わない。

```sh
umask 077
gh attestation trusted-root > trusted-root.jsonl
```

同じリリースから `nagiori-<version>-attestation.jsonl` を取得する。`DOWNLOADS` に来歴証明バンドルのディレクトリ、`TRUST` に信頼情報のディレクトリを設定する。2つの引数を指定すると、検証にはローカルのファイルを使う。片方の引数やファイルが不足している場合と検証失敗時は、オンラインで再試行せず終了する。ネットワークの隔離が必要な場合はオフラインの端末を使う。

```sh
python3 -I scripts/verify_release.py \
  --version "${VERSION:?}" --commit "${COMMIT:?}" \
  --bundle "${DOWNLOADS:?}/nagiori-$VERSION-attestation.jsonl" \
  --trusted-root "${TRUST:?}/trusted-root.jsonl" "${ARCHIVE:?}"
```

## 合否判定と証跡

**終了コードが0** でJSON出力に `"verified": true` があることを確認する。出力中のコミット、タグ、対象ファイル名を照合する。JSON出力、信頼情報、来歴証明バンドル、`gh --version` の結果、日時、担当者を保護された場所に保存する。オフライン時の `sha256` 一覧では補助ファイルを `bundle.jsonl` と `trusted-root.jsonl` の名前で表示する。検証結果のJSON自体には署名がない。入力ファイルを変更した場合は再検証する。

失敗したらインストールを中止し、承認済みコミット、リリースの版番号、ファイル、CLIの対応状況、認証や信頼情報を確認する。チェックサムの一致だけでは発行元を確認できない。対象は指定したプラットフォーム向けアーカイブに限る。GitHubが自動生成するソースアーカイブ、外部ドライバー、OSのコード署名、公証、実行時の動作は別途確認する。

## 検証処理のローカル試験

```sh
python3 -B -m unittest discover -s tests -p 'test_verify_release.py'
```

試験ではGitHub CLIの判定を模擬し、異常時の処理と入力の検査を確認する。T18では実際の署名付きリリースと各OSの動作確認が引き続き必要になる。
