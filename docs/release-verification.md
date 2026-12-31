# Verify the publisher and archive before installation (G06)

**English** · [日本語](release-verification.ja.md)

Use [verify_release.py](../scripts/verify_release.py) from an independently trusted checkout. The script needs Python 3.11+ and a current [GitHub CLI](https://cli.github.com/manual/gh_attestation_verify). It runs on the downloaded archives without extracting them. Leave the archives unopened until verification succeeds. **v0.4.1 predates these attestations.** See [release history and manual checks](release.md).

## Establish trust

1. Obtain the approved version and full source commit ID through a trusted channel independent of the downloaded assets. Use the commit itself for an annotated tag. Decide whether this version is current enough before accepting it. An old signed release can remain verifiable.
2. Use a trusted local account and tool installation. Check `gh attestation verify --help` for the options below. Run the verifier from a trusted directory with a trusted absolute search path for `gh`. Keep the downloads, verifier, shell configuration and temporary storage protected against concurrent edits. Avoid linked files and directories. Allow space for a temporary copy of all selected files.
3. Set `VERSION` to the exact version without `v`, `COMMIT` to the full approved lowercase Git commit ID (40 hex digits for SHA-1, 64 for SHA-256) and `ARCHIVE` to the local path of one platform archive. Put `nagiori-<version>-SHA256SUMS.txt` beside the archive. Keep the original filenames and line endings. Multiple archive arguments are accepted in the same directory.

| Target | Filename after `nagiori-<version>-` |
|---|---|
| Linux x86-64 | `linux-x86_64.tar.gz` |
| Windows x64 | `windows-x86_64.zip` |
| macOS Apple Silicon | `macos-arm64.tar.gz` |
| macOS Intel | `macos-x86_64.tar.gz` |

## Online verification

Use an authenticated GitHub CLI installation with access to the repository's attestations. Run the following command from the trusted checkout.

```sh
python3 -I scripts/verify_release.py \
  --version "${VERSION:?}" --commit "${COMMIT:?}" "${ARCHIVE:?}"
```

For each supplied archive and the checksum file, the script requires a successful `gh attestation verify` decision for [`penguin425/nagiori`](https://github.com/penguin425/nagiori), signer workflow `penguin425/nagiori/.github/workflows/ci.yml`, source ref `refs/tags/v<VERSION>`, the approved source digest and the SLSA provenance v1 predicate. It passes `--deny-self-hosted-runners`. These checks authenticate the signing workflow. They do not establish that the source is safe or independently reviewed.

Only after those checks succeed does the verifier parse the checksum file. It requires exactly one SHA-256 entry per expected platform, matches each requested archive to its named digest and rereads the original inputs to detect changes. It never executes downloaded code.

## Offline verification

On a separate trusted online system, use [`gh attestation trusted-root`](https://cli.github.com/manual/gh_attestation_trusted-root) to obtain current verification material. Require exit code zero and a nonempty file. Transfer and protect the file through an independent authenticated channel. Refresh the trusted root when keys change. Never accept a replacement root from the release download.

```sh
umask 077
gh attestation trusted-root > trusted-root.jsonl
```

Obtain `nagiori-<version>-attestation.jsonl` from the same release. Set `DOWNLOADS` to the directory containing the bundle and `TRUST` to the trusted root directory. With both arguments supplied the verifier uses local material for both checks. Missing files, a missing argument or a failed verification stop the process without retrying online. Use a disconnected host if network isolation is required.

```sh
python3 -I scripts/verify_release.py \
  --version "${VERSION:?}" --commit "${COMMIT:?}" \
  --bundle "${DOWNLOADS:?}/nagiori-$VERSION-attestation.jsonl" \
  --trusted-root "${TRUST:?}/trusted-root.jsonl" "${ARCHIVE:?}"
```

## Result and evidence

Require **exit code 0** and a JSON result with `"verified": true`. Check the recorded commit, tag and selected filenames. Save this output, the trusted inputs, release bundle and `gh --version` with the date and operator in a protected location. In offline mode the `sha256` map uses `bundle.jsonl` and `trusted-root.jsonl` for the two auxiliary files. The report itself is unsigned. Reverify if any input changes.

On failure, stop installation. Check the approved commit, release version, files, CLI capabilities, authentication or trusted root. A matching checksum alone is insufficient. The script covers the named platform archives only. GitHub-generated source downloads, third-party drivers, OS code signatures, notarization and runtime behavior require separate checks.

## Local policy tests

```sh
python3 -B -m unittest discover -s tests -p 'test_verify_release.py'
```

The tests simulate GitHub CLI decisions and exercise failure handling and input validation. T18 still requires a real signed release and platform checks.
