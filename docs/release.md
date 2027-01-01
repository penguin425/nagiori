# Create and verify a release

**English** · [日本語](release.ja.md)

The [CI and release workflow](https://github.com/penguin425/nagiori/actions/workflows/ci.yml) tests and builds nagiori when you push a new tag matching the version in the root `Cargo.toml` prefixed with `v`. After all checks pass, it publishes the archives, checksums and generated release notes to [GitHub Releases](https://github.com/penguin425/nagiori/releases). The workflow uses GitHub's built-in token. You do not need to configure a personal access token.

## Publish a release

1. If the version is changing, update `version` in the `[package]` section of the root `Cargo.toml`. Run `cargo check` to update `Cargo.lock` and include both files in the same pull request.
2. Wait for the pull request checks and all four platform builds to pass, then merge into `main`.
3. Verify the commit you want to release and push a single tag. The example below assumes the package version is `0.5.0-rc.1` and the tag `v0.5.0-rc.1` is still available.

```sh
git switch main
git pull --ff-only origin main
git log -1 --oneline
git tag -a v0.5.0-rc.1 -m "nagiori 0.5.0-rc.1"
git push origin refs/tags/v0.5.0-rc.1
```

A tag such as `v0.4.1` creates a regular release. A tag such as `v0.5.0-rc.1` creates a prerelease that GitHub will exclude from **Latest**. The workflow does not support build metadata such as `+build`.

To test the release process without publishing, open **Actions → CI and release → Run workflow**. Build artifacts remain available in the run's **Artifacts** section for seven days. Creating a tag locally, pushing a branch, opening a pull request, or running the workflow manually or on a schedule never publishes a release.

Publication stops if the tag and version disagree, a check fails, an archive is missing, or the tag moves or disappears during the build. Moving a tag cannot update an existing release. For a temporary failure, inspect any draft left by the interrupted run before retrying in Actions. Use a new version to correct a published release.

Only the tag publish job has write access. After verifying the four build artifacts, it uses GitHub Actions OIDC and Sigstore to sign a build provenance attestation for the four archives and their checksum file. GitHub stores the attestation in the repository. It also attaches the signed bundle as `nagiori-<version>-attestation.jsonl`. Before publication GitHub CLI must verify the repository, signing workflow, tag, source commit, SLSA provenance v1 predicate and hosted runner for each of the five subjects. Failed signing, verification or checksum comparison stops publication. The job never checks out or runs project code.

The rules protecting `main` do not cover tags. Restrict creation, updates and deletion of `v*` tags with GitHub rulesets. An attestation identifies the workflow and source commit. It cannot establish that the code was reviewed or is safe.

## Verify a download

Download the archive for your platform and `nagiori-<version>-SHA256SUMS.txt` from the same release.

Follow the [verification CLI guide](release-verification.md) for a single online or offline check. Obtain the verifier from a trusted source before opening any archive.

### Verify the publisher

For tags published by the updated workflow, use a current [GitHub CLI](https://cli.github.com/manual/gh_attestation_verify) with the verification flags below. In a shell, set `VERSION` to the release number without `v`, `ARCHIVE` to the downloaded archive filename and `COMMIT` to the full approved commit ID obtained independently from a trusted source. Use the commit itself even for an annotated tag.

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

Stop if either verification fails. OS installers and GitHub's automatically generated source archives fall outside the attestation. **v0.4.1 predates attestation support.** No attestations were added retroactively. Its checksums alone cannot authenticate the publisher.

### Check the SHA-256 digest

The filename examples use v0.5.0-rc.1. Substitute your downloaded version.

| Platform | Archive |
|---|---|
| Linux x86-64, built on Ubuntu 24.04 | `nagiori-0.5.0-rc.1-linux-x86_64.tar.gz` |
| Windows x64 | `nagiori-0.5.0-rc.1-windows-x86_64.zip` |
| macOS 13 or later on Apple Silicon | `nagiori-0.5.0-rc.1-macos-arm64.tar.gz` |
| macOS 13 or later on Intel | `nagiori-0.5.0-rc.1-macos-x86_64.tar.gz` |

On Linux, run the following command in your download directory. It checks the archives present there and skips files for other platforms. Confirm that the output lists your archive as `OK`.

```sh
sha256sum --check --ignore-missing nagiori-0.5.0-rc.1-SHA256SUMS.txt
```

On macOS, use `shasum -a 256 nagiori-0.5.0-rc.1-macos-arm64.tar.gz`, substituting the Intel filename if appropriate. In Windows PowerShell, use `Get-FileHash .\nagiori-0.5.0-rc.1-windows-x86_64.zip -Algorithm SHA256`. Compare the result with the corresponding line in the checksum file. **Do not run the binary if the hashes differ.**

### Archive contents

Each platform archive contains the executable and third-party license notices under `nagiori/bin/`, along with the Rust source, tests, [design document](nagiori-design.md) and operating guides. Each release binary includes OpenSSL. Windows also requires a separately obtained Wintun DLL. See the [desktop guide](desktop.md) before use.

For the Cloudflare Worker, download the **Source code** archive from the same release tag or check out that tag in the repository. The `control/` directory is omitted from the platform archives. See [configuration sync](sync.md) for setup and local tests.

## What CI checks

The [workflow](https://github.com/penguin425/nagiori/blob/main/.github/workflows/ci.yml) uses stable Rust. On Linux it checks formatting, runs Clippy and the workspace tests, and exercises loopback networking, local approval, the management console and packaging. Each platform build checks the output of `nagiori --version`. See the [verification record](verification.md) for tests involving live traffic through TUN interfaces.

Packet tests generate synthetic TCP and UDP traffic and malformed inputs. Each property normally runs 256 cases. Every Monday and on manual runs, CI adds 10,000 cases per property using the workflow run ID as the random seed. To reproduce a failure, substitute the seed and case count from the log in the first command below. The second command runs the Python packaging tests.

```sh
NAGIORI_PACKET_SEED=12345 NAGIORI_PACKET_CASES=10000 cargo test --locked -p nagiori-packet tests::properties
python3 -B -m unittest discover -s tests -p 'test_*.py'
```

Release tags and manual runs also require the reusable Worker and sync tests, including local recovery, mTLS enrollment, roles, reports, MFA and notification fallback. Pull requests, tags and manual builds run a native demo and [read-only network preflight](platform-check.md) on each build host. The separate Linux [NAT suite](direct.md) uses temporary tunnels inside isolated namespaces. A test failure blocks the build. A runner without the required kernel features reports an explicit warning and supplies no T14/T15 evidence.

### Dependency audit

`cargo audit` checks `Cargo.lock` on pull requests, pushes to `main`, release tags, manual runs and the weekly schedule. A new vulnerability finding or a failed audit blocks publication.

[RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620) covers `curve25519-dalek 4.1.3`. In that version, only nightly builds enable the affected AVX-512 implementation. CI and release builds follow the advisory's workaround by using stable Rust.

CI reports this specific advisory as a warning and excludes it from the failure criteria only when the compiler is stable and `4.1.3` is the sole version of `curve25519-dalek` in the lockfile. A local `cargo audit` still reports the advisory. Remove the exception when upgrading to a fixed version, `5.1.0` or later.
