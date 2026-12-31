"""Check downloaded nagiori archives against GitHub's signed build provenance.

Run this trusted, standalone script with Python 3.11+ in isolated mode.
See docs/release-verification.md for the trust assumptions and offline setup.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile


REPO = "penguin425/nagiori"
WORKFLOW = REPO + "/.github/workflows/ci.yml"
PLATFORMS = (
    "linux-x86_64.tar.gz",
    "windows-x86_64.zip",
    "macos-arm64.tar.gz",
    "macos-x86_64.tar.gz",
)
NUMBER = r"(?:0|[1-9][0-9]*)"
IDENTIFIER = rf"(?:{NUMBER}|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
VERSION = rf"{NUMBER}\.{NUMBER}\.{NUMBER}(?:-{IDENTIFIER}(?:\.{IDENTIFIER})*)?"


def read_input(path, limit, destination=None):
    """Hash one regular input and optionally keep its exact bytes for gh."""
    if ".." in path.parts:
        raise ValueError("use paths without parent traversal")
    for entry in (*reversed(path.parents), path):
        info = entry.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError("linked input or directory")
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not 0 < info.st_size <= limit:
        raise ValueError("expected a nonempty, regular, single-link input within the size limit")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    digest = hashlib.sha256()
    with os.fdopen(os.open(path, flags), "rb") as source:
        if not os.path.samestat(info, os.fstat(source.fileno())):
            raise ValueError("input changed before opening")
        remaining = info.st_size
        while remaining:
            chunk = source.read(min(remaining, 1024 * 1024))
            if not chunk:
                raise ValueError("input truncated during read")
            remaining -= len(chunk)
            digest.update(chunk)
            if destination is not None:
                destination.write(chunk)
        if source.read(1):
            raise ValueError("input grew during read")
    return digest.hexdigest()


def checksums(data, names):
    """Accept only the four exact GNU sha256sum records from the workflow."""
    result = {}
    for line in data.splitlines(keepends=True):
        match = re.fullmatch(rb"([0-9a-f]{64})  ([a-zA-Z0-9_.-]+)\n", line)
        if not match:
            raise ValueError("malformed SHA256SUMS record")
        digest, name = (part.decode("ascii") for part in match.groups())
        if name not in names or name in result:
            raise ValueError("unexpected or duplicate SHA256SUMS entry")
        result[name] = digest
    if result.keys() != names:
        raise ValueError("incomplete SHA256SUMS file")
    return result


def attest(gh, directory, name, ref, commit, offline):
    # Treat gh's exit status as the verification decision. Suppress partial
    # successes and untrusted attestation metadata on both output streams.
    command = [
        gh, "attestation", "verify", str(directory / name),
        "--repo", REPO, "--signer-workflow", WORKFLOW,
        "--source-ref", ref, "--source-digest", commit,
        "--predicate-type", "https://slsa.dev/provenance/v1",
        "--deny-self-hosted-runners",
    ]
    env = dict(os.environ, GH_HOST="github.com", GH_PROMPT_DISABLED="1",
               GH_NO_UPDATE_NOTIFIER="1", GH_NO_EXTENSION_UPDATE_NOTIFIER="1")
    if offline:
        command.extend(["--bundle", str(directory / "bundle.jsonl"),
                        "--custom-trusted-root", str(directory / "trusted-root.jsonl")])
        env["GH_CONFIG_DIR"] = str(directory / "gh-config")
        for key in ("GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN"):
            env.pop(key, None)
    try:
        subprocess.run(command, cwd=directory, env=env, check=True, timeout=120,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        raise ValueError(f"provenance verification failed for {name}. Check gh support, trust and inputs") from error


def verify(version, commit, archives, bundle=None, trusted_root=None):
    if len(version) > 180 or not re.fullmatch(VERSION, version):
        raise ValueError("expected X.Y.Z or X.Y.Z-prerelease without v")
    # Accept complete Git object IDs for both repository formats. Pass the
    # entire approved ID to gh, including all 64 digits on SHA-256 repos.
    if not re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", commit):
        raise ValueError("expected the full lowercase GitHub commit SHA")
    if (bundle is None) != (trusted_root is None):
        raise ValueError("offline verification requires both --bundle and --trusted-root")
    prefix = f"nagiori-{version}-"
    ref = f"refs/tags/v{version}"
    names = {prefix + platform for platform in PLATFORMS}
    selected = {path.name for path in archives}
    if not archives or len(selected) != len(archives) or not selected <= names:
        raise ValueError("expected distinct official nagiori archives for the specified version")
    folder = archives[0].parent
    if any(path.parent != folder for path in archives):
        raise ValueError("put all requested archives in the same directory")
    checksum = prefix + "SHA256SUMS.txt"
    inputs = {checksum: (folder / checksum, 4096)}
    for path in archives:
        inputs[path.name] = (path, 2**31)
    if bundle is not None:
        if bundle.name != prefix + "attestation.jsonl" or bundle == trusted_root:
            raise ValueError("expected the versioned attestation bundle and an independent trusted root")
        inputs["bundle.jsonl"] = (bundle, 16 * 1024 * 1024)
        inputs["trusted-root.jsonl"] = (trusted_root, 16 * 1024 * 1024)

    gh = shutil.which("gh.exe" if os.name == "nt" else "gh")
    if not gh or not Path(gh).is_absolute():
        raise ValueError("install a current GitHub CLI in a trusted absolute PATH directory")
    with tempfile.TemporaryDirectory(prefix="nagiori-verify-") as tmp:
        directory = Path(tmp).absolute()
        # gh and the checksum parser must consume the same bytes, even if
        # a download is still being updated in the original directory.
        digests = {}
        for name, (path, limit) in inputs.items():
            with (directory / name).open("xb") as dest:
                digests[name] = read_input(path, limit, dest)
        for name in [checksum, *sorted(selected)]:
            attest(gh, directory, name, ref, commit, bundle is not None)
        expected = checksums((directory / checksum).read_bytes(), names)
        for name in selected:
            if digests[name] != expected[name]:
                raise ValueError(f"SHA-256 mismatch for {name}")
        for name, (path, limit) in inputs.items():
            if read_input(path, limit) != digests[name]:
                raise ValueError("input changed during verification")
    return {"verified": True, "repository": REPO, "workflow": WORKFLOW,
            "ref": ref, "commit": commit, "offline": bundle is not None, "sha256": digests}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--version", required=True, help="release version without v")
    parser.add_argument("--commit", required=True, help="independently approved full GitHub commit SHA")
    parser.add_argument("--bundle", type=Path, help="release attestation bundle for offline use")
    parser.add_argument("--trusted-root", type=Path, help="independently trusted Sigstore root for offline use")
    parser.add_argument("archives", type=Path, nargs="+", help="one or more downloaded platform archives")
    try:
        print(json.dumps(verify(**vars(parser.parse_args())), sort_keys=True))
    except (ValueError, OSError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
