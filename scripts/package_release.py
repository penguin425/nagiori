"""Package a prebuilt nagiori binary from a release checkout (Python 3.11+)."""

import argparse
import gzip
import io
import json
from pathlib import Path
import re
import stat
import subprocess
import tarfile
import tempfile
import tomllib
import zipfile

ROOT = Path(__file__).resolve().parents[1]
TARGETS = {
    "x86_64-unknown-linux-gnu": "linux-x86_64",
    "x86_64-pc-windows-msvc": "windows-x86_64",
    "aarch64-apple-darwin": "macos-arm64",
    "x86_64-apple-darwin": "macos-x86_64",
}
BORINGTUN = "scripts/licenses/boringtun-0.7.1.txt"
REQUIRED = {
    "Cargo.toml", "Cargo.lock", "LICENSE", "README.md", "SECURITY.md",
    "README.ja.md", "SECURITY.ja.md", "CONTRIBUTING.md", "CHANGELOG.md",
    "ui/manage.html", "ui/manage.css", "ui/manage.js",
    "src/main.rs", "ui/app.js", "ui/index.html", "ui/style.css",
    "docs/nagiori-design.md", "docs/nagiori-design.pdf", "docs/console.png",
    "docs/nagiori-design.ja.md", "docs/nagiori-design.ja.pdf", "docs/console.ja.png",
    "crates/policy/examples/network.json", "scripts/package_release.py",
    "scripts/path_metrics.py", "scripts/verify_release.py", "scripts/platform_check.py",
    "scripts/edge_check.py", "tests/nat_acceptance.py", "tests/platform_preflight.py",
    "tests/desktop_lifecycle.py", BORINGTUN,
}
SOURCE_TYPES = {
    "src": {".rs", ".ps1"},
    "crates": {".rs", ".py", ".md"},
    "docs": {".md"},
    "tests": {".rs", ".py"},
}


def regular(path):
    """Reject links, Windows reparse points and special files before reading."""
    for item in (path, *path.parents):
        attrs = item.lstat()
        if stat.S_ISLNK(attrs.st_mode) or getattr(attrs, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError(f"linked input: {item}")
    if not path.is_file():
        raise ValueError(f"not a regular file: {path}")
    return path


def source_files():
    # Git alone isn't sufficient: even force-added state and credentials must
    # stay out. Only the public policy example is allowed to contain JSON.
    index = subprocess.check_output(["git", "ls-files", "--stage", "-z"], cwd=ROOT)
    files = {}
    for entry in index.decode().rstrip("\0").split("\0"):
        details, name = entry.split("\t", 1)
        path = Path(name)
        folder = path.parts[0]
        if not (name in REQUIRED or name in {".gitignore", ".gitattributes"}
                or path.suffix in SOURCE_TYPES.get(folder, ())
                or folder == "crates" and path.name == "Cargo.toml"):
            continue
        if (details.split()[0] not in {"100644", "100755"}
                or not re.fullmatch(r"[a-zA-Z0-9_./-]+", name)
                or path.is_absolute() or ".." in path.parts
                or any(p.lower().startswith(("pair-", ".env", "secret", "pq-secret", "offers"))
                       for p in path.parts)):
            raise ValueError(f"unsafe release input: {name}")
        files[name] = regular(ROOT / path).read_bytes()
    missing = REQUIRED - files.keys()
    if missing:
        raise ValueError(f"missing tracked release files: {sorted(missing)}")
    return files


def license_texts(pkg, files):
    name = pkg["name"]
    root = Path(pkg["manifest_path"]).parent
    paths = {p for p in root.iterdir() if p.is_file()
             and p.name.upper().startswith(("LICENSE", "LICENCE", "COPYING", "UNLICENSE"))}
    if pkg.get("license_file"):
        license_file = Path(pkg["license_file"])
        if license_file.is_absolute() or ".." in license_file.parts:
            raise ValueError(f"license outside crate: {name}")
        paths.add(root / license_file)
    # The BSD-3-Clause license lives at the upstream repository root, outside
    # the boringtun subcrate (Cloudflare commit 051c9d47dc9c5cb36e461b7d36dcd673820dc98b).
    if not paths and (name, pkg["version"], pkg["license"]) == ("boringtun", "0.7.1", "BSD-3-Clause"):
        return {BORINGTUN: files[BORINGTUN].decode()}
    if not paths and name == "tun" and pkg["license"] == "WTFPL":
        header, sep, _ = regular(root / "src/lib.rs").read_text(encoding="utf-8").partition("\nmod error;")
        if sep and "PUBLIC LICENSE" in header and "TERMS AND CONDITIONS" in header:
            return {"src/lib.rs (license header)": header}
    if not paths:
        raise ValueError(f"no license text for {name} {pkg['version']}")
    paths.update(p for p in root.iterdir() if p.is_file()
                 and p.name.upper().startswith(("NOTICE", "COPYRIGHT")))
    if name == "openssl-src":
        paths.add(root / "openssl/LICENSE.txt")
    return {p.relative_to(root).as_posix(): regular(p).read_text(encoding="utf-8")
            for p in sorted(paths)}


def notices(target, version, files):
    meta = subprocess.check_output([
        "cargo", "metadata", "--format-version", "1", "--locked",
        "--filter-platform", target, "--features", "vendored-openssl",
    ], cwd=ROOT)
    packages = [p for p in json.loads(meta)["packages"] if p["source"]]
    openssl = next((p["version"].partition("+")[2] for p in packages
                    if p["name"] == "openssl-src"), "")
    if not openssl:
        raise ValueError("expected vendored OpenSSL in Cargo metadata")
    lines = [
        f"Third-party notices for nagiori {version}, {target}",
        "WireGuard is a registered trademark of Jason A. Donenfeld.",
        f"Includes OpenSSL {openssl}. Copyright The OpenSSL Project Authors. Apache-2.0.",
    ]
    if "windows" in target:
        lines.append("Wintun is not included. Obtain it separately from https://www.wintun.net/ and review its license.")
    for pkg in sorted(packages, key=lambda p: (p["name"], p["version"])):
        lines.extend(["", "=" * 72, f"{pkg['name']} {pkg['version']}   {pkg['license'] or 'see below'}",
                      pkg.get("repository") or ""])
        for label, text in license_texts(pkg, files).items():
            if not text.strip():
                raise ValueError(f"empty license text for {pkg['name']}: {label}")
            lines.extend([f"\n--- {label} ---", text])
    return "\n".join(lines).encode()


def archive(path, files, executable):
    if path.suffix == ".zip":
        with zipfile.ZipFile(path, "w") as out:
            for name, data in sorted(files.items()):
                entry = zipfile.ZipInfo("nagiori/" + name)
                entry.create_system = 3
                entry.external_attr = (0o100755 if name == executable else 0o100644) << 16
                out.writestr(entry, data, zipfile.ZIP_DEFLATED, compresslevel=5)
    else:
        with gzip.GzipFile(path, "wb", compresslevel=5, mtime=0) as gz, tarfile.open(fileobj=gz, mode="w") as out:
            for name, data in sorted(files.items()):
                entry = tarfile.TarInfo("nagiori/" + name)
                entry.mode = 0o755 if name == executable else 0o644
                entry.size = len(data)
                out.addfile(entry, io.BytesIO(data))


def release_version(manifest, tag=None):
    """Use one safe version for GitHub outputs, filenames and the release tag."""
    version = tomllib.loads(manifest.decode())["package"]["version"]
    number = r"(?:0|[1-9][0-9]*)"
    identifier = rf"(?:{number}|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
    if not re.fullmatch(rf"{number}\.{number}\.{number}(?:-{identifier}(?:\.{identifier})*)?", version):
        raise ValueError("expected X.Y.Z or X.Y.Z-prerelease in Cargo.toml")
    if tag is not None and tag != f"v{version}":
        raise ValueError(f"release tag must be v{version}")
    return version


def package(target, version, binary, output):
    platform = TARGETS[target]
    windows = platform.startswith("windows")
    executable = "bin/nagiori.exe" if windows else "bin/nagiori"
    files = source_files()
    if version != release_version(files["Cargo.toml"]):
        raise ValueError("expected the Cargo.toml package version without 'v'")
    if binary.name != Path(executable).name or not regular(binary).stat().st_size:
        raise ValueError(f"expected nonempty {Path(executable).name} binary")
    files[executable] = binary.read_bytes()
    files["bin/THIRD-PARTY-NOTICES.txt"] = notices(target, version, files)
    output.mkdir(parents=True, exist_ok=True)
    suffix = ".zip" if windows else ".tar.gz"
    destination = output / f"nagiori-{version}-{platform}{suffix}"
    with tempfile.TemporaryDirectory(dir=output) as tmp:
        staged = Path(tmp) / destination.name
        archive(staged, files, executable)
        staged.replace(destination)
    return destination


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True, choices=TARGETS)
    parser.add_argument("--version", required=True)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    try:
        print(package(**vars(parser.parse_args())))
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.error(str(error))
