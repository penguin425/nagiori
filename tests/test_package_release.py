"""Offline release packaging tests. No network, toolchain or native binaries."""

import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from scripts import package_release as release


class ReleaseVersion(unittest.TestCase):
    def test_tag_must_match_manifest_exactly(self):
        for version in ["0.4.0", "0.5.0-rc.1", "1.0.0-beta-2"]:
            manifest = f'[package]\nversion="{version}"\n'.encode()
            self.assertEqual(release.release_version(manifest, f"v{version}"), version)
            self.assertEqual(release.release_version(manifest), version)
            for tag in [version, "v", "v0.3.0", f"v{version}/other", f"v{version}\n"]:
                with self.assertRaises(ValueError):
                    release.release_version(manifest, tag)

    def test_invalid_or_unsafe_version(self):
        for version in ["01.0.0", "1.2", "1.2.3-01", "1.2.3-rc.", "1.2.3+build", "1.2.3/x"]:
            with self.assertRaises(ValueError):
                release.release_version(f'[package]\nversion="{version}"'.encode())


class Packaging(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.out = self.root / "dist"
        self.fallback = (release.ROOT / release.BORINGTUN).read_bytes()
        self.enterContext(patch.object(release, "ROOT", self.root))
        self.version = "0.5.0-rc.1"
        self.tracked = release.REQUIRED | {
            "tests/sample.py", "crates/policy/Cargo.toml", "src/secret",
            "tests/state.json", "src/pq-secret", "src/admin.ticket",
            "docs/manifest.json", "docs/relay.json", "tests/snapshot.json",
            "tests/pair-server.json", "lab/client.key", "bin/nagiori",
        }
        for path in self.tracked | {"tests/untracked.py", "bin/nagiori.exe"}:
            self.write(path, path.encode())
        self.write(release.BORINGTUN, self.fallback)
        self.write("Cargo.toml", f'[package]\nversion="{self.version}"\n'.encode())
        self.write("vendor/openssl-src/LICENSE", b"license of wrapper")
        self.write("vendor/openssl-src/openssl/LICENSE.txt", b"license of OpenSSL")
        self.write("vendor/tun/src/lib.rs", b"// PUBLIC LICENSE\n// TERMS AND CONDITIONS\nmod error;")
        self.packages = [
            {"name": name, "version": version, "license": spdx, "source": "registry",
             "manifest_path": str(self.root / "vendor" / name / "Cargo.toml")}
            for name, version, spdx in [("openssl-src", "300.6.1+3.6.3", "MIT"),
                                        ("boringtun", "0.7.1", "BSD-3-Clause"),
                                        ("tun", "0.8.17", "WTFPL")]
        ]
        (self.root / "vendor/boringtun").mkdir()
        self.enterContext(patch.object(release.subprocess, "check_output", self.command))

    def write(self, name, data):
        path = self.root / name
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_bytes(data)

    def command(self, args, cwd):
        self.assertEqual(cwd, self.root)
        if args[0] == "git":
            return "".join(f"100644 0123 0\t{p}\0" for p in self.tracked).encode()
        self.assertEqual(args[:2], ["cargo", "metadata"])
        self.assertIn("--locked", args)
        self.assertEqual(args[args.index("--features") + 1], "vendored-openssl")
        self.assertEqual(args[args.index("--filter-platform") + 1], self.target)
        return json.dumps({"packages": self.packages}).encode()

    def build(self, target="x86_64-unknown-linux-gnu", version=None):
        self.target = target
        binary = "nagiori.exe" if "windows" in target else "nagiori"
        return release.package(target, version or self.version, self.root / "bin" / binary, self.out)

    def test_all_platforms(self):
        for target, archive in [
            ("x86_64-unknown-linux-gnu", "linux-x86_64.tar.gz"),
            ("x86_64-pc-windows-msvc", "windows-x86_64.zip"),
            ("aarch64-apple-darwin", "macos-arm64.tar.gz"),
            ("x86_64-apple-darwin", "macos-x86_64.tar.gz"),
        ]:
            with self.subTest(target=target):
                path = self.build(target)
                self.assertEqual(path.name, "nagiori-0.5.0-rc.1-" + archive)
                exe = "nagiori/bin/nagiori"
                if archive.endswith(".zip"):
                    exe += ".exe"
                    with zipfile.ZipFile(path) as z:
                        files = {i.filename: z.read(i) for i in z.infolist()}
                        self.assertEqual(z.getinfo(exe).external_attr >> 16, 0o100755)
                else:
                    with tarfile.open(path) as t:
                        self.assertTrue(all(i.isfile() for i in t))
                        files = {i.name: t.extractfile(i).read() for i in t}
                        self.assertEqual(t.getmember(exe).mode, 0o755)
                notices = "nagiori/bin/THIRD-PARTY-NOTICES.txt"
                expected = release.REQUIRED | {"tests/sample.py", "crates/policy/Cargo.toml"}
                self.assertEqual(set(files), {"nagiori/" + n for n in expected} | {exe, notices})
                self.assertEqual(files[exe], exe.removeprefix("nagiori/").encode())
                for text in [b"OpenSSL 3.6.3", b"license of OpenSSL", b"license of wrapper",
                             b"2019 Cloudflare", b"TERMS AND CONDITIONS"]:
                    self.assertIn(text, files[notices])
                self.assertEqual(b"Wintun is not included" in files[notices], "windows" in target)
                self.assertEqual(path.read_bytes(), self.build(target).read_bytes())

    def test_invalid_or_different_cargo_version(self):
        for bad in ["v0.5.0-rc.1", "0.5.0", "0.5.0-../../bad"]:
            with self.assertRaises(ValueError):
                self.build(version=bad)

    def test_unknown_license_or_version_fails_closed(self):
        self.packages[1]["version"] = "0.8.0"
        with self.assertRaisesRegex(ValueError, "no license text"):
            self.build()

    def test_untracked_required_file(self):
        self.tracked.remove("SECURITY.md")
        with self.assertRaisesRegex(ValueError, "SECURITY.md"):
            self.build()

    def test_unsafe_path(self):
        self.tracked.add("src/offers/credential.rs")
        with self.assertRaisesRegex(ValueError, "unsafe release input"):
            self.build()

    def test_linked_source_directory(self):
        try:
            (self.root / "tests/link").symlink_to(self.root / "src", target_is_directory=True)
        except OSError as error:
            self.skipTest(f"symlink unavailable: {error}")
        self.tracked.add("tests/link/main.rs")
        with self.assertRaisesRegex(ValueError, "linked input"):
            self.build()
