"""Offline policy tests with a controlled GitHub CLI verification decision."""

import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from scripts import verify_release as verifier


class ReleaseVerification(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.downloads = self.root / "two words"
        self.downloads.mkdir()
        self.version = "0.5.0-rc.1"
        self.commit = "1a" * 20
        base = "nagiori-0.5.0-rc.1-"
        self.archives = []
        self.lines = []
        for suffix in ("linux-x86_64.tar.gz", "windows-x86_64.zip",
                       "macos-arm64.tar.gz", "macos-x86_64.tar.gz"):
            file = self.downloads / (base + suffix)
            content = suffix.encode()
            file.write_bytes(content)
            self.archives.append(file)
            self.lines.append(hashlib.sha256(content).hexdigest() + "  " + file.name + "\n")
        self.checksum = self.downloads / (base + "SHA256SUMS.txt")
        self.checksum.write_bytes("".join(self.lines).encode())
        self.bundle = self.downloads / (base + "attestation.jsonl")
        self.bundle.write_bytes(b"test bundle")
        self.trust = self.root / "trust.jsonl"
        self.trust.write_bytes(b"test root")
        self.gh = str(self.root / "tools" / "gh")
        self.which = self.enterContext(patch.object(verifier.shutil, "which", return_value=self.gh))
        self.run = self.enterContext(patch.object(verifier.subprocess, "run", side_effect=self.command))
        self.calls = []
        self.offline = False

    def command(self, args, **kwargs):
        name = Path(args[3]).name
        cwd = kwargs["cwd"]
        self.assertNotEqual(cwd, self.downloads)
        self.assertEqual(args[:4], [self.gh, "attestation", "verify", str(cwd / name)])
        self.assertEqual((cwd / name).read_bytes(), (self.downloads / name).read_bytes())
        expected = {
            "--repo": "penguin425/nagiori",
            "--signer-workflow": "penguin425/nagiori/.github/workflows/ci.yml",
            "--source-digest": self.commit,
            "--source-ref": "refs/tags/v0.5.0-rc.1",
            "--predicate-type": "https://slsa.dev/provenance/v1",
        }
        if self.offline:
            expected["--bundle"] = str(cwd / "bundle.jsonl")
            expected["--custom-trusted-root"] = str(cwd / "trusted-root.jsonl")
            self.assertEqual((cwd / "bundle.jsonl").read_bytes(), self.bundle.read_bytes())
            self.assertEqual((cwd / "trusted-root.jsonl").read_bytes(), self.trust.read_bytes())
            self.assertNotIn("GH_TOKEN", kwargs["env"])
            self.assertEqual(kwargs["env"]["GH_CONFIG_DIR"], str(cwd / "gh-config"))
        self.assertEqual(kwargs["env"]["GH_HOST"], "github.com")
        self.assertTrue(kwargs["check"])
        self.assertFalse(kwargs.get("shell"))
        self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
        self.assertEqual(args.count("--deny-self-hosted-runners"), 1)
        self.assertEqual(len(args), 5 + 2 * len(expected))
        for key, value in expected.items():
            self.assertEqual(args[args.index(key) + 1], value)
        self.calls.append(name)

    def test_verifies_every_requested_archive_and_the_index(self):
        end = verifier.verify(self.version, self.commit, self.archives)
        self.assertEqual(self.calls, [self.checksum.name] + sorted(p.name for p in self.archives))
        self.assertEqual(end["sha256"], {
            p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in [self.checksum, *self.archives]
        })
        self.assertFalse(end["offline"])
        self.assertTrue(end["verified"])
        self.assertFalse(self.run.call_args.kwargs["cwd"].exists())

    def test_full_sha256_source_commit_is_pinned_without_truncation(self):
        self.commit = "ab" * 32
        result = verifier.verify(self.version, self.commit, self.archives[:1])
        self.assertEqual(result["commit"], self.commit)
        self.assertEqual(self.calls, [self.checksum.name, self.archives[0].name])

    def test_offline_uses_only_requested_platform_and_pinned_inputs(self):
        self.offline = True
        for other in self.archives[1:]:
            other.unlink()
        with patch.dict(os.environ, GH_TOKEN="unused", GH_HOST="example.invalid"):
            result = verifier.verify(self.version, self.commit, self.archives[:1], self.bundle, self.trust)
        self.assertTrue(result["offline"])
        self.assertEqual(self.calls, [self.checksum.name, self.archives[0].name])

    def test_missing_offline_input_never_falls_back_to_online_lookup(self):
        for bundle, root in [(None, self.trust), (self.bundle, None),
                             (self.bundle, self.bundle), (self.checksum, self.trust)]:
            with self.assertRaises(ValueError):
                verifier.verify(self.version, self.commit, self.archives, bundle, root)
        self.trust.unlink()
        with self.assertRaises(OSError):
            verifier.verify(self.version, self.commit, self.archives, self.bundle, self.trust)
        self.run.assert_not_called()

    def test_unsigned_or_failed_verification_never_parses_the_checksum(self):
        for error in (subprocess.CalledProcessError(1, "gh"), subprocess.TimeoutExpired("gh", 120)):
            for which in (0, 1):
                with self.subTest(failing_file=which, error=type(error)):
                    self.run.side_effect = [None] * which + [error]
                    with patch.object(verifier, "checksums") as parse, self.assertRaisesRegex(ValueError, "provenance"):
                        verifier.verify(self.version, self.commit, self.archives[:1])
                    parse.assert_not_called()

    def test_untrusted_input_names_and_short_source_refs(self):
        a = self.archives[0]
        for version in ("0.5.0-01", "v1.2.3", "1.2", "1.0.0+build", "../1.2.3", "1.2.3\n"):
            with self.assertRaisesRegex(ValueError, "X.Y.Z"):
                verifier.verify(version, self.commit, [a])
        for commit in ("a" * 7, "a" * 39, "1" * 41, "a" * 63, "1" * 65, "A" * 64,
                       "HEAD", "g" * 40, self.commit + "\n"):
            with self.assertRaisesRegex(ValueError, "commit"):
                verifier.verify(self.version, commit, [a])
        for files in ([], [a, a], [self.checksum], [a.with_suffix(".exe")],
                      [a, self.root / self.archives[1].name], [a.with_name(a.name.replace("0.5", "0.4"))]):
            with self.assertRaises(ValueError):
                verifier.verify(self.version, self.commit, files)
        self.run.assert_not_called()

    def test_valid_attestations_alone_cannot_override_the_checksum(self):
        self.archives[0].write_bytes(b"different archive from a separate build")
        with self.assertRaisesRegex(ValueError, "mismatch"):
            verifier.verify(self.version, self.commit, self.archives[:1])
        self.assertEqual(len(self.calls), 2)

    def test_index_must_be_the_complete_unambiguous_release_listing(self):
        valid = "".join(self.lines)
        names = {p.name for p in self.archives}
        for malformed in ("", valid[:-1], valid + self.lines[0], "".join(self.lines[:-1]),
                          valid.replace("  ", " *"), valid.replace("\n", "\r\n"),
                          valid.replace("linux-", "../linux-"), valid.replace("0.5", "0.4"),
                          valid.replace(self.archives[1].name, self.archives[0].name), "g" + valid[1:]):
            with self.subTest(index=malformed[:65]), self.assertRaises(ValueError):
                verifier.checksums(malformed.encode(), names)

    def test_changed_input_discarded_even_after_gh_succeeds(self):
        def replace_file(args, **kwargs):
            self.command(args, **kwargs)
            if len(self.calls) == 2:
                self.archives[0].write_bytes(b"post-check replacement")

        self.run.side_effect = replace_file
        with self.assertRaisesRegex(ValueError, "changed"):
            verifier.verify(self.version, self.commit, self.archives[:1])

    def test_small_input_limits_apply_before_gh(self):
        for bad in (b"", bytes(4097)):
            self.checksum.write_bytes(bad)
            with self.assertRaises(ValueError):
                verifier.verify(self.version, self.commit, self.archives)
        self.run.assert_not_called()

    def test_rejects_links_to_files_and_directories(self):
        archive = self.archives[0]
        try:
            directory = self.root / "linked"
            directory.symlink_to(self.downloads, target_is_directory=True)
        except OSError as error:
            self.skipTest(f"symlink unavailable: {error}")
        with self.assertRaisesRegex(ValueError, "linked"):
            verifier.verify(self.version, self.commit, [directory / archive.name])
        archive.unlink()
        archive.symlink_to(self.bundle)
        with self.assertRaisesRegex(ValueError, "linked"):
            verifier.verify(self.version, self.commit, [archive])
        archive.unlink()
        archive.hardlink_to(self.bundle)
        with self.assertRaisesRegex(ValueError, "single-link"):
            verifier.verify(self.version, self.commit, [archive])
        self.run.assert_not_called()

    def test_missing_or_relative_gh(self):
        for path in (None, "./gh"):
            self.which.return_value = path
            with self.assertRaisesRegex(ValueError, "GitHub CLI"):
                verifier.verify(self.version, self.commit, self.archives)
        self.run.assert_not_called()


class CommandLine(unittest.TestCase):
    def test_fails_without_gh_no_success_output(self):
        result = subprocess.run(
            [sys.executable, "-I", verifier.__file__, "--version", "1.0.0", "--commit", "a" * 40,
             "nagiori-1.0.0-linux-x86_64.tar.gz"],
            capture_output=True, env={**os.environ, "PATH": ""}, timeout=10,
        )
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"GitHub CLI", result.stderr)
