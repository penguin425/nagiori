"""Run the release job's Bash gates with disposable inputs and a recording gh.

The test never calls GitHub, issues credentials or signs anything. The test
double simulates the result of each attestation check and the tag lookup.
"""

import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest


WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"
REPO = "penguin425/nagiori"
COMMIT = "a1" * 20
VERSION = "0.5.0-rc.1"
TAG = "v" + VERSION
BASE = "nagiori-" + VERSION + "-"
ARCHIVES = {
    "x86_64-unknown-linux-gnu": BASE + "linux-x86_64.tar.gz",
    "x86_64-pc-windows-msvc": BASE + "windows-x86_64.zip",
    "aarch64-apple-darwin": BASE + "macos-arm64.tar.gz",
    "x86_64-apple-darwin": BASE + "macos-x86_64.tar.gz",
}
SUMS = BASE + "SHA256SUMS.txt"
BUNDLE = BASE + "attestation.jsonl"
SUBJECTS = {*ARCHIVES.values(), SUMS}

FAKE_GH = r"""#!/bin/bash
set -eu
{ printf '%s' "$1"; printf '\t%s' "${@:2}"; printf '\n'; } >> "$LOG"
case "$1" in
  attestation)
    [[ "$2" == verify && -f "$3" && "$3" != "$REJECT" ]]
    ;;
  api)
    case "$2" in
      "repos/$GH_REPO/git/ref/tags/$TAG") echo "$REF" ;;
      "repos/$GH_REPO/git/tags/$OBJECT") echo "commit $RESOLVED" ;;
      *) exit 2 ;;
    esac
    ;;
  release) [[ "$2" == create ]] ;;
  *) exit 2 ;;
esac
"""


@unittest.skipUnless(WORKFLOWS.exists(), "platform archives omit GitHub workflows")
@unittest.skipUnless(sys.platform.startswith("linux"), "publish runs on a Linux runner")
class PublishGate(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        workflow = (WORKFLOWS / "ci.yml").read_text()
        cls.build = workflow.split("\n  build:\n", 1)[1].split("\n  control:\n", 1)[0]
        cls.control, cls.publish = workflow.split("\n  control:\n", 1)[1].split("\n  publish:\n", 1)
        # Extract the literal blocks at the workflow's step indentation.
        blocks = re.findall(r"^        run: \|\n((?:          .*\n?)+)", cls.publish, re.MULTILINE)
        cls.stage, cls.verify, cls.upload = map(textwrap.dedent, blocks)

    @unittest.skipUnless(shutil.which("jq"), "Linux build runner uses jq")
    def test_native_preflight_and_linux_nat_failure_handling(self):
        native = self.build.split("      - name: Check native demo", 1)[1].split("      - name:", 1)[0]
        self.assertIn('python -I tests/platform_preflight.py "$binary"', native)
        self.assertNotIn("if:", native)
        blocks = re.findall(r"^        run: \|\n((?:          .*\n?)+)", self.build, re.MULTILINE)
        script, = (textwrap.dedent(block) for block in blocks if "tests/nat_acceptance.py" in block)
        self.assertIn("--loss --negative", script)
        self.assertIn("--double-nat", script)
        # A single-hop record cannot stand in for the two-hop run.
        passed = '{"result":"pass","checks":{"T14":"pass","T15":"pass"},"loss":true,"negative":true,"double_nat":false}'
        # Only an explicit missing kernel capability may produce a warning.
        for status, report, expected in (
            (0, passed, True),
            (0, '{"result":"pass"}', False),
            (0, passed.replace('"T15":"pass"', '"T15":"fail"'), False),
            (1, '{"result":"fail"}', False),
            (2, '{"result":"unavailable","reason":"namespace_preflight"}', True),
            (2, '{"result":"unavailable","reason":"tun_unavailable"}', True),
            (2, '{"result":"unavailable","reason":"binary_unavailable"}', False),
            (2, "", False),
        ):
            with self.subTest(report=report), tempfile.TemporaryDirectory() as tmp:
                summary = Path(tmp) / "summary"
                cmd = """python() {
                    if [[ " $* " == *" --double-nat "* ]]; then
                        echo "${REPORT/false/true}"
                    else
                        echo "$REPORT"
                    fi
                    return "$STATUS"
                }
                """ + script
                proc = subprocess.run(["/bin/bash", "-eo", "pipefail", "-c", cmd], timeout=5,
                                      env=dict(TARGET="linux", REPORT=report, STATUS=str(status),
                                               GITHUB_STEP_SUMMARY=str(summary)), capture_output=True)
                self.assertEqual(proc.returncode == 0, expected, proc.stderr)
                self.assertEqual(summary.exists(), status == 2 and expected)
                if status == 0 and expected:
                    self.assertEqual(proc.stdout.splitlines(), [passed.encode(), passed.replace("false", "true").encode()])

    def test_reusable_control_tests_and_signing_are_prerequisites(self):
        control = (WORKFLOWS / "notifications.yml").read_text()
        self.assertIn("\n  workflow_call:\n", control)
        self.assertIn("npm test", control)
        self.assertIn("npm run test:d1", control)
        self.assertIn("uses: ./.github/workflows/notifications.yml", self.control)
        self.assertIn("github.ref_type == 'tag'", self.control)
        self.assertIn("needs: [version, audit, test, build, control]", self.publish)
        self.assertIn("github.event.created && !github.event.deleted", self.publish)
        self.assertNotIn("always()", self.publish)
        self.assertNotIn("continue-on-error", self.publish)
        self.assertNotIn("actions/checkout", self.publish)
        self.assertIn("digest-mismatch: error", self.publish)
        self.assertRegex(self.publish, r"id: provenance\n        uses: actions/attest@[a-f0-9]{40}\b")
        self.assertIn("subject-path: release/*", self.publish)
        self.assertIn("BUNDLE: ${{ steps.provenance.outputs.bundle-path }}", self.publish)
        self.assertLess(self.publish.index("actions/attest@"), self.publish.index("gh attestation verify"))
        self.assertEqual(self.publish.count("working-directory: release"), 2)

    def exercise(self, *, failure=None, reject="", bundle="ok", tamper=False,
                 tag=TAG, sha=COMMIT, annotated=False, resolved=COMMIT):
        with tempfile.TemporaryDirectory(prefix="nagiori gate ") as tmp:
            root = Path(tmp).resolve()
            release = root / "release"
            tools = root / "bin"
            tools.mkdir()
            # Do not inherit a runner's token, executable search path or gh configuration.
            for tool in ("mkdir", "mv", "cp", "sha256sum"):
                (tools / tool).symlink_to(shutil.which(tool))
            gh = tools / "gh"
            gh.write_text(FAKE_GH)
            gh.chmod(0o700)
            log = root / "commands"
            log.touch()
            fixture = root / "fixture.jsonl"
            fixture.write_bytes(b'{"test":true}\n')
            sums = {}
            for target, name in ARCHIVES.items():
                package = root / "dist" / ("package-" + target)
                package.mkdir(parents=True)
                content = target.encode()
                (package / name).write_bytes(content)
                (package / (BASE + "unexpected")).write_bytes(b"exclude")
                sums[name] = hashlib.sha256(content).hexdigest()
            obj = "ef" * 20
            env = dict(PATH=str(tools), LOG=str(log), GH_REPO=REPO, VERSION=VERSION,
                       TAG=tag, COMMIT=COMMIT, GITHUB_SHA=sha, REJECT=reject,
                       BUNDLE=str(fixture), OBJECT=obj, RESOLVED=resolved,
                       REF="tag " + obj if annotated else "commit " + resolved)
            for step, script in [("stage", self.stage), ("verify", self.verify), ("upload", self.upload)]:
                if step == "verify":
                    self.assertEqual({p.name for p in release.iterdir()}, SUBJECTS)
                    lines = (release / SUMS).read_text().splitlines()
                    self.assertCountEqual(lines, [f"{digest}  {name}" for name, digest in sums.items()])
                    if tamper:
                        (release / ARCHIVES["x86_64-pc-windows-msvc"]).write_bytes(b"replaced")
                    if bundle == "missing":
                        fixture.unlink()
                    elif bundle == "empty":
                        fixture.write_bytes(b"")
                    elif bundle == "linked":
                        target = fixture.rename(root / "link-target")
                        fixture.symlink_to(target)
                proc = subprocess.run(["/bin/bash", "-eo", "pipefail", "-c", script], env=env,
                                      cwd=root if step == "stage" else release, timeout=10,
                                      text=True, capture_output=True)
                if proc.returncode:
                    self.assertEqual(step, failure, proc.stderr)
                    break
            else:
                self.assertIsNone(failure, f"expected {failure} to fail")
                self.assertEqual((release / BUNDLE).read_bytes(), fixture.read_bytes())
            calls = [line.split("\t") for line in log.read_text().splitlines()]
            if failure:
                self.assertNotIn("release", [c[0] for c in calls])
            return calls

    def test_each_subject_is_verified_before_rechecking_tag_and_publishing_bundle(self):
        for annotated in (False, True):
            with self.subTest(annotated=annotated):
                calls = self.exercise(annotated=annotated)
                checks = calls[:5]
                self.assertCountEqual([cmd[2] for cmd in checks], SUBJECTS)
                for cmd in checks:
                    self.assertEqual(cmd[:2], ["attestation", "verify"])
                    self.assertEqual(cmd[3:], [
                        "--bundle", BUNDLE, "--repo", REPO,
                        "--signer-workflow", REPO + "/.github/workflows/ci.yml",
                        "--source-ref", "refs/tags/" + TAG, "--source-digest", COMMIT,
                        "--predicate-type", "https://slsa.dev/provenance/v1",
                        "--deny-self-hosted-runners",
                    ])
                self.assertEqual([cmd[0] for cmd in calls[5:-1]], ["api"] * (2 if annotated else 1))
                create = calls[-1]
                self.assertEqual(create[:3], ["release", "create", TAG])
                self.assertIn("--verify-tag", create)
                self.assertIn("--prerelease", create)
                self.assertIn("--latest=false", create)
                self.assertCountEqual([arg for arg in create if arg.startswith(BASE)], SUBJECTS | {BUNDLE})

    def test_bad_push_identity_blocks_staging(self):
        for bad in ({"tag": "v0.4.0"}, {"sha": "f" * 40}):
            self.assertEqual(self.exercise(failure="stage", **bad), [])

    def test_missing_empty_or_linked_bundle_stops_before_verification(self):
        for kind in ("missing", "empty", "linked"):
            with self.subTest(kind=kind):
                self.assertEqual(self.exercise(failure="verify", bundle=kind), [])

    def test_any_rejected_subject_blocks_tag_lookup_and_upload(self):
        for subject in SUBJECTS:
            with self.subTest(subject=subject):
                calls = self.exercise(failure="verify", reject=subject)
                self.assertEqual(calls[-1][:3], ["attestation", "verify", subject])

    def test_tampering_fails_checksum_even_when_the_test_double_accepts(self):
        calls = self.exercise(failure="verify", tamper=True)
        self.assertCountEqual([cmd[2] for cmd in calls], SUBJECTS)

    def test_tag_moved_after_build(self):
        for annotated in (False, True):
            calls = self.exercise(failure="upload", annotated=annotated, resolved="f" * 40)
            self.assertEqual(calls[-1][0], "api")
