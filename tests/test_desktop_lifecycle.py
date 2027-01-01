"""Offline T18 lifecycle checks. Never invoke an elevated command or load a driver."""
import contextlib
import io
import json
from pathlib import Path
import signal
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

if __package__:
    from . import desktop_lifecycle as lab
else:
    import desktop_lifecycle as lab


def darwin(active=False, residue=False):
    links = "en0: flags=123 mtu 1500\n\tinet 192.0.2.1 netmask 0xffffff00\n"
    table = "Destination Gateway Flags Netif Expire\ndefault 192.0.2.2 UGScg en0\n"
    if active or residue:
        links += "utun8: flags=17 mtu 1380\n"
    if active:
        links += "\tinet 10.250.0.2 --> 10.250.0.2 netmask 0xffffffff\n"
        table += "10.250.0.3 link#8 UHS utun8\n10.250.0.5 link#8 UHS utun8\n"
    return lab.observer.darwin(links, table)


class Lifecycle(unittest.TestCase):
    def invoke(self, args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = lab.main(args)
        self.assertFalse(err.getvalue())
        for private in ("secret", "10.250.", "192.0.", "127.0.", "utun8", "admin", str(Path.cwd())):
            self.assertNotIn(private, out.getvalue())
        record = json.loads(out.getvalue())
        self.assertEqual(code, {"pass": 0, "fail": 1, "inconclusive": 2}[record["result"]])
        return record

    def test_needs_explicit_mode_and_privileges(self):
        with patch.object(lab, "privileges", return_value=False), patch.object(subprocess, "run") as run:
            for args in [[], ["normal", __file__], ["--disposable-vm", "other", __file__],
                         ["--disposable-vm", "normal", __file__]]:
                self.assertEqual(self.invoke(args)["result"], "inconclusive")
            run.assert_not_called()

    def exercise(self, mode="normal", *, warning=b"", active=None, after=None, timeout=False, ready=True):
        child = Mock()
        child.poll.return_value = None
        child.wait.return_value = -signal.SIGKILL if mode == "forced" else 0

        def finish(*args, **kwargs):
            if timeout and child.wait.call_count == 1:
                raise subprocess.TimeoutExpired("secret", 60)
            child.poll.return_value = child.wait.return_value
            return child.wait.return_value

        child.wait.side_effect = finish
        if not ready:
            child.poll.return_value = 1
        samples = [darwin(), *([active or darwin(active=True)] if ready else []), after or darwin()]
        with patch.object(lab.sys, "platform", "darwin"), patch.object(lab, "privileges", return_value=True), \
                patch.object(lab, "demo_commands", return_value=(lab.native.expected_plans()["admin"], ["secret"])), \
                patch.object(lab.observer, "capture", side_effect=samples) as capture, \
                patch.object(lab, "started", return_value=ready), \
                patch.object(lab, "diagnostics", return_value=warning), \
                patch.object(lab.time, "monotonic", side_effect=[0, 46]), \
                patch.object(subprocess, "Popen", return_value=child):
            record = self.invoke(["--disposable-vm", mode, __file__])
            self.assertEqual(capture.call_count, len(samples))
            return record, child

    def test_stop_targets_only_the_child_and_checks_inventory(self):
        normal, child = self.exercise()
        self.assertEqual(normal["result"], "pass")
        child.send_signal.assert_called_once_with(signal.SIGTERM)
        child.kill.assert_not_called()
        forced, child = self.exercise("forced")
        self.assertEqual(forced["result"], "pass")
        child.send_signal.assert_not_called()
        child.kill.assert_called_once()

    def test_failed_activation_or_cleanup_is_not_success(self):
        for kwargs, key in [
                (dict(ready=False, warning=b"secret"), "running"),
                (dict(active=darwin()), "interface"),
                (dict(after=darwin(residue=True)), "overlay_clear"),
                *((dict(warning=warning + b" secret"), "no_cleanup_warning") for warning in lab.WARNINGS)]:
            with self.subTest(key=key):
                record, _ = self.exercise(**kwargs)
                self.assertEqual(record["result"], "fail")
                self.assertFalse(record["checks"][key])

    def test_signal_timeout_falls_back_to_kill_without_claiming_normal_exit(self):
        record, child = self.exercise(timeout=True)
        child.kill.assert_called_once()
        self.assertNotEqual(record["result"], "pass")
        self.assertTrue(record["checks"]["restored"])

    def test_demo_rejects_non_loopback_peer_before_dry_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "demo").mkdir()
            nodes = [dict(id=name, endpoint=address) for name, address in lab.ENDPOINTS.items()]
            nodes[-1]["endpoint"] = "192.0.2.1:51103"
            (root / "demo/network.json").write_text(json.dumps({"nodes": nodes}))
            checks = {}
            with patch.object(subprocess, "run") as run:
                self.assertIsNone(lab.demo_commands("binary", root, checks, {}))
                self.assertEqual(run.call_count, 1)
            self.assertEqual(checks, {"loopback": False})


if __name__ == "__main__":
    unittest.main()
