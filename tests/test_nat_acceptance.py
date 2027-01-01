"""Offline checks for T14/T15 evidence. No privileges or network access required."""
import contextlib
import io
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import MagicMock, patch

with patch.object(sys, "path", [str(Path(__file__).resolve().parent), *sys.path]):
    import nat_acceptance as lab
    if sys.platform == "linux":
        import direct
        import nat
        import traversal


class Acceptance(unittest.TestCase):
    def execute(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = lab.main(list(args))
        self.assertEqual(err.getvalue(), "")
        self.assertEqual(len(out.getvalue().splitlines()), 1)
        for private in ("secret", "192.0.", "100.64.", "198.51.", "observer-key", str(Path.cwd())):
            self.assertNotIn(private, out.getvalue())
        record = json.loads(out.getvalue())
        self.assertEqual(code, {"pass": 0, "fail": 1, "unavailable": 2}[record["result"]])
        return record

    def test_invalid_input_and_missing_requirements_launch_nothing(self):
        with patch.object(lab, "isolated") as launch:
            self.assertEqual(self.execute("--secret")["reason"], "invalid_arguments")
            with patch.object(lab, "prerequisites", return_value="tun_unavailable"):
                result = self.execute("secret")
                self.assertEqual(result["result"], "unavailable")
                self.assertEqual(result["checks"], {"T14": "not_run", "T15": "not_run"})
            launch.assert_not_called()

    @unittest.skipUnless(sys.platform == "linux", "Linux prerequisites")
    def test_root_and_non_executable_inputs_are_rejected(self):
        with patch.object(sys, "version_info", (3, 12)):
            for uid, euid, reason in ((0, 1, "ordinary_user_required"), (1, 0, "ordinary_user_required"),
                                      (1, 1, "binary_unavailable")):
                with patch.object(lab.os, "getuid", return_value=uid), \
                        patch.object(lab.os, "geteuid", return_value=euid):
                    self.assertEqual(lab.prerequisites(Path.cwd()), reason)

    def test_preflight_failure_cannot_count_as_a_pass(self):
        for failure in (False, OSError("secret"), subprocess.TimeoutExpired("secret", 1)):
            with patch.object(lab, "prerequisites", return_value=None), \
                    patch.object(lab, "isolated", side_effect=[failure]) as launch:
                record = self.execute("secret")
                self.assertEqual(record["result"], "unavailable")
                self.assertEqual(launch.call_count, 1)

    def test_double_nat_never_falls_back_to_a_single_hop(self):
        with patch.object(lab, "prerequisites", return_value=None), \
                patch.object(lab, "isolated", side_effect=[False]) as launch:
            record = self.execute("secret", "--double-nat")
        self.assertTrue(record["double_nat"])
        self.assertEqual(record["checks"], {"T14": "not_run", "T15": "not_run"})
        self.assertEqual(record["reason"], "namespace_preflight")
        self.assertIn("check_namespace(False, True)", launch.call_args.args[0][1])

    def test_fresh_isolation_for_each_stage_and_only_direct_gets_impairments(self):
        for flags in ([], ["--loss"], ["--negative"], ["--loss", "--negative"],
                      ["--double-nat"], ["--loss", "--negative", "--double-nat"]):
            child = subprocess.CompletedProcess([], 0, b"192.0.2.1", b"observer-key secret")
            with patch.object(lab, "prerequisites", return_value=None), \
                    patch.object(subprocess, "run", return_value=child) as run:
                record = self.execute("secret", *flags)
            self.assertEqual(record["checks"], {"T14": "pass", "T15": "pass"})
            self.assertEqual(record["loss"], "--loss" in flags)
            self.assertEqual(record["negative"], "--negative" in flags)
            self.assertEqual(record["double_nat"], "--double-nat" in flags)
            prefix = ["unshare", "--user", "--map-current-user", "--keep-caps", "--net", "--",
                      sys.executable, "-B"]
            self.assertEqual(len(run.call_args_list), 3)
            for call in run.call_args_list:
                self.assertEqual(call.args[0][:len(prefix)], prefix)
                self.assertEqual(call.kwargs["stdout"], subprocess.DEVNULL)
                self.assertEqual(call.kwargs["stderr"], subprocess.DEVNULL)
                self.assertGreater(call.kwargs["timeout"], 0)
                self.assertFalse(Path(call.kwargs["env"]["TMPDIR"]).exists())
            binary = Path("secret").resolve()
            topology = ["--double-nat"] if "--double-nat" in flags else []
            self.assertEqual(run.call_args_list[1].args[0], [*prefix, "traversal.py", binary, *topology])
            self.assertEqual(run.call_args_list[2].args[0], [*prefix, "direct.py", binary, *flags])

    def test_post_preflight_errors_are_failures_and_labs_are_independent(self):
        for failure in (False, OSError("secret"), subprocess.TimeoutExpired("secret", 1)):
            for index, name in enumerate(("T14", "T15"), 1):
                results = [True] * 3
                results[index] = failure
                with patch.object(lab, "prerequisites", return_value=None), \
                        patch.object(lab, "isolated", side_effect=results):
                    record = self.execute("secret")
                self.assertEqual(record["result"], "fail")
                self.assertEqual(record["checks"][name], "fail")
                self.assertCountEqual(record["checks"].values(), ["pass", "fail"])


@unittest.skipUnless(sys.platform == "linux", "Linux lab imports")
class Carrier(unittest.TestCase):
    def test_only_exact_lab_bindings_can_emit_a_probe(self):
        name = "laptop"
        self.assertEqual(nat.signed(name), ("192.0.2.3", 51102))
        with patch.object(nat, "switch") as switch, self.assertRaises(RuntimeError):
            nat.verify_mapping(name, 1, 2, "0.0.0.0", nat.external(name))
        switch.assert_not_called()
        for source, target in [(("0.0.0.0", 51102), ("192.0.2.1", 52199)),
                               (nat.signed(name), ("0.0.0.0", 52199)),
                               (nat.signed(name), ("192.0.2.1", 52200))]:
            with self.subTest(source=source, target=target), patch.object(nat, "switch"), \
                    patch.object(nat.socket, "socket") as sockets:
                recv, send = MagicMock(), MagicMock()
                sockets.side_effect = [recv, send]
                recv.__enter__.return_value = recv
                send.__enter__.return_value = send
                send.getsockname.return_value = source
                recv.getsockname.return_value = target
                with self.assertRaises(RuntimeError):
                    nat.verify_mapping(name, 1, 2, "192.0.2.1", nat.external(name))
                send.sendto.assert_not_called()
                recv.sendto.assert_not_called()

    def test_forwarding_requires_a_fresh_verified_namespace(self):
        with patch.object(nat, "private_net", return_value=9) as fresh, \
                patch.object(nat, "switch", side_effect=RuntimeError) as switch, \
                patch.object(nat.Path, "write_text") as write, self.assertRaises(RuntimeError):
            nat.carrier_namespace(None)
        fresh.assert_called_once_with(None)
        switch.assert_called_once_with(9)
        write.assert_not_called()

    def test_each_hop_requires_exact_address_port_and_return_packet(self):
        name = "laptop"
        first, second = nat.shared(name), nat.external(name)
        self.assertEqual(first, ("100.64.3.2", 52102))
        self.assertEqual(second, ("198.51.100.3", 54102))
        for hop, target in ((first, "100.64.3.1"), (second, "192.0.2.1")):
            endpoint = (target, 52199)
            send, recv = MagicMock(), MagicMock()
            send.__enter__.return_value = send
            recv.__enter__.return_value = recv
            recv.getsockname.return_value = endpoint
            send.getsockname.return_value = nat.signed(name)
            for observed, echoed in ((hop, endpoint), (nat.signed(name), endpoint),
                                     ((hop[0], 1), endpoint), (hop, (target, 1))):
                recv.recvfrom.return_value = (b"packet", observed)
                send.recvfrom.return_value = (b"packet", echoed)
                with patch.object(nat.socket, "socket", side_effect=[recv, send]), \
                        patch.object(nat, "switch"), patch.object(nat.os, "urandom", return_value=b"packet"), \
                        contextlib.redirect_stdout(io.StringIO()):
                    if observed == hop and echoed == endpoint:
                        nat.verify_mapping(name, 1, 2, target, hop)
                        send.bind.assert_called_once_with(nat.signed(name))
                    else:
                        with self.assertRaises(RuntimeError):
                            nat.verify_mapping(name, 1, 2, target, hop)


@unittest.skipUnless(sys.platform == "linux", "Linux lab imports")
class Counters(unittest.TestCase):
    def test_redacted_stun_output_rejects_extra_fields_and_diagnostics(self):
        valid = '{"path":"stun","reachable":true,"provisional":true}\n'
        traversal.check_redaction(valid, "")
        for out, err in ((valid, "secret"), (valid + "\n", ""),
                         (valid.replace("true", "1"), ""), (valid.replace("stun", "lan"), ""),
                         ('{"peer":"secret",' + valid[1:], ""), ('{"path":"secret",' + valid[1:], "")):
            with self.assertRaises(RuntimeError):
                traversal.check_redaction(out, err)

    def test_exact_counter_rows(self):
        header = "Chain T14 (1 references)\n pkts bytes target prot opt\n"
        valid = "3 492 RETURN udp --\n0 0 DROP tcp --\n"
        with patch.object(traversal, "firewall", return_value=header + valid):
            self.assertEqual(traversal.packet_counts("T14", ["RETURN", "DROP"]), [3, 0])
        for rows in ("", valid + valid, valid.replace("RETURN", "ACCEPT"),
                     valid.replace("492", "0"), valid.replace("3", "-1"), valid.replace("3", "1K")):
            with patch.object(traversal, "firewall", return_value=header + rows), \
                    self.assertRaises(RuntimeError):
                traversal.packet_counts("T14", ["RETURN", "DROP"])

    def test_observer_amplification_and_budget_excess_are_failures(self):
        labels = {"observer": [(node, kind) for node, _ in traversal.PAIR
                               for kind in ("binding", "poll")] + ["udp", "tcp"]}
        labels.update(dict.fromkeys(("laptop", "server"), ("binding", "poll", "stun", "lan", "udp", "tcp")))
        for index, value in enumerate((6, 33, 17, 17, 1, 1, 2)):
            observer, member = [1, 1, 1, 1, 0, 0], [1, 1, 1, 1, 0, 0]
            if index == 6:
                observer[0] = value
            else:
                member[index] = value
            with patch.object(traversal, "switch"), \
                    patch.object(traversal, "packet_counts", side_effect=[observer, member, member]), \
                    self.assertRaises(RuntimeError):
                traversal.counters(dict.fromkeys(labels), labels)

    def test_direct_rejects_over_budget_and_unexpected_packets(self):
        for index, value in ((0, 0), (0, 6), (1, 0), (1, 33), (2, 17), (5, 1), (6, 1)):
            row = [1, 1, 1, 1, 1, 0, 0]
            row[index] = value
            with patch.object(direct, "switch"), patch.object(direct, "packet_counts", return_value=row), \
                    self.assertRaises(RuntimeError):
                direct.counters(dict(direct.PAIR))


if __name__ == "__main__":
    unittest.main()
