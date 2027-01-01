"""Offline T18 observer fixtures. No network mutation or elevated access."""
import contextlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from scripts import platform_check as pc

if __package__:
    from . import platform_preflight as native
else:
    import platform_preflight as native


def plan():
    return {"ifname": "mesh0", "address": "10.250.0.2/32",
            "routes": ["10.250.0.3/32", "10.250.0.5/32"], "mtu": 1280,
            "unchanged": ["dns", "default_route", "ip_rules", "netfilter", "fwmark"]}


def linux(active=False, *, gateway="192.0.2.1", metric=50, mtu=1280, orphan=False,
          add_link=False, extra_peer=False, routed=False):
    devices = [{"ifname": "fixture-private", "ifindex": 1, "mtu": 1500,
                "addr_info": [{"family": "inet", "local": "192.0.2.16", "prefixlen": 24}]}]
    routes = [{"dst": "default", "dev": "fixture-private", "gateway": gateway, "metric": metric},
              {"dst": "192.0.2.0/24", "dev": "fixture-private", "scope": "link"}]
    if active or add_link:
        devices.append({"ifname": "mesh0", "ifindex": 2, "mtu": mtu, "addr_info":
                        [{"family": "inet", "local": "10.250.0.2", "prefixlen": 32}] if active else []})
    if active or orphan:
        routes.extend([{"dst": "10.250.0.3", "dev": "mesh0"},
                       {"dst": "10.250.0.5/32", "dev": "mesh0"}])
    if extra_peer:
        routes.append({"dst": "10.250.0.3", "dev": "fixture-private"})
    if routed:
        routes[-1]["gateway"] = "192.0.2.1"
    return pc.linux(json.dumps(devices), json.dumps(routes))


class Observer(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.file = Path(directory.name) / "private-plan.json"
        self.file.write_text(json.dumps(plan()), encoding="utf-8")

    def execute(self, *states, scenario="normal", inputs=("active", "stopped"), platform="linux"):
        argv = ["observer", scenario, "--plan", str(self.file)]
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.object(pc.sys, "argv", argv), patch.object(pc.sys, "platform", platform), \
                patch.object(pc, "capture", side_effect=states), patch("builtins.input", side_effect=inputs), \
                contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = pc.main()
        for marker in ["192.0.", "10.250.", "mesh0", "fixture-private", "private-plan", "utun8", "secret"]:
            self.assertNotIn(marker, stdout.getvalue() + stderr.getvalue())
        record = json.loads(stdout.getvalue())
        self.assertEqual(code, {"pass": 0, "ready": 0, "fail": 1, "inconclusive": 2}[record["result"]])
        return record

    def test_preflight_and_stale_baseline(self):
        record = self.execute(linux(), scenario="preflight")
        self.assertEqual(record["result"], "ready")
        self.assertEqual(record["checks"], {"baseline_clear": True})
        for bad in [linux(add_link=True), linux(orphan=True), linux(gateway="10.250.0.5")]:
            self.assertEqual(self.execute(bad)["result"], "fail")

    def test_linux_restored_in_both_scenarios(self):
        for scenario in ["normal", "forced"]:
            record = self.execute(linux(), linux(True), linux(), scenario=scenario)
            self.assertEqual(record["result"], "pass")
            self.assertTrue(all(record["checks"].values()))

    def test_active_must_match_exact_mtu_hosts_and_default(self):
        for bad, key in [(linux(True, mtu=1100), "interface"), (linux(), "interface"),
                         (linux(True, extra_peer=True), "peer_routes"),
                         (linux(True, routed=True), "peer_routes"),
                         (linux(True, metric=5), "defaults_during")]:
            record = self.execute(linux(), bad, linux())
            self.assertEqual(record["result"], "fail")
            self.assertFalse(record["checks"][key])

    def test_after_residue_and_unrelated_drift(self):
        for bad in [linux(add_link=True), linux(orphan=True), linux(gateway="192.0.2.8")]:
            self.assertEqual(self.execute(linux(), linux(True), bad)["result"], "fail")
        after = linux()
        after.links["another"] = (1380, 555)
        self.assertEqual(self.execute(linux(), linux(True), after)["result"], "inconclusive")

    def test_missing_commands_interruption_and_bad_plans_do_not_leak(self):
        for error in [OSError("secret"), subprocess.TimeoutExpired("secret", 20),
                      ValueError("secret"), subprocess.CalledProcessError(1, "secret")]:
            self.assertEqual(self.execute(error)["result"], "inconclusive")
        self.assertEqual(self.execute(linux(), inputs=[EOFError()])["result"], "inconclusive")
        self.assertEqual(self.execute(linux(), inputs=["bad"])["result"], "inconclusive")
        for item in [dict(plan(), address="10.250.0.2/24"), dict(plan(), mtu=True),
                     dict(plan(), routes=[]), dict(plan(), ifname="secret ; command"),
                     dict(plan(), routes=["10.250.0.2/32"])]:
            self.file.write_text(json.dumps(item), encoding="utf-8")
            self.assertEqual(self.execute()["result"], "inconclusive")
        self.file.write_text('{"ifname":"secret",' + json.dumps(plan())[1:], encoding="utf-8")
        self.assertEqual(self.execute()["result"], "inconclusive")

    def test_macos_automatic_utun_and_shortened_networks(self):
        self.file.write_text(json.dumps(dict(plan(), ifname="utunN",
                                             unchanged=["dns", "default_route", "firewall"])))
        links = "en0: flags=123 mtu 1500\n\tinet 192.0.2.1 netmask 0xffffff00\n"
        routes = ("Routing tables\nInternet:\nDestination Gateway Flags Netif Expire\n"
                  "default 192.0.2.2 UGScg en0\n172.16/12 link#2 UCS en0\n")
        before = pc.darwin(links, routes)
        active = pc.darwin(links + "utun8: flags=17 mtu 1280\n\tinet 10.250.0.2 --> 10.250.0.2 netmask 0xffffffff\n",
                           routes + "10.250.0.3 link#8 UHS utun8\n10.250.0.5 link#8 UHS utun8\n")
        record = self.execute(before, active, before, platform="darwin")
        self.assertEqual(record["result"], "pass")
        after = pc.darwin(links + "utun8: flags=17 mtu 1280\n", routes)
        self.assertEqual(self.execute(before, active, after, platform="darwin")["result"], "fail")

    def test_wintun_metric_case_and_guid(self):
        self.file.write_text(json.dumps(dict(plan(), unchanged=["dns", "default_route", "firewall"])))
        data = dict(links=[dict(name="Ethernet", guid="a", mtu=1500)],
                    addresses=[dict(InterfaceAlias="Ethernet", IPAddress="192.0.2.5", PrefixLength=24)],
                    routes=[dict(InterfaceAlias="Ethernet", DestinationPrefix="0.0.0.0/0", NextHop="192.0.2.1",
                                 InterfaceIndex=1, RouteMetric=50, InterfaceMetric=30)])
        before = pc.windows(json.dumps(data))
        data["links"].append(dict(name="Mesh0", guid="b", mtu=1280))
        data["addresses"].append(dict(InterfaceAlias="mesh0", IPAddress="10.250.0.2", PrefixLength=32))
        for prefix in plan()["routes"]:
            data["routes"].append(dict(InterfaceAlias="Mesh0", DestinationPrefix=prefix, NextHop="0.0.0.0",
                                      InterfaceIndex=2, RouteMetric=321, InterfaceMetric=20))
        active = pc.windows(json.dumps(data))
        self.assertEqual(self.execute(before, active, before, platform="win32")["result"], "pass")
        data["routes"][-1]["RouteMetric"] = 320
        bad = pc.windows(json.dumps(data))
        self.assertEqual(self.execute(before, bad, before, platform="win32")["result"], "fail")
        after = before._replace(links={"ethernet": (1500, "new")})
        self.assertEqual(self.execute(before, active, after, platform="win32")["result"], "inconclusive")

    def test_collectors_reject_missing_or_unsupported_data(self):
        with patch.object(pc.sys, "platform", "linux"), patch.object(pc, "run", return_value="[]"), \
                patch.object(pc.Path, "is_file", return_value=True):
            with self.assertRaises(ValueError):
                pc.capture()
        with self.assertRaises(ValueError):
            pc.linux("[]", '[{"nexthops":[]}]')
        with self.assertRaises(ValueError):
            pc.darwin("", "header only")

    def test_windows_collector_keeps_unsigned_mtu_and_uses_system_modules(self):
        data = dict(links=[dict(name="LAN", guid="a", mtu=4294967295)],
                    addresses=[dict(InterfaceAlias="LAN", IPAddress="192.0.2.5", PrefixLength=24)],
                    routes=[dict(InterfaceAlias="LAN", DestinationPrefix="0.0.0.0/0", NextHop="192.0.2.1",
                                 InterfaceIndex=1, RouteMetric=50, InterfaceMetric=30)])
        result = subprocess.CompletedProcess([], 0, stdout=json.dumps(data).encode(), stderr=b"")
        with patch.object(pc.sys, "platform", "win32"), patch.object(subprocess, "run", return_value=result) as run:
            self.assertEqual(pc.capture().links["lan"], (4294967295, "a"))
        command, options = run.call_args.args[0], run.call_args.kwargs
        self.assertEqual(command[0], r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
        self.assertEqual(options["env"]["PSModulePath"], r"C:\Windows\System32\WindowsPowerShell\v1.0\Modules")
        self.assertIn("-NoProfile", command)
        self.assertIn("-NonInteractive", command)
        self.assertIn("[uint32]$_.NlMtuBytes", command[-1])
        self.assertNotRegex(command[-1], r"(?i)\b(?:Set|New|Remove)-Net")

    def test_darwin_collector_ignores_expiration_but_keeps_gateway_changes(self):
        links = "en0: flags=123 mtu 1500\n\tinet 192.0.2.1 netmask 0xffffff00\n"
        routes = ("Internet:\nDestination Gateway Flags Netif Expire\n"
                  "default 192.0.2.2 UGScg en0\n192.0.2.2 1:2:3:4:5:6 UHLWIi en0 1178\n")
        with patch.object(pc.sys, "platform", "darwin"), \
                patch.object(pc, "run", side_effect=[links, routes]) as run:
            state = pc.capture()
        self.assertEqual([call.args for call in run.call_args_list],
                         [("/sbin/ifconfig", "-a"), ("/usr/sbin/netstat", "-rn", "-f", "inet")])
        self.assertEqual(state, pc.darwin(links, routes.replace("1178", "1174")))
        changed = pc.darwin(links, routes.replace("192.0.2.2", "192.0.2.3"))
        self.assertNotEqual(pc.defaults(state), pc.defaults(changed))


class NativePreflight(unittest.TestCase):
    def exercise(self, *, platform="linux", before=None, after=None, replacements=None):
        nodes = {"admin": "10.250.0.2/32", "laptop": "10.250.0.3/32", "server": "10.250.0.5/32"}
        events = []
        states = iter([before or linux(), after or linux()])
        root = None

        def sample():
            events.append("sample")
            state = next(states)
            if isinstance(state, Exception):
                raise state
            return state

        def run(command, **kwargs):
            nonlocal root
            self.assertEqual(command[0], Path(__file__).resolve())
            self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
            self.assertTrue(kwargs["capture_output"] and kwargs["check"])
            self.assertGreater(kwargs["timeout"], 0)
            lab = Path(kwargs["cwd"]) / "demo"
            if command[1] == "demo":
                events.append("demo")
                self.assertEqual(command[2:], ["--pq", "auto", "--dir", lab])
                root = lab.parent
                lab.mkdir()
                (lab / "private-key").write_bytes(b"secret")
                output = b"secret"
            else:
                node = command[4].name
                events.append(node)
                self.assertEqual(command[1:], ["up", "--dry-run", "--state", root / "demo" / node,
                                               "--snapshot", root / "demo" / "snapshot.json"])
                row = dict(plan(), address=nodes[node], routes=sorted(set(nodes.values()) - {nodes[node]}),
                           mtu=1380)
                if platform != "linux":
                    row.update(ifname="utunN" if platform == "darwin" else "mesh0",
                               unchanged=["dns", "default_route", "firewall"])
                change = (replacements or {}).get(node, {})
                if isinstance(change, Exception):
                    raise change
                output = change if isinstance(change, bytes) else json.dumps(dict(row, **change)).encode()
            return subprocess.CompletedProcess(command, 0, stdout=output, stderr=b"secret")

        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.object(pc.sys, "platform", platform), patch.object(native.observer, "capture", sample), \
                patch.object(subprocess, "run", run), contextlib.redirect_stdout(stdout), \
                contextlib.redirect_stderr(stderr):
            code = native.main([__file__])
        if root:
            self.assertFalse(root.exists())
        self.assertEqual(stderr.getvalue(), "")
        for marker in ["secret", "10.250.", "192.0.", "mesh0", "utun", "private", __file__, *nodes]:
            self.assertNotIn(marker, stdout.getvalue())
        record = json.loads(stdout.getvalue())
        self.assertEqual(record["scenario"], "native_preflight")
        self.assertEqual(record["platform"], platform)
        self.assertEqual(code, {"ready": 0, "fail": 1, "inconclusive": 2}[record["result"]])
        return record, events

    def test_all_native_plans_use_read_only_commands(self):
        for platform in ("linux", "darwin", "win32"):
            record, events = self.exercise(platform=platform)
            self.assertEqual(events, ["sample", "demo", "admin", "laptop", "server", "sample"])
            self.assertEqual(record["result"], "ready")
            self.assertEqual(len(record["checks"]), 9)
            self.assertTrue(all(record["checks"].values()))

    def test_rejects_incorrect_plans_and_keeps_going(self):
        for node, key, changes in [("admin", "plan_1", {"ifname": "other"}),
                                   ("laptop", "plan_2", {"mtu": 1280}),
                                   ("server", "plan_3", {"routes": ["10.250.0.2/32"]})]:
            record, events = self.exercise(replacements={node: changes})
            self.assertEqual(record["result"], "fail")
            self.assertFalse(record["checks"][key])
            self.assertEqual(events[-2:], ["server", "sample"])

    def test_host_conflict_and_unrelated_drift(self):
        record, events = self.exercise(before=linux(orphan=True))
        self.assertEqual(events, ["sample"])
        self.assertEqual(record["result"], "fail")
        for state in (linux(add_link=True), linux(orphan=True), linux(metric=51)):
            self.assertEqual(self.exercise(after=state)[0]["result"], "fail")
        after = linux()
        after.links["other"] = (1500, 4)
        record, _ = self.exercise(after=after)
        self.assertEqual(record["result"], "inconclusive")
        self.assertFalse(record["checks"]["links_unchanged"])

    def test_redacted_errors_and_final_observation(self):
        for problem, stage, reason in [
                ({"before": OSError("secret")}, "before", "io_error"),
                ({"after": ValueError("secret")}, "after", "invalid_data"),
                ({"replacements": {"server": subprocess.TimeoutExpired("secret", 3)}}, "dry_run_3", "timeout"),
                ({"replacements": {"laptop": subprocess.CalledProcessError(1, "secret")}},
                 "dry_run_2", "command_failed"),
                ({"replacements": {"admin": b'{"ifname":"secret", "ifname":"mesh0"}'}}, "plan_1", "invalid_data")]:
            record, events = self.exercise(**problem)
            self.assertEqual(record["result"], "inconclusive")
            self.assertEqual((record["stage"], record["reason"]), (stage, reason))
            self.assertEqual(events.count("sample"), 1 if stage == "before" else 2)


if __name__ == "__main__":
    unittest.main()
