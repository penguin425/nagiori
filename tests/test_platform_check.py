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


if __name__ == "__main__":
    unittest.main()
