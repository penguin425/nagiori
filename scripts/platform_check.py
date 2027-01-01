"""Observe a local nagiori teardown rehearsal. All network commands are read-only."""
import argparse
from collections import Counter
from datetime import datetime, timezone
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from typing import NamedTuple


class Plan(NamedTuple):
    name: str
    own: IPv4Interface
    peers: frozenset
    mtu: int


class Route(NamedTuple):
    prefix: IPv4Network
    device: str
    gateway: str
    direct: bool
    attributes: tuple


class State(NamedTuple):
    # Keep interface identities and multiplicity, but ignore enumeration order.
    links: dict
    addresses: Counter
    routes: Counter


def require(value):
    if not value:
        raise ValueError("incomplete network data")


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs))
    return result


def read_plan(path, platform):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_size <= 65536)
    return parse_plan(path.read_bytes(), platform)


def parse_plan(raw, platform):
    require(len(raw) <= 65536)
    row = json.loads(raw, object_pairs_hook=unique)
    require(isinstance(row, dict))
    require(set(row) == {"ifname", "address", "routes", "mtu", "unchanged"})
    extras = ["ip_rules", "netfilter", "fwmark"] if platform == "linux" else ["firewall"]
    require(row["unchanged"] == ["dns", "default_route", *extras])
    name = row["ifname"]
    require(re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_-]{0,31}", name))
    if platform == "linux":
        require(len(name) <= 15)
    if platform == "darwin":
        require(re.fullmatch(r"utun(?:N|[0-9]+)", name))
    if platform == "win32":
        name = name.casefold()
    require(type(row["mtu"]) is int and 576 <= row["mtu"] <= 9000)
    require(isinstance(row["routes"], list) and 1 <= len(row["routes"]) <= 255)
    addresses = [row["address"], *row["routes"]]
    require(all(isinstance(a, str) and str(IPv4Interface(a)) == a and a.endswith("/32")
                for a in addresses) and len(set(addresses)) == len(addresses))
    return Plan(name, IPv4Interface(row["address"]),
                frozenset(map(IPv4Network, row["routes"])), row["mtu"])


def link(links, name, mtu, identity=None):
    require(isinstance(name, str) and name and name not in links)
    require(type(mtu) is int and mtu >= 0)
    links[name] = (mtu, identity)


def linux(addresses, routes):
    state = State({}, Counter(), Counter())
    for item in json.loads(addresses):
        dev = item["ifname"]
        link(state.links, dev, item["mtu"], item["ifindex"])
        for addr in item["addr_info"]:
            if addr["family"] == "inet":
                state.addresses[dev, IPv4Interface((addr["local"], addr["prefixlen"]))] += 1
    for item in json.loads(routes):
        require(not {"nexthops", "nhid", "via"}.intersection(item))
        dest = item["dst"]
        net = IPv4Network("0.0.0.0/0" if dest == "default" else dest)
        gateway = str(IPv4Address(item["gateway"])) if "gateway" in item else ""
        direct = not gateway and item.get("type", "unicast") == "unicast"
        attrs = tuple(item.get(k) for k in ("table", "metric", "prefsrc", "type", "protocol", "scope"))
        state.routes[Route(net, item["dev"], gateway, direct, attrs)] += 1
    return state


def darwin(addresses, routes):
    state = State({}, Counter(), Counter())
    dev = None
    for line in addresses.splitlines():
        words = line.split()
        if not words:
            continue
        if not line[0].isspace():
            require(words[0].endswith(":"))
            dev = words[0][:-1]
            link(state.links, dev, int(words[words.index("mtu") + 1]))
        if words[0] == "inet":
            require(dev)
            mask = words[words.index("netmask") + 1]
            if mask.startswith("0x"):
                mask = str(IPv4Address(int(mask, 16)))
            state.addresses[dev, IPv4Interface((words[1], mask))] += 1
    rows = iter(routes.splitlines())
    header = next((r.split() for r in rows if r.lstrip().startswith("Destination")), [])
    require(header[:3] == ["Destination", "Gateway", "Flags"])
    idx = header.index("Netif")
    for line in rows:
        if not line.strip():
            continue
        fields = line.split()
        dest, gateway, flags = fields[:3]
        if dest == "default":
            net = IPv4Network("0.0.0.0/0")
        else:
            # Darwin abbreviates network addresses such as 172.16/12 and 10.
            host, sep, bits = dest.partition("/")
            parts = host.split(".")
            full = ".".join(parts + ["0"] * (4 - len(parts)))
            net = IPv4Network((full, int(bits) if sep else len(parts) * 8))
        direct = "H" in flags and "G" not in flags
        state.routes[Route(net, fields[idx], gateway, direct, (flags,))] += 1
    return state


# Match the desktop backend's fixed executable and module paths. No plan or
# interface data is interpolated into command strings.
WINDOWS = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$mtus = @{}
Get-NetIPInterface -AddressFamily IPv4 -PolicyStore ActiveStore | ForEach-Object {
    # The IPv4 loopback MTU can be UInt32.MaxValue.
    $mtus[[int]$_.InterfaceIndex] = [uint32]$_.NlMtuBytes
    if (-not $mtus[[int]$_.InterfaceIndex]) { $mtus[[int]$_.InterfaceIndex] = [uint32]$_.NlMtu }
}
[pscustomobject]@{
    links = @(Get-NetAdapter -IncludeHidden | ForEach-Object {
        [pscustomobject]@{ name=$_.Name; guid=[string]$_.InterfaceGuid; mtu=[uint32]$mtus[[int]$_.ifIndex] }
    })
    addresses = @(Get-NetIPAddress -AddressFamily IPv4 -PolicyStore ActiveStore |
        Select-Object InterfaceAlias, IPAddress, PrefixLength)
    routes = @(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore |
        Select-Object InterfaceAlias, InterfaceIndex, DestinationPrefix, NextHop, RouteMetric, InterfaceMetric)
} | ConvertTo-Json -Depth 4 -Compress
"""


def windows(data):
    state = State({}, Counter(), Counter())
    result = json.loads(data)
    for item in result["links"]:
        require(item["guid"])
        link(state.links, item["name"].casefold(), item["mtu"], item["guid"])
    for item in result["addresses"]:
        addr = IPv4Interface((item["IPAddress"], item["PrefixLength"]))
        state.addresses[item["InterfaceAlias"].casefold(), addr] += 1
    for item in result["routes"]:
        net = IPv4Network(item["DestinationPrefix"])
        gw = str(IPv4Address(item["NextHop"]))
        attrs = (item["InterfaceIndex"], item["RouteMetric"], item["InterfaceMetric"])
        direct = gw == "0.0.0.0" and item["RouteMetric"] == 321
        state.routes[Route(net, item["InterfaceAlias"].casefold(), gw, direct, attrs)] += 1
    return state


def run(*command):
    env, cwd = {"LC_ALL": "C"}, "/"
    if sys.platform == "win32":
        cwd = r"C:\Windows\System32"
        env = {**os.environ, "PATH": cwd + r";C:\Windows",
               "PSModulePath": cwd + r"\WindowsPowerShell\v1.0\Modules"}
    result = subprocess.run(command, env=env, cwd=cwd, check=True, timeout=60 if sys.platform == "win32" else 20,
                            stdin=subprocess.DEVNULL, capture_output=True)
    require(not result.stderr and len(result.stdout) <= 16 * 1024 * 1024)
    return result.stdout.decode("utf-8")


def capture():
    if sys.platform == "linux":
        ip = next((p for p in ("/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip") if Path(p).is_file()), None)
        require(ip)
        state = linux(run(ip, "-j", "address", "show"),
                      run(ip, "-j", "-4", "route", "show", "table", "all"))
    elif sys.platform == "darwin":
        state = darwin(run("/sbin/ifconfig", "-a"), run("/usr/sbin/netstat", "-rn", "-f", "inet"))
    elif sys.platform == "win32":
        state = windows(run(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                            "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", WINDOWS))
    else:
        raise ValueError("unsupported platform")
    require(state.links and state.addresses and state.routes)
    require(all(dev for dev, _ in state.addresses) and all(r.device for r in state.routes))
    return state


def defaults(state):
    return Counter(r for r in state.routes.elements() if not r.prefix.prefixlen)


def clear(plan, state, device):
    targets = [plan.own.ip, *(p.network_address for p in plan.peers)]
    return (device not in state.links
            and not any(dev == device or any(ip in addr.network for ip in targets)
                        for dev, addr in state.addresses)
            and not any(r.device == device or any(
                (r.prefix.prefixlen and ip in r.prefix) or r.gateway == str(ip)
                for ip in targets) for r in state.routes))


def active_checks(plan, before, active, report):
    auto = sys.platform == "darwin" and plan.name == "utunN"
    assigned = [dev for dev, addr in active.addresses.elements() if addr == plan.own]
    device = assigned[0] if auto and len(assigned) == 1 else plan.name
    report["interface"] = (assigned == [device] and device not in before.links
                           and device in active.links and active.links[device][0] == plan.mtu
                           and (not auto or bool(re.fullmatch(r"utun[0-9]+", device))))
    observed = [r for r in active.routes.elements() if r.prefix in plan.peers]
    report["peer_routes"] = (Counter(r.prefix for r in observed) == Counter(plan.peers)
                             and all(r.device == device and r.direct for r in observed))
    report["defaults_during"] = defaults(before) == defaults(active)
    return device


def restored_checks(plan, device, before, after, report):
    report["overlay_clear"] = clear(plan, after, device)
    report["defaults_after"] = defaults(before) == defaults(after)
    report["restored"] = before == after
    if not all(v for k, v in report.items() if k != "restored"):
        return "fail"
    return "pass" if report["restored"] else "inconclusive"


def observe(plan, scenario, report):
    before = capture()
    report["baseline_clear"] = clear(plan, before, plan.name)
    if not report["baseline_clear"]:
        return "fail"
    if scenario == "preflight":
        return "ready"
    print("Start the VPN separately. Once connected, type active and press Enter.", file=sys.stderr)
    require(input() == "active")
    device = active_checks(plan, before, capture(), report)
    print("After the planned shutdown in the lab, type stopped and press Enter.", file=sys.stderr)
    require(input() == "stopped")
    return restored_checks(plan, device, before, capture(), report)


def emit(scenario, result, checks, **details):
    print(json.dumps(dict(schema=1, platform=sys.platform, scenario=scenario,
                          observed_at=datetime.now(timezone.utc).isoformat(),
                          result=result, checks=checks, **details)))
    return {"ready": 0, "pass": 0, "fail": 1, "inconclusive": 2}[result]


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("scenario", choices=["preflight", "normal", "forced"])
    parser.add_argument("--plan", type=Path, required=True, help="private up --dry-run JSON")
    args = parser.parse_args()
    checks = {}
    try:
        result = observe(read_plan(args.plan, sys.platform), args.scenario, checks)
    except (OSError, ValueError, IndexError, KeyError, TypeError, RecursionError,
            AttributeError, OverflowError, EOFError, KeyboardInterrupt, subprocess.SubprocessError):
        # Never include raw OS output, routes, addresses, filenames or exception text.
        result = "inconclusive"
    return emit(args.scenario, result, checks)


if __name__ == "__main__":
    sys.exit(main())
