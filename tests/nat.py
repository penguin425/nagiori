#!/usr/bin/env python3
"""Linux NAT and relay lab. Use a disposable user namespace as in netns.py.

    unshare --user --map-current-user --keep-caps --net -- \
        python3 -B tests/nat.py target/release/nagiori [--relay-only] [--path-quality | --discover-mtu] [--compare-paths] [--legacy BINARY] [--path-policy MODE]
    unshare --user --map-current-user --keep-caps --net -- \
        python3 -B tests/nat.py target/release/nagiori --peer-relay [host | no-consent | opt-out | limited] [--relay-only]
    unshare --user --map-current-user --keep-caps --net -- \
        python3 -B tests/nat.py target/release/nagiori --adaptive-fec [--relay-only]

Requires iproute2 and iptables. Discovery needs the length and u32 matches.
FEC and direct path comparison also need statistic. Each of the three isolated clients performs
kernel SNAT on its own outside link, with a distinct test address and UDP port.
The relay runs in a fourth namespace. T14 and T15 can add a carrier router
per client and a second isolated bridge. No external network or host rules are used.
"""
import argparse
from contextlib import ExitStack, contextmanager
from ipaddress import IPv4Network
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time

from netns import (NODES, REKEY_SECONDS, SET_PRIV, auto_payload, check_engines, check_restored, exchange, ip,
                   key_serials, listen, private_net, receive, report_failures,
                   routes, setup, status, stop, switch, tunnel, wait_keys)


RELAY = ("192.0.2.1", 52200)
RELAY_ADDR = f"{RELAY[0]}:{RELAY[1]}"
PAIR = (("laptop", "server"), ("server", "laptop"))
HOST_LINKS = tuple(pair for node, _ in PAIR for pair in ((node, "admin"), ("admin", node)))
HOST_LIMIT = 1_048_576
LOCAL_LIMIT = 8192
UNDERLAY = IPv4Network("192.0.2.0/24")


def signed(name):
    index, port = NODES[name]
    return str(UNDERLAY[index]), port


def carrier_link(name):
    return IPv4Network(f"100.64.{NODES[name][0]}.0/30")


def external(name):
    index, port = NODES[name]
    return f"198.51.100.{index}", port + 3000


def shared(name):
    return str(carrier_link(name)[2]), NODES[name][1] + 1000


def firewall(*args):
    return subprocess.check_output(["iptables", *args], timeout=5, text=True)


def count_mtu_probes():
    # Match MSP1 direct probe (16), forwarded probe (20) and delivery (21).
    # Record DF on the actual packets, including the second relay leg.
    firewall("-N", "MTU_PROBES")
    firewall("-A", "OUTPUT", "-o", "eth0", "-p", "udp", "-m", "u32", "--u32",
             "28=0x4d535031 && 32&0xff000000=0x10000000,0x14000000,0x15000000",
             "-j", "MTU_PROBES")
    firewall("-A", "MTU_PROBES", "-m", "u32", "--u32", "4&0x4000=0x4000", "-j", "RETURN")
    firewall("-A", "MTU_PROBES", "-j", "RETURN")


def verify_mtu_probes(ns, relay):
    for name, fd in {**ns, "relay": relay}.items():
        switch(fd)
        rows = firewall("-L", "MTU_PROBES", "-n", "-v", "-x").splitlines()
        df, without_df = [int(cols[0]) for row in rows if len(cols := row.split()) >= 3
                          and cols[2] == "RETURN"]
        if without_df or bool(df) != (name != "admin"):
            raise RuntimeError(f"{name}: discovery probes with DF={df}, without DF={without_df}")
    print("PASS   IPv4 DF on all discovery probes including relay egress, admin passive", flush=True)


def bridge_link(fd, interface, bridge, uplink):
    ip("link", "add", interface, "type", "veth", "peer", "name", uplink)
    ip("link", "set", uplink, "netns", f"/proc/self/fd/{bridge}", pass_fds=(bridge,))
    ip("link", "set", interface, "up")
    switch(bridge)
    ip("link", "set", uplink, "master", "br0")
    ip("link", "set", uplink, "up")
    switch(fd)


def carrier_namespace(stack):
    # Never enable forwarding in the caller's namespace. private_net checks
    # both the new inode and the absence of any interfaces except loopback.
    fd = private_net(stack)
    switch(fd)
    Path("/proc/sys/net/ipv4/ip_forward").write_text("1\n")
    return fd


def add_carrier(stack, name, inside, outside):
    index, _ = NODES[name]
    gateway = str(carrier_link(name)[1])
    source, port = shared(name)
    address, mapped = external(name)
    router = carrier_namespace(stack)
    bridge_link(router, "lan", inside, f"carrier{index}")
    bridge_link(router, "wan", outside, f"carrier{index}")
    ip("addr", "add", f"{gateway}/30", "dev", "lan")
    ip("addr", "add", f"{address}/24", "dev", "wan")
    ip("route", "add", f"{RELAY[0]}/32", "dev", "wan")
    # Allow only the exact intermediate mapping in either direction.
    # Unsolicited packets addressed to the outside port have no return mapping.
    firewall("-P", "FORWARD", "DROP")
    firewall("-A", "FORWARD", "-i", "lan", "-o", "wan", "-p", "udp",
             "-s", source, "--sport", str(port), "-j", "ACCEPT")
    firewall("-A", "FORWARD", "-i", "wan", "-o", "lan", "-p", "udp",
             "-d", source, "--dport", str(port), "-j", "ACCEPT")
    firewall("-A", "INPUT", "-i", "wan", "-p", "udp", "--dport", str(mapped), "-j", "DROP")
    firewall("-t", "nat", "-A", "POSTROUTING", "-o", "wan", "-p", "udp",
             "-s", source, "--sport", str(port), "-j", "SNAT", "--to-source", f"{address}:{mapped}")
    return router


def network(stack, discover, *, double_nat=False):
    ns = setup(stack)
    # setup leaves us in its newly created bridge namespace.
    bridge = os.open("/proc/self/ns/net", os.O_RDONLY)
    stack.callback(os.close, bridge)
    outside = bridge
    if double_nat:
        outside = private_net(stack)
        ip("link", "add", "br0", "type", "bridge")
        ip("link", "set", "br0", "up")
    relay = private_net(stack)
    bridge_link(relay, "eth0", outside, "uplink1")
    ip("addr", "add", f"{RELAY[0]}/24", "dev", "eth0")
    ip("addr", "add", "198.51.100.1/24", "dev", "eth0")
    ip("link", "set", "lo", "up")
    if discover:
        count_mtu_probes()
    carriers = {}
    for name in NODES:
        source, port = signed(name)
        if double_nat:
            carriers[name] = add_carrier(stack, name, bridge, outside)
        switch(ns[name])
        if double_nat:
            address, mapped = shared(name)
            gateway = str(carrier_link(name)[1])
            ip("addr", "add", f"{address}/30", "dev", "eth0")
            for dest in ("198.51.100.0/24", f"{RELAY[0]}/32"):
                ip("route", "add", dest, "via", gateway, "dev", "eth0", "src", source)
        else:
            address, mapped = external(name)
            ip("addr", "add", f"{address}/24", "dev", "eth0")
            ip("route", "replace", "198.51.100.0/24", "dev", "eth0", "src", source)
        firewall("-t", "nat", "-A", "POSTROUTING", "-o", "eth0", "-p", "udp",
                 "--sport", str(port), "-j", "SNAT", "--to-source", f"{address}:{mapped}")
        firewall("-t", "nat", "-A", "POSTROUTING", "-o", "eth0", "-p", "tcp",
                 "-d", RELAY[0], "-j", "SNAT", "--to-source", address)
        # Conntrack rewrites replies to the private port before INPUT. Block
        # unsolicited datagrams still addressed to the outside port.
        firewall("-A", "INPUT", "-i", "eth0", "-p", "udp", "--dport", str(mapped), "-j", "DROP")
        # This chain counts all underlay TCP and UDP sent anywhere other
        # than the relay, including path probes. RETURN leaves routing intact.
        firewall("-N", "OFF_RELAY")
        firewall("-A", "OFF_RELAY", "-j", "RETURN")
        for proto in ("udp", "tcp"):
            firewall("-A", "OUTPUT", "-o", "eth0", "-p", proto, "!", "-d", RELAY[0],
                     "-j", "OFF_RELAY")
        if discover:
            count_mtu_probes()
        # Count only sizeable encrypted payloads. Exclude probes/heartbeats
        # and key exchange (TCP) when proving the actual data path.
        for target, dest in [RELAY, *(external(peer) for peer in NODES if peer != name)]:
            # Discovery probes can be as large as data. Restrict counters
            # to FORWARD (9) and DIRECT (13) in the discovery lab.
            kind = "0x09000000" if target == RELAY[0] else "0x0d000000"
            data = ("-m", "u32", "--u32", f"32&0xff000000={kind}") if discover else ()
            firewall("-A", "OUTPUT", "-o", "eth0", "-p", "udp", "-d", target,
                     "--dport", str(dest), "-m", "length", "--length", "1000:1500",
                     *data, "-j", "ACCEPT")
    for name, router in carriers.items():
        verify_mapping(name, ns[name], router, carrier=True)
    for name, fd in ns.items():
        verify_mapping(name, fd, relay, carrier=False)
    return ns, relay


def verify_mapping(name, client, receiver, *, carrier):
    """Observe actual translations before starting nagiori. Use a separate receiver
    port so this preflight never establishes any of the direct peer mappings.
    """
    # Derive the observer and expected mapping together from the lab topology.
    address = str(carrier_link(name)[1]) if carrier else RELAY[0]
    expected = shared(name) if carrier else external(name)
    source = signed(name)
    target = (address, RELAY[1] - 1)
    switch(receiver)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as observer:
        observer.bind(target)
        observer.settimeout(5)
        switch(client)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            sender.bind(source)
            if sender.getsockname() != source or observer.getsockname() != target:
                raise RuntimeError("unexpected NAT lab socket binding")
            sender.settimeout(4)
            message = os.urandom(16)
            sender.sendto(message, target)
            received, addr = observer.recvfrom(64)
            if received != message or addr != expected:
                raise RuntimeError(f"{name}: unexpected UDP mapping {addr}")
            observer.sendto(message, addr)
            if sender.recvfrom(64) != (message, target):
                raise RuntimeError(f"{name}: broken reverse mapping")
            print(f"SNAT   {name} UDP {source[1]} -> {addr[0]}:{addr[1]}", flush=True)


def start(stack, nagiori, lab, ns, relay, force_locally, stats, compare, legacy, discover, peer_lab,
          fec):
    def launch(name, args, **fds):
        binary = legacy if legacy and name in ("relay", "admin") else nagiori
        with (lab / f"{name}.log").open("xb") as log:
            process = subprocess.Popen([*SET_PRIV, binary, *args], stderr=log, **fds)
        stack.callback(stop, process)
        return process

    switch(relay)
    processes = {"relay": launch("relay", [
        "relay", "--listen", RELAY_ADDR, "--tickets", lab / "relay.json",
    ])}
    for name, (index, port) in NODES.items():
        switch(ns[name])
        with tunnel(index) as fd:
            ip("link", "set", "mesh0", "mtu", "1280")
            args = ["up", "--state", lab / name, "--snapshot", lab / "snapshot.json",
                    "--ticket", lab / f"{name}.ticket", "--listen", f"0.0.0.0:{port}"]
            if force_locally:
                args.append("--relay-only")
            elif peer_lab:
                if name == "admin" and peer_lab != "no-consent":
                    limit = LOCAL_LIMIT if peer_lab == "limited" else HOST_LIMIT
                    args.extend(["--host-peer-relay", str(limit)])
                if name == "laptop" and peer_lab == "opt-out":
                    args.append("--no-peer-relay")
            if discover and name != "admin":
                args.append("--discover-mtu")
            if fec and name != "admin":
                args.append("--adaptive-fec")
            elif compare and name != "admin":
                args.append("--compare-paths")
            elif stats and not discover and not (legacy and name == "admin"):
                args.append("--path-stats")
            processes[name] = launch(name, args, stdin=fd, stdout=fd)
    return processes


def wait_path(lab, processes, mode, *, after=None):
    deadline = time.monotonic() + 22
    while True:
        check_engines(processes)
        serials = key_serials(lab, 1)
        ready = all(serial > (after or {}).get(pair, 0) for pair, serial in serials.items())
        paths = {}
        for node, peer in PAIR:
            log = (lab / f"{node}.log").read_text(errors="replace")
            modes = re.findall(rf"path peer={peer} mode=([\w-]+)", log)
            paths[node] = modes[-1] if modes else None
        if ready and all(current == mode for current in paths.values()):
            print(f"PATH   laptop <-> server via {mode}", flush=True)
            return
        if time.monotonic() >= deadline:
            raise RuntimeError(f"waiting for {mode} timed out: paths={paths}, serials={serials}")
        time.sleep(0.1)


@contextmanager
def interrupt_direct(ns, pairs=PAIR):
    """Drop only the selected UDP flows, leaving the operator relay reachable."""
    with ExitStack() as cleanup:
        for name, peer in pairs:
            switch(ns[name])
            target, port = external(peer)
            rule = ("INPUT", "-i", "eth0", "-p", "udp", "-s", target,
                    "--sport", str(port), "-j", "DROP")
            firewall("-I", *rule)
            cleanup.callback(firewall, "-D", *rule)
            cleanup.callback(switch, ns[name])
        yield


def counters(ns, mode):
    counts = {}
    for name, peer in PAIR:
        # The two-hop counters are keyed by the original sender, even
        # when we read the second leg from the forwarding host's interface.
        switch(ns["admin" if mode == "peer-egress" else name])
        target = RELAY[0] if mode == "relay" else external("admin" if mode == "peer-relay" else peer)[0]
        rows = firewall("-L", "OUTPUT", "-n", "-v", "-x").splitlines()
        values = [int(cols[0]) for row in rows if len(cols := row.split()) >= 9
                  and cols[2] == "ACCEPT" and cols[8] == target]
        if len(values) != 1:
            raise RuntimeError(f"no unique UDP counter for {target}: {rows}")
        counts[name] = values[0]
    return counts


def verify_traffic(ns, processes, client, peer, mode, reverse=None, *, check_host=False):
    """Count each possible route independently for each direction."""
    expected = {"laptop": mode, "server": reverse or mode}
    paths = ["direct", "relay"]
    if check_host:
        paths.extend(["peer-relay", "peer-egress"])
    old = {path: counters(ns, path) for path in paths}
    for sender, recipient in ((client, peer), (peer, client)):
        payload = os.urandom(1100)
        sender.sendall(payload)
        receive(recipient, payload)
    check_engines(processes)
    for path, counts in old.items():
        new = counters(ns, path)
        for node, count in counts.items():
            choice = "peer-relay" if path == "peer-egress" else path
            if (new[node] > count) != (expected[node] == choice):
                raise RuntimeError(f"{node}: expected {expected[node]}, {path} count {count} -> {new[node]}")
    print(f"PASS   same TCP connection, laptop->server {mode}, server->laptop {reverse or mode}",
          flush=True)


def verify_relay_only(ns):
    for name, fd in ns.items():
        switch(fd)
        rows = firewall("-L", "OFF_RELAY", "-n", "-v", "-x").splitlines()
        counts = [int(cols[0]) for row in rows if len(cols := row.split()) >= 3
                  and cols[2] == "RETURN"]
        if counts != [0]:
            raise RuntimeError(f"{name}: unexpected off-relay TCP/UDP counters {counts}")
    print("PASS   zero non-relay TCP/UDP packets on all three outside interfaces", flush=True)


def latest_stats(log, peer):
    for record in reversed(re.findall(r"^path-stats (\{.*\})\n", log, re.M)):
        row = json.loads(record)
        if row["peer"] == peer:
            return row
    return None


def wait_stats(lab, processes, node, peer, mode, ready, timeout=36):
    deadline = time.monotonic() + timeout
    while True:
        check_engines(processes)
        row = latest_stats((lab / f"{node}.log").read_text(errors="replace"), peer)
        if row and row["selected"] == mode and ready(row):
            return row
        if time.monotonic() >= deadline:
            raise RuntimeError(f"{node}: waiting for {mode} comparison with {peer}: {row}")
        time.sleep(0.1)


@contextmanager
def degrade_direct(ns):
    # IPv4 (20) + UDP (8) + MSP1 magic (4) precede the kind byte. Drop
    # every third direct ECHO without touching probes, user data or relay.
    switch(ns["laptop"])
    address, port = external("server")
    rule = ("INPUT", "-i", "eth0", "-p", "udp", "-s", address, "--sport", str(port),
            "-m", "length", "--length", "121", "-m", "u32", "--u32", "32&0xff000000=0x0c000000",
            "-m", "statistic", "--mode", "nth", "--every", "3", "--packet", "0", "-j", "DROP")
    firewall("-I", *rule)
    try:
        yield
    finally:
        switch(ns["laptop"])
        firewall("-D", *rule)


def verify_comparison(lab, ns, processes, client, server, mode, legacy, adaptive):
    """Opt-in comparisons remain advisory even when the owner allows switching."""
    def wait(node, peer, ready):
        return wait_stats(lab, processes, node, peer, mode, ready)

    for node, peer in PAIR:
        row = wait(node, peer, lambda s: s["relay_probes"]["rtt_ms"] is not None
                   and (mode == "relay" or s["probes"]["rtt_ms"] is not None))
        if mode == "relay":
            if (row["probes"]["sent_total"] or row["comparison"]["candidate"] is not None
                    or row["comparison"]["reason"] != "relay_only"):
                raise RuntimeError(f"{node}: unexpected direct activity in relay-only mode")
        if adaptive and mode == "direct":
            # Admin did not request a local opt-out, so it follows the
            # owner's adaptive policy and participates in measurements.
            wait(node, "admin", lambda s: s["relay_probes"]["rtt_ms"] is not None)
            continue
        if not legacy:
            passive = wait("admin", node, lambda s: True)
            if passive.get("relay_probes") or passive.get("comparison"):
                raise RuntimeError("passive diagnostics unexpectedly enabled comparisons")
        unanswered = wait(node, "admin", lambda s: s["relay_probes"]["timeout_total"] > 0)
        relay = unanswered["relay_probes"]
        if relay["reply_total"] or relay["rtt_ms"] is not None or unanswered["comparison"]["candidate"]:
            raise RuntimeError(f"{node}: passive admin supplied false relay quality")
    print(f"PASS   {mode}: relay RTT observed only for participating peers", flush=True)
    if mode == "relay":
        return

    baseline = wait("laptop", "server", lambda s: s["probes"]["rtt_ms"] is not None)
    with degrade_direct(ns):
        degraded = wait("laptop", "server", lambda s: (
            s["probes"]["timeout_total"] >= baseline["probes"]["timeout_total"] + 2
            and s["comparison"]["candidate"] == "relay"
            and s["comparison"]["reason"] == "response_rate"))
        verify_traffic(ns, processes, client, server, "direct")
        print(f"PASS   relay candidate ({degraded['comparison']['reason']}), data still direct", flush=True)
    recovered = wait("laptop", "server", lambda s: (
        s["probes"]["reply_total"] >= degraded["probes"]["reply_total"] + 8
        and s["relay_probes"]["rtt_ms"] is not None
        and s["comparison"]["candidate"] != "relay"))
    if recovered["switch_total"] != baseline["switch_total"]:
        raise RuntimeError("comparison changed the selected path")
    print("PASS   direct probes recovered and the relay recommendation cleared", flush=True)


def verify_adaptive(lab, ns, processes, client, server, ssh):
    """Only the impaired sender may switch. The receiving proof stays live."""
    def wait(mode, ready):
        return wait_stats(lab, processes, "laptop", "server", mode, ready)

    def stable(s):
        c = s["comparison"]
        return c and c["direct_replies"] == c["relay_replies"] == 8 and c["candidate"] != "relay"

    baseline = wait("direct", stable)
    reverse = wait_stats(lab, processes, "server", "laptop", "direct", stable)
    with degrade_direct(ns):
        degraded = wait("relay", lambda s: (
            s["probes"]["timeout_total"] >= baseline["probes"]["timeout_total"] + 2
            and s["probes"]["rtt_ms"] is not None
            and s["comparison"]["candidate"] == "relay"
            and s["comparison"]["reason"] == "response_rate"))
        if degraded["switch_total"] != baseline["switch_total"] + 1:
            raise RuntimeError("unexpected number of adaptive switches during loss")
        verify_traffic(ns, processes, client, server, "relay", reverse="direct")
        exchange(ns, processes, "laptop", ssh, False)
        print("PASS   signed adaptive policy switched one sender, direct replies still accepted",
              flush=True)

    restored = wait("direct", stable)
    other = wait_stats(lab, processes, "server", "laptop", "direct", stable)
    if restored["relay"]["active_seconds"] - baseline["relay"]["active_seconds"] < 8:
        raise RuntimeError("adaptive recovery did not honor the relay hold time")
    if (restored["switch_total"] != degraded["switch_total"] + 1
            or other["switch_total"] != reverse["switch_total"]):
        raise RuntimeError("adaptive recovery oscillated or moved the unaffected sender")
    verify_traffic(ns, processes, client, server, "direct")
    print("PASS   healthy direct path restored without reconnecting", flush=True)


def verify_stats(lab, processes, mode, stage, previous=None):
    """A successful UDP send counts even when the receiver drops the datagram."""
    def counts(row):
        path = row[mode]
        return (*path["tx_by_size"][2:4], *path["verified_rx_by_size"][2:4])

    exporter = Path(__file__).resolve().parents[1] / "scripts" / "path_metrics.py"
    snapshots = {}
    deadline = time.monotonic() + 8
    for node, peer in PAIR:
        # Outer 1385 and 1433 land in buckets 2 and 3 respectively. The
        # 1100-byte TCP exchange can also contribute to bucket 2 at baseline.
        before = counts(previous[node]) if previous else (0, 0, 0, 0)
        loses_large = stage == "limited" and node == "server" and mode == "direct"
        expected = (3, 3, 3, 0 if loses_large else 3)
        while True:
            check_engines(processes)
            log = (lab / f"{node}.log").read_text(errors="replace")
            latest = latest_stats(log, peer)
            if latest and latest["selected"] == mode:
                path = latest[mode]
                delta = tuple(a - b for a, b in zip(counts(latest), before, strict=True))
                # A report can land in the middle of a burst. Wait for both
                # transmit counters and all expected receives to catch up.
                if (all(a >= b for a, b in zip(delta, expected, strict=True))
                        and path["max_tx_outer_bytes"] == 1433
                        and path["max_verified_rx_outer_bytes"] == 1433
                        and (mode == "relay" or latest["probes"]["reply_total"] > 0)):
                    break
            if time.monotonic() >= deadline:
                raise RuntimeError(f"{node}: missing {mode} telemetry for {peer}: {latest}")
            time.sleep(0.1)
        if previous and delta != expected:
            raise RuntimeError(f"{node}: {stage} sent/received deltas {delta}, expected {expected}")
        if (latest["required_outer_mtu"] != 1433 or latest["path_mtu_bytes"] is not None
                or path["send_errors_total"] or not path["tx_bytes_total"]):
            raise RuntimeError(f"{node}: invalid path accounting: {latest}")
        if mode == "relay" and latest["probes"]["sent_total"]:
            raise RuntimeError(f"{node}: relay-only recorded a direct probe")
        snapshots[node] = latest
        if previous:
            rows = (previous[node], latest)
            (lab / f"{node}.window").write_text("".join(f"path-stats {json.dumps(r)}\n" for r in rows))
        metrics = subprocess.check_output([sys.executable, "-B", exporter],
                                          input=log, text=True, timeout=5)
        if f'nagiori_path_selected{{peer="{peer}",path="{mode}"}} 1\n' not in metrics:
            raise RuntimeError(f"missing {node} Prometheus selection for {peer}")
    if previous:
        for src, dst in PAIR:
            result = subprocess.check_output([sys.executable, "-B", exporter, "--check-sizes",
                                              lab / f"{src}.window", lab / f"{dst}.window"], timeout=5)
            blocked = stage == "limited" and src == "laptop" and mode == "direct"
            expected = "possible_size_selective_loss" if blocked else "large_packets_observed"
            if json.loads(result)["result"] != expected:
                raise RuntimeError(f"{src}->{dst}: unexpected size diagnosis {result}")
    print(f"PASS   {stage} {mode} size counters, no local errors, PMTU unknown", flush=True)
    return snapshots


@contextmanager
def udp_sizes(ns, processes, sizes=(64, 1232, 1280)):
    """Exercise the signed UDP/5300 service in each direction."""
    with ExitStack() as stack:
        def bind(node, port):
            switch(ns[node])
            sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            sock.bind((f"10.250.0.{NODES[node][0]}", port))
            sock.setsockopt(socket.IPPROTO_IP, 10, 2)  # Linux IP_MTU_DISCOVER = IP_PMTUDISC_DO
            return sock

        client = bind("laptop", 0)
        server = bind("server", 5300)

        def measure(stage, mode, impaired=False, reverse=None):
            # These inner packet lengths are all multiples of 16. With MSP1
            # the IPv4 outer length is exactly 153 bytes larger.
            for inner in sizes:
                for src, dst in ((client, server), (server, client)):
                    expect_loss = impaired and src is client and inner + 153 > 1400
                    dst.settimeout(0.35 if expect_loss else 2)
                    received = 0
                    for _ in range(3):
                        payload = os.urandom(inner - 28)
                        src.sendto(payload, dst.getsockname())
                        try:
                            packet = dst.recvfrom(65535)
                        except TimeoutError:
                            continue
                        if packet != (payload, src.getsockname()):
                            raise RuntimeError("UDP payload or source mismatch")
                        received += 1
                    direction = "laptop->server" if src is client else "server->laptop"
                    path = mode if src is client else reverse or mode
                    print(f"SIZE   {stage} {path} {direction} inner={inner} received={received}/3",
                          flush=True)
                    if received != (0 if expect_loss else 3):
                        raise RuntimeError(f"unexpected {stage} delivery for {direction} at {inner}")
            check_engines(processes)

        yield measure


@contextmanager
def limit_sizes(ns, path):
    # One-way size black hole on a single path. Leave the other path, the
    # reverse direction, small authenticated checks and MTU ACKs untouched.
    switch(ns["server"])
    address, port = RELAY if path == "relay" else external("laptop")
    rule = ("INPUT", "-i", "eth0", "-p", "udp", "-s", address, "--sport", str(port),
            "-m", "length", "--length", "1401:65535", "-j", "DROP")
    firewall("-I", *rule)
    try:
        yield
    finally:
        switch(ns["server"])
        firewall("-D", *rule)


def verify_sizes(lab, ns, processes, mode):
    """Passive observation without discovery probes."""
    with udp_sizes(ns, processes) as measure:
        measure("baseline", mode)
        baseline = verify_stats(lab, processes, mode, "baseline")
        with limit_sizes(ns, "direct"):
            if mode == "direct":
                time.sleep(6.5)  # Longer than one direct-path validation lifetime.
            measure("limited", mode, impaired=mode == "direct")
            limited = verify_stats(lab, processes, mode, "limited", baseline)
        measure("restored", mode)
        verify_stats(lab, processes, mode, "restored", limited)


def verify_discovery(lab, ns, processes, client, server, mode, adaptive):
    """Confirm independent directional limits and the signed routing behavior."""
    paths = ("relay",) if mode == "relay" else ("direct", "relay")

    def check(node, peer, selected, impaired=False):
        def ready(row):
            mtu = row["mtu_discovery"]
            return all(mtu[path]["state"] == ("limited" if impaired and path == mode else "confirmed")
                       for path in paths)

        row = wait_stats(lab, processes, node, peer, selected, ready, timeout=50)
        mtu = row["mtu_discovery"]
        for path in paths:
            probe = mtu[path]
            limited = impaired and path == mode
            expected = (1385, 1232) if limited else (1433, 1280)
            if ((probe["confirmed_outer_bytes"], probe["confirmed_inner_bytes"]) != expected
                    or not probe["ack_total"] or probe["send_errors_total"] or probe["mtu_errors_total"]
                    or (limited and probe["timeout_total"] < 3)):
                raise RuntimeError(f"{node}->{peer} {path}: expected {expected}, got {probe}")
        if row["path_mtu_bytes"] != mtu[selected]["confirmed_outer_bytes"]:
            raise RuntimeError(f"{node}: selected MTU disagrees with {selected} evidence")
        if impaired:
            exporter = Path(__file__).resolve().parents[1] / "scripts" / "path_metrics.py"
            metrics = subprocess.check_output([sys.executable, "-B", exporter],
                                              input=f"path-stats {json.dumps(row)}\n",
                                              text=True, timeout=5)
            for path in paths:
                labels = f'peer="{peer}",path="{path}"'
                outer, inner = (1385, 1232) if path == mode else (1433, 1280)
                if (f'nagiori_path_mtu_bytes{{{labels}}} {outer}\n' not in metrics
                        or f'nagiori_path_mtu_inner_bytes{{{labels}}} {inner}\n' not in metrics):
                    raise RuntimeError(f"{node}: missing {path} MTU metrics for {peer}")
        if mode == "relay":
            if mtu["direct"]["sent_total"] or mtu["direct"]["confirmed_outer_bytes"] is not None:
                raise RuntimeError("relay-only published a direct MTU or sent a direct probe")
        elif not row["direct_verified"] or row["probes"]["rtt_ms"] is None:
            raise RuntimeError("a large-packet failure invalidated the direct proof")
        return row

    # 1248 bytes is the first grid point above the 1400-byte underlay.
    with udp_sizes(ns, processes, (64, 1232, 1248, 1280)) as measure:
        baseline = check("laptop", "server", mode)
        reverse = check("server", "laptop", mode)
        measure("baseline", mode)
        with limit_sizes(ns, mode):
            # Only signed adaptation may change the sender and only when a
            # full-size, authenticated alternate path has been confirmed.
            switch_path = adaptive and mode == "direct"
            selected = "relay" if switch_path else mode
            limited = check("laptop", "server", selected, impaired=True)
            check("server", "laptop", mode)
            if limited["switch_total"] != baseline["switch_total"] + int(switch_path):
                raise RuntimeError("unexpected route changes during MTU discovery")
            verify_traffic(ns, processes, client, server, selected, reverse=mode)
            measure("limited", selected, impaired=not switch_path, reverse=mode)
            print(f"PASS   one-way {mode} limit 1385 outer/1232 inner, reverse remains 1433",
                  flush=True)
        restored = check("laptop", "server", mode)
        other = check("server", "laptop", mode)
        if (restored["switch_total"] != limited["switch_total"] + int(switch_path)
                or other["switch_total"] != reverse["switch_total"]):
            raise RuntimeError("MTU recovery oscillated or changed the unaffected direction")
        verify_traffic(ns, processes, client, server, mode)
        measure("restored", mode)

    # The admin participates in the tunnel but did not opt into discovery.
    passive = wait_stats(lab, processes, "laptop", "admin", mode, lambda row: all(
        row["mtu_discovery"][path]["timeout_total"] for path in paths))
    if any(passive["mtu_discovery"][path]["ack_total"]
           or passive["mtu_discovery"][path]["confirmed_outer_bytes"] is not None for path in paths):
        raise RuntimeError("passive admin unexpectedly supplied MTU evidence")
    print("PASS   MTU recovered to 1433, no false confirmation for a passive peer", flush=True)


def verify_host_quota(lab, ns, processes, before):
    """A host may unilaterally tighten the signed budget on its own uplink."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
        server.bind(("10.250.0.5", 5300))
        server.settimeout(0.4)
        switch(ns["laptop"])
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.bind(("10.250.0.3", 0))
            # A burst shorter than one second may overlap two fixed windows.
            # At most 10 full datagrams fit into two 8192-byte windows.
            payload = os.urandom(1280 - 28)
            start = time.monotonic()
            for _ in range(32):
                client.sendto(payload, server.getsockname())
            received = 0
            try:
                while True:
                    if server.recvfrom(65535) != (payload, client.getsockname()):
                        raise RuntimeError("unexpected UDP delivery in peer quota test")
                    received += 1
            except TimeoutError:
                pass
            if time.monotonic() - start >= 1 or not 0 < received <= 2 * (LOCAL_LIMIT // 1433):
                raise RuntimeError(f"unexpected peer quota delivery {received}/32")
        row = wait_stats(lab, processes, "admin", "server", "direct", lambda s: (
            s["peer_relay_host"]["quota_drops_total"] > before["quota_drops_total"]))
        host = row["peer_relay_host"]
        if host["limit_bytes_per_second"] != LOCAL_LIMIT or host["send_errors_total"]:
            raise RuntimeError(f"invalid local quota accounting: {host}")
        print(f"PASS   local peer cap {LOCAL_LIMIT} bytes/s, {received}/32 UDP delivered", flush=True)
        time.sleep(1.1)  # Allow a new window before checking the TCP connection again.


def verify_peer_relay(lab, ns, processes, client, server, ssh, case, forced):
    """Verify the signed host with a real flow and separate counters on each leg."""
    def metrics(name):
        exporter = Path(__file__).resolve().parents[1] / "scripts" / "path_metrics.py"
        return subprocess.check_output([sys.executable, "-B", exporter], text=True, timeout=5,
                                       input=(lab / f"{name}.log").read_text(errors="replace"))

    def check(mode):
        wait_path(lab, processes, mode)
        rows = {}
        for node, peer in PAIR:
            row = wait_stats(lab, processes, node, peer, mode, lambda s: True)
            if mode == "peer-relay" and (not row["peer_relay_verified"] or row["direct_verified"]):
                raise RuntimeError(f"{node}: missing independent peer relay proof")
            rows[node] = row
        verify_traffic(ns, processes, client, server, mode, check_host=True)
        return rows

    if forced:
        check("relay")
        verify_relay_only(ns)
        return

    # All host links must be ready even in the refusal cases. Otherwise a
    # broken host route could make missing consent look properly enforced.
    for node, peer in HOST_LINKS:
        wait_stats(lab, processes, node, peer, "direct", lambda r: r["direct_verified"])
    with interrupt_direct(ns):
        if case in ("no-consent", "opt-out"):
            check("relay")
            time.sleep(6.5)  # One full proof lifetime on healthy links to admin.
            rows = check("relay")
            for node, peer in PAIR:
                log = (lab / f"{node}.log").read_text(errors="replace")
                if rows[node].get("peer_relay_verified") or f"path peer={peer} mode=peer-relay" in log:
                    raise RuntimeError(f"{node}: peer relay used despite {case}")
            admin = wait_stats(lab, processes, "admin", "laptop", "direct", lambda s: True)
            if case == "no-consent" and admin.get("peer_relay_host"):
                raise RuntimeError("host consent was inferred from a signed designation")
            print(f"PASS   {case}: both directions stayed on the operator relay", flush=True)
        else:
            rows = check("peer-relay")
            before = wait_stats(lab, processes, "admin", "server", "direct",
                                lambda s: s.get("peer_relay_host"))["peer_relay_host"]
            exchange(ns, processes, "laptop", ssh, False)
            if case == "limited":
                switch(ns["server"])
                verify_host_quota(lab, ns, processes, before)
                check("peer-relay")
            else:
                with udp_sizes(ns, processes, (64, 1280)) as measure:
                    measure("peer", "peer-relay")
                for node, peer in PAIR:
                    after = wait_stats(lab, processes, node, peer, "peer-relay", lambda s: (
                        s["peer_relay"]["verified_rx_by_size"][3] >= 3
                        and s["peer_relay"]["tx_by_size"][3] >= 3))
                    if (after["relay"]["tx_packets_total"] != rows[node]["relay"]["tx_packets_total"]
                            or after["peer_relay"]["send_errors_total"]):
                        raise RuntimeError(f"{node}: unexpected operator traffic or peer send errors")
                    exported = metrics(node)
                    if (f'nagiori_path_selected{{peer="{peer}",path="peer-relay"}} 1\n' not in exported
                            or f'nagiori_path_peer_relay_verified{{peer="{peer}"}} 1\n' not in exported):
                        raise RuntimeError(f"{node}: missing peer relay metrics")
                host = wait_stats(lab, processes, "admin", "server", "direct", lambda s: (
                    s["peer_relay_host"]["forwarded_bytes_total"] >= before["forwarded_bytes_total"]
                    + 6 * 1433))["peer_relay_host"]
                if (host["limit_bytes_per_second"] != HOST_LIMIT or host["quota_drops_total"]
                        or host["send_errors_total"] or host["forwarded_packets_total"] < 6):
                    raise RuntimeError(f"invalid peer forwarding counters: {host}")
                if metrics("admin").count(f"nagiori_peer_relay_host_limit_bytes_per_second {HOST_LIMIT}\n") != 1:
                    raise RuntimeError("host limit should be exported once per node")
                print("PASS   both peer relay legs carried data without operator forwarding", flush=True)
                with interrupt_direct(ns, HOST_LINKS):
                    check("relay")
                check("peer-relay")
    check("direct")
    print("PASS   peer relay trial retained TCP and recovered direct connectivity", flush=True)


@contextmanager
def drop_originals(ns, mode, every):
    """Drop only laptop -> server 256-byte inner packets after encryption."""
    switch(ns["server"])
    address, port = RELAY if mode == "relay" else external("laptop")
    # IPv4 + UDP + MSP1 + WireGuard + inner packet = 28 + 93 + 32 + 256.
    # DIRECT (13) or DELIVERY (10) and exact length exclude parity and reports.
    kind = "0x0a000000" if mode == "relay" else "0x0d000000"
    rule = ("INPUT", "-i", "eth0", "-p", "udp", "-s", address, "--sport", str(port),
            "-m", "length", "--length", "409", "-m", "u32", "--u32", f"32&0xff000000={kind}",
            "-m", "statistic", "--mode", "nth", "--every", str(every), "--packet", "0",
            "-j", "FEC_DROP")
    with ExitStack() as cleanup:
        firewall("-N", "FEC_DROP")
        cleanup.callback(firewall, "-X", "FEC_DROP")
        firewall("-A", "FEC_DROP", "-j", "DROP")
        cleanup.callback(firewall, "-F", "FEC_DROP")
        firewall("-I", *rule)
        cleanup.callback(firewall, "-D", *rule)
        cleanup.callback(switch, ns["server"])
        yield


def verify_fec(lab, ns, processes, mode):
    """Check real app delivery against independent one-way kernel drop counters."""
    with ExitStack() as stack:
        switch(ns["server"])
        server = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        server.bind(("10.250.0.5", 5300))
        server.settimeout(0.2)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 512 * 1024)
        switch(ns["laptop"])
        client = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        client.bind(("10.250.0.3", 0))

        def burst(inner=256):
            check_engines(processes)
            remaining = set()
            for _ in range(100):
                packet = os.urandom(inner - 28)
                remaining.add(packet)
                client.sendto(packet, server.getsockname())
                time.sleep(0.01)
            try:
                while True:
                    payload, source = server.recvfrom(65535)
                    if source != client.getsockname() or payload not in remaining:
                        raise RuntimeError("duplicate, corrupt or misdirected FEC delivery")
                    remaining.remove(payload)
            except TimeoutError:
                return len(remaining)

        def sender():
            row = latest_stats((lab / "laptop.log").read_text(errors="replace"), "server")
            if not row or row["selected"] != mode or not row.get("fec"):
                raise RuntimeError(f"missing {mode} FEC sender telemetry: {row}")
            return row["fec"]

        wait_stats(lab, processes, "laptop", "server", mode, lambda s: s.get("fec"))
        if burst() or sender()["group_size"] or sender()["parity_sent_total"]:
            raise RuntimeError("expected lossless baseline with no parity")
        recovered = 0
        for every, group in ((20, 4), (5, 2)):
            before = sender()["parity_sent_total"]
            with drop_originals(ns, mode, every):
                expected = 0
                for _ in range(10):
                    tx = sender()
                    active = tx["group_size"] == group and tx["parity_sent_total"] > before
                    lost = burst()
                    expected += 100 // every
                    rows = firewall("-L", "FEC_DROP", "-n", "-v", "-x").splitlines()
                    drops = [int(cols[0]) for row in rows if len(cols := row.split()) >= 3
                             and cols[2] == "DROP"]
                    if drops != [expected] or lost > 100 // every:
                        raise RuntimeError(f"unexpected loss: kernel={drops}, expected={expected}, app={lost}")
                    recovered += 100 // every - lost
                    if active and sender()["group_size"] == group:
                        # A partial group at a burst boundary can lose one original.
                        if lost > 1:
                            raise RuntimeError(f"no effective {group}+1 recovery: lost={lost}, {sender()}")
                        print(f"PASS   {mode} {group}+1, dropped {100 // every}/100 originals, "
                              f"received {100 - lost}/100 unique UDP payloads", flush=True)
                        break
                else:
                    raise RuntimeError(f"sender never reached {group}+1: {sender()}")

        # Fill the signed MTU while parity is still active. The additional
        # relay envelope would exceed the budget. Originals must still pass.
        for turn in range(8):
            if burst(1280 if turn == 0 else 256):
                raise RuntimeError("loss after removing the FEC impairment")
            if not sender()["group_size"]:
                break
        else:
            raise RuntimeError(f"FEC did not turn off on a clean path: {sender()}")
        rx = wait_stats(lab, processes, "server", "laptop", mode, lambda s: (
            s["fec"]["recovered_total"] >= recovered))["fec"]
        tx = sender()
        if (rx["recovered_total"] != recovered or rx["recovery_attempts_total"] != recovered
                or rx["parity_received_total"] < recovered or rx["parity_sent_total"]
                or not tx["parity_bytes_total"] or tx["send_errors_total"] or rx["send_errors_total"]):
            raise RuntimeError(f"inconsistent FEC accounting: expected={recovered}, tx={tx}, rx={rx}")
        if mode == "relay" and not tx["skipped_total"]:
            raise RuntimeError("relay did not skip oversized parity")
        print("PASS   100/100 full-MTU originals after removing loss", flush=True)
        passive = wait_stats(lab, processes, "laptop", "admin", mode, lambda s: True).get("fec")
        if passive and (passive["group_size"] or passive["parity_sent_total"]):
            raise RuntimeError("parity sent to passive admin")
        admin = wait_stats(lab, processes, "admin", "laptop", mode, lambda s: True)
        if admin.get("fec") is not None:
            raise RuntimeError("passive admin enabled FEC without consent")
        print(f"PASS   {recovered} verified recoveries, clean path restored, admin passive", flush=True)


def exercise(active, nagiori, lab, ns, processes, forced, quality, compare, legacy, adaptive, discover,
             peer_lab, fec):
    web = listen(active, ns, "server", 443)
    ssh = listen(active, ns, "server", 22)
    mode = "relay" if forced else "direct"
    wait_path(lab, processes, mode)
    switch(ns["laptop"])
    with socket.create_connection(web.getsockname(), timeout=8) as client, web.accept()[0] as peer:
        peer.settimeout(8)
        verify_traffic(ns, processes, client, peer, mode, check_host=bool(peer_lab))
        if fec:
            verify_fec(lab, ns, processes, mode)
            exchange(ns, processes, "laptop", ssh, False)
            exchange(ns, processes, "admin", ssh, True)
            verify_traffic(ns, processes, client, peer, mode)
            if forced:
                verify_relay_only(ns)
            return
        if peer_lab:
            verify_peer_relay(lab, ns, processes, client, peer, ssh, peer_lab, forced)
            if peer_lab == "host" and not forced:
                # Keep the relay host and its original consent flag running.
                with interrupt_direct(ns):
                    wait_path(lab, processes, "peer-relay")
                    verify_traffic(ns, processes, client, peer, "peer-relay", check_host=True)
                    verify_peer_withdrawal(nagiori, lab, ns, processes, web)
            return
        if discover:
            verify_discovery(lab, ns, processes, client, peer, mode, adaptive and not compare)
            if forced:
                verify_relay_only(ns)
            return
        if quality:
            verify_sizes(lab, ns, processes, mode)
        if compare:
            verify_comparison(lab, ns, processes, client, peer, mode, legacy, adaptive)
        elif adaptive and not forced:
            verify_adaptive(lab, ns, processes, client, peer, ssh)
        if forced:
            before = key_serials(lab, 1)
            exchange(ns, processes, "laptop", ssh, False)
            wait_path(lab, processes, "relay", after=before)
            verify_traffic(ns, processes, client, peer, "relay")
            verify_relay_only(ns)
            if adaptive and not compare:
                for name in ns:
                    log = (lab / f"{name}.log").read_text(errors="replace")
                    for other in ns.keys() - {name}:
                        row = latest_stats(log, other)
                        if (not row or row["probes"]["sent_total"]
                                or (row.get("relay_probes") or {}).get("sent_total")
                                or (row.get("comparison") or {}).get("candidate")):
                            raise RuntimeError(f"{name}: local relay-only left automatic probes enabled")
                print("PASS   local relay-only suppressed automatic measurements", flush=True)
            print("PASS   relay-only with fresh peer keys", flush=True)
            return
        with interrupt_direct(ns):
            wait_path(lab, processes, "relay")
            verify_traffic(ns, processes, client, peer, "relay")
            exchange(ns, processes, "laptop", ssh, False)
            exchange(ns, processes, "admin", ssh, True)
        wait_path(lab, processes, "direct")
        verify_traffic(ns, processes, client, peer, "direct")
        print("PASS   direct to relay and back without reconnecting", flush=True)
    if adaptive and not compare:
        verify_policy_update(nagiori, lab, ns, processes, web)


def publish_policy(nagiori, lab, generation, policy, rekey=REKEY_SECONDS):
    renewal = status(nagiori, lab, "renew")
    manifest = lab / "manifest.json"
    subprocess.run([*SET_PRIV, nagiori, "sign", "--state", lab / "owner",
                    "--config", lab / "network.json", "--generation", str(generation),
                    "--renew-key", renewal["public_key"], "--renew-pq-key", renewal["pq_public_key"],
                    "--rekey-seconds", str(rekey), "--relay", RELAY_ADDR,
                    "--path-policy", policy, "--out", manifest], check=True, timeout=10)
    subprocess.run([*SET_PRIV, nagiori, "renew", "--state", lab / "renew", "--manifest", manifest,
                    "--out", lab / "snapshot.json"], check=True, timeout=10)


def verify_peer_withdrawal(nagiori, lab, ns, processes, web):
    """Withdraw only the peer designation while the host links stay healthy."""
    expected = auto_payload(lab)
    del expected["peer_relay"]
    expected["payload_version"] = 4
    publish_policy(nagiori, lab, 2, "relay-allowed", expected["rekey_seconds"])
    if auto_payload(lab) != expected:
        raise RuntimeError("peer relay withdrawal changed other signed settings")
    for node, peer in HOST_LINKS + PAIR:
        mode = "relay" if (node, peer) in PAIR else "direct"
        row = wait_stats(lab, processes, node, peer, mode, lambda s: s["generation"] == 2)
        if (row["effective_path_policy"] != "relay-allowed" or row["peer_relay_verified"]
                or any(row[key] is not None for key in ("peer_relay_host", "peer_relay", "peer_relay_probes"))):
            raise RuntimeError(f"{node}->{peer}: peer relay state retained across signed withdrawal")
    if not all(key_serials(lab, 2).values()):
        raise RuntimeError("generation 2 did not replace all peer keys")
    # A new generation rebuilds the engines. Open a fresh stream and
    # check both admin legs and the operator route with kernel counters.
    switch(ns["laptop"])
    with socket.create_connection(web.getsockname(), timeout=8) as client, web.accept()[0] as peer:
        peer.settimeout(8)
        verify_traffic(ns, processes, client, peer, "relay", check_host=True)
    print("PASS   live peer relay withdrawal, host links healthy, operator carried both directions",
          flush=True)


def verify_policy_update(nagiori, lab, ns, processes, web):
    """Narrow live paths, then require local review for direct access again."""
    snapshot = lab / "snapshot.json"
    publish_policy(nagiori, lab, 2, "relay-only")
    wait_keys(lab, processes, 2)
    # Exclude generation 1 and any overlap while clients reload independently.
    for fd in ns.values():
        switch(fd)
        firewall("-Z", "OFF_RELAY")
    wait_keys(lab, processes, 2, after=key_serials(lab, 2))
    for node in ns:
        for peer in ns.keys() - {node}:
            row = wait_stats(lab, processes, node, peer, "relay", lambda s: s["generation"] == 2)
            if (row["effective_path_policy"] != "relay-only" or row["direct_verified"]
                    or row["probes"]["sent_total"] or row["direct"]["tx_packets_total"]):
                raise RuntimeError(f"{node} -> {peer}: direct activity after signed restriction")
    switch(ns["laptop"])
    with socket.create_connection(web.getsockname(), timeout=8) as client, web.accept()[0] as peer:
        peer.settimeout(8)
        verify_traffic(ns, processes, client, peer, "relay")
    verify_relay_only(ns)
    print("PASS   live relay-only restriction survived rekeying", flush=True)

    # Permit direct paths without enabling quality switching. No ACL changes.
    publish_policy(nagiori, lab, 3, "relay-allowed")
    for name in ns:
        if processes[name].wait(timeout=8) != 1:
            raise RuntimeError(f"{name}: lifting relay-only did not stop the engine")
        info = status(nagiori, lab, name)
        review = json.loads(subprocess.check_output([
            *SET_PRIV, nagiori, "review", "--state", lab / name, "--snapshot", snapshot], timeout=5))
        if (info["generation"] != 3 or info["local_policy_accepted"] is not False
                or review["changes"] or not review["approval_required"] or not review["path_approval_required"]
                or review["previous_path"] != {"policy": "relay-only", "relay": RELAY_ADDR}
                or review["path_policy"] != "relay-allowed" or review["relay"] != RELAY_ADDR):
            raise RuntimeError(f"{name}: direct access was not held for local approval")
    verify_relay_only(ns)
    print("PASS   re-enabling direct paths stopped all clients for local approval", flush=True)


def run(nagiori, force_locally, quality, compare, legacy=None, policy=None, discover=False,
        peer_lab=None, fec=False):
    if os.geteuid() == 0:
        raise RuntimeError("use unshare as an ordinary user with --map-current-user")
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        os.environ["XTABLES_LOCKFILE"] = str(Path(tmp) / "xtables.lock")
        ns, relay = network(stack, discover)
        initial = {}
        for name, fd in ns.items():
            switch(fd)
            initial[name] = routes()
        lab = Path(tmp) / "lab"
        # Separate route failure from the key-rotation timer. Test automatic
        # rekeying over the relay in its own run with a short interval.
        # Never add the local flag just because a signed policy requires the
        # relay. The test must detect a client ignoring the owner's policy.
        forced = force_locally or policy == "relay-only"
        if peer_lab:
            policy = "relay-allowed"
        policy_args = ["--path-policy", policy] if policy else []
        if peer_lab:
            policy_args.extend(["--peer-relay", "admin", "--peer-relay-bytes-per-second", str(HOST_LIMIT)])
        rekey = "10" if forced and not (discover or fec) else "120"
        subprocess.run([*SET_PRIV, nagiori, "demo", "--pq", "auto", "--underlay", "192.0.2.0",
                        *policy_args,
                        "--relay", RELAY_ADDR, "--rekey-seconds", rekey,
                        "--dir", lab], check=True, timeout=20)
        if policy:
            payload = json.loads(json.loads((lab / "snapshot.json").read_bytes())["manifest"]["payload"])
            if (payload.get("payload_version") != (5 if peer_lab else 4)
                    or payload.get("path_policy") != policy):
                raise RuntimeError(f"demo did not sign the requested path policy {policy}")
            if peer_lab:
                if payload.get("peer_relay") != {"node": "admin", "bytes_per_second": HOST_LIMIT}:
                    raise RuntimeError("incorrect signed peer relay designation")
                switch(ns["laptop"])
                denied = subprocess.run([
                    *SET_PRIV, nagiori, "up", "--dry-run", "--state", lab / "laptop",
                    "--snapshot", lab / "snapshot.json", "--ticket", lab / "laptop.ticket",
                    "--host-peer-relay", str(HOST_LIMIT),
                ], capture_output=True, timeout=10)
                if denied.returncode != 1 or b"peer relay" not in denied.stderr.lower().replace(b"-", b" "):
                    raise RuntimeError(f"non-designated host check failed: {denied.stderr!r}")
                print("PASS   signed host designation blocks unauthorized local hosting", flush=True)
        with report_failures(lab), ExitStack() as active:
            stats = quality or compare or policy is not None or fec
            processes = start(active, nagiori, lab, ns, relay, force_locally, stats, compare, legacy,
                              discover, peer_lab, fec)
            exercise(active, nagiori, lab, ns, processes, forced, quality, compare, legacy,
                     policy == "adaptive", discover, peer_lab, fec)
            if discover:
                verify_mtu_probes(ns, relay)
        check_restored(ns, initial)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nagiori", type=Path, nargs="?", default=Path("target/release/nagiori"))
    parser.add_argument("--relay-only", action="store_true", help="force the relay throughout")
    sizes = parser.add_mutually_exclusive_group()
    sizes.add_argument("--path-quality", action="store_true",
                       help="check path statistics and one-way, size-selective UDP loss")
    sizes.add_argument("--discover-mtu", action="store_true",
                       help="verify active path MTU discovery, one-way loss and recovery")
    sizes.add_argument("--peer-relay", choices=("host", "no-consent", "opt-out", "limited"),
                       nargs="?", const="host", help="test a signed peer relay via admin")
    sizes.add_argument("--adaptive-fec", action="store_true",
                       help="verify adaptive parity and authenticated UDP recovery at 5%% and 20%% loss")
    parser.add_argument("--compare-paths", action="store_true",
                        help="verify opt-in relay RTT and advisory path comparisons")
    parser.add_argument("--path-policy", choices=("adaptive", "relay-only", "relay-allowed"),
                        help="sign a relay-capable policy and verify actual traffic in both directions")
    parser.add_argument("--legacy", type=Path, metavar="BINARY",
                        help="use an earlier v3 executable for the relay and non-participating admin")
    args = parser.parse_args()
    if args.adaptive_fec and (args.compare_paths or args.path_policy or args.legacy):
        parser.error("--adaptive-fec requires current binaries without path comparison or policy overrides")
    if args.peer_relay and (args.compare_paths or args.path_policy or args.legacy
                            or (args.relay_only and args.peer_relay != "host")):
        parser.error("--peer-relay signs relay-allowed and requires current binaries without comparison")
    if args.legacy and (not args.compare_paths or args.path_policy or args.discover_mtu):
        parser.error("--legacy requires --compare-paths without --path-policy or --discover-mtu")
    run(args.nagiori.resolve(strict=True), args.relay_only, args.path_quality, args.compare_paths,
        args.legacy.resolve(strict=True) if args.legacy else None, args.path_policy, args.discover_mtu,
        args.peer_relay, args.adaptive_fec)
