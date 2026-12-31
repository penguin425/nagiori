#!/usr/bin/env python3
"""T15 on isolated Linux SNAT links, with no relay and a temporary observer.

    unshare --user --map-current-user --keep-caps --net -- \
        python3 -B tests/direct.py target/release/nagiori [--loss] [--negative]

Requires the NAT and TUN lab prerequisites, iptables length and u32, and
optionally limit for the single dropped key-exchange datagram.
"""
import argparse
from contextlib import ExitStack, contextmanager
import os
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import time

from nat import PAIR, external, firewall, network, udp_sizes, verify_traffic
from netns import (NODES, REKEY_SECONDS, SET_PRIV, auto_payload, check_engines,
                   check_restored, exchange, issue_snapshot, listen, report_failures,
                   routes, status, stop, switch, tunnel)
from traversal import OBSERVER, OBSERVER_ADDR, observer, signed


KEY_FRAME = ("-m", "u32", "--u32", "28=0x4e474b31")  # NGK1
LABELS = ("binding", "poll", "probe", "key", "wireguard", "udp", "tcp")


def udp(node, target):
    """Match the signed source port before the kernel applies SNAT."""
    addr, port = signed(node)
    return ("-p", "udp", "-s", addr, "--sport", str(port),
            "-d", target[0], "--dport", str(target[1]))


def instrument(ns):
    for name, peer in PAIR:
        switch(ns[name])
        firewall("-N", "T15")
        firewall("-I", "OUTPUT", "-o", "eth0", "-j", "T15")
        for size in (72, 322):
            firewall("-A", "T15", *udp(name, OBSERVER), "-m", "length",
                     "--length", str(28 + size), "-j", "RETURN")
        direct = udp(name, external(peer))
        firewall("-A", "T15", *direct, "-m", "length", "--length", "164",
                 "-m", "u32", "--u32", "28=0x4e475031", "-j", "RETURN")  # NGP1
        firewall("-A", "T15", *direct, *KEY_FRAME, "-j", "RETURN")
        firewall("-A", "T15", *direct, "-m", "u32", "--u32",
                 "28=0x01000000,0x02000000,0x03000000,0x04000000", "-j", "RETURN")
        for proto in ("udp", "tcp"):
            firewall("-A", "T15", "-p", proto, "-j", "DROP")


def counts(chain):
    rows = firewall("-n", "-v", "-x", "-L", chain).splitlines()
    return [int(c[0]) for row in rows if len(c := row.split()) >= 3
            and c[2] in ("RETURN", "DROP")]


def counters(ns):
    result = {}
    for name, _ in PAIR:
        switch(ns[name])
        row = dict(zip(LABELS, counts("T15"), strict=True))
        if row["tcp"] or row["udp"]:
            raise RuntimeError(f"{name} sent unexpected underlay traffic: {row}")
        result[name] = row
    return result


@contextmanager
def drop_keys(ns, *, once=False):
    """Keep WireGuard UDP available. Block NGK1 only on the selected link."""
    nodes = PAIR[:1] if once else PAIR
    with ExitStack() as cleanup:
        for name, peer in nodes:
            switch(ns[name])
            rule = ("OUTPUT", "-o", "eth0", *udp(name, external(peer)), *KEY_FRAME,
                    "-j", "T15_LOSS")
            firewall("-N", "T15_LOSS")
            cleanup.callback(firewall, "-X", "T15_LOSS")
            limit = ("-m", "limit", "--limit", "1/hour", "--limit-burst", "1") if once else ()
            firewall("-A", "T15_LOSS", *limit, "-j", "DROP")
            cleanup.callback(firewall, "-F", "T15_LOSS")
            firewall("-I", *rule)
            cleanup.callback(firewall, "-D", *rule)
            cleanup.callback(switch, ns[name])
        yield
        dropped = 0
        for name, _ in nodes:
            switch(ns[name])
            dropped += counts("T15_LOSS")[0]
        if (once and dropped != 1) or not dropped:
            raise RuntimeError(f"unexpected NGK1 loss count: {dropped}")
        print(f"PASS   dropped {dropped} NGK1 packets, ordinary UDP remained available", flush=True)


def start(stack, binary, lab, ns, pin, *, mixed=False):
    engines = {}
    for name, peer in PAIR:
        switch(ns[name])
        args = [*SET_PRIV, binary, "up", "--state", lab / name, "--snapshot", lab / "snapshot.json",
                "--interface", "mesh0", "--nat-peer", peer, "--nat-port", "443",
                "--observer", OBSERVER_ADDR, "--observer-key", pin, "--lab"]
        if name == "server":
            args.append("--nat-accept")
        log = stack.enter_context((lab / f"{name}.log").open("xb"))
        if mixed and name == "server":
            args = [*SET_PRIV, binary, "nat-check", "--state", lab / name, "--peer", peer,
                    "--port", "443", "--observer", OBSERVER_ADDR, "--observer-key", pin,
                    "--lab", "--accept"]
            engines[name] = subprocess.Popen(args, stdout=log, stderr=log)
        else:
            with tunnel(NODES[name][0]) as tun:
                engines[name] = subprocess.Popen(args, stdin=tun, stdout=tun, stderr=log)
        stack.callback(stop, engines[name])
    return engines


def wait_keys(lab, engines, serial, *, expires_by=None):
    expired = expires_by is not None
    deadline = expires_by if expired else time.monotonic() + 15
    while True:
        check_engines(engines)
        ready = True
        for node, peer in PAIR:
            log = (lab / f"{node}.log").read_text(errors="replace")
            installs = re.findall(r"auto-key peer=(\S+) generation=(\d+) serial=(\d+)\b", log)
            expected = [(peer, "1", str(i)) for i in range(1, serial + 1)]
            if installs != expected[:len(installs)]:
                raise RuntimeError(f"unexpected key install on {node}: {installs}")
            if installs != expected or (expired and f"auto-key expired peer={peer} " not in log):
                ready = False
        if ready:
            print(f"PASS   both nodes at serial {serial}, expired={expired}", flush=True)
            return
        if time.monotonic() >= deadline:
            raise RuntimeError(f"timed out waiting for serial {serial}, expired={expired}")
        time.sleep(0.08)


def exercise(stack, lab, ns, engines, discovery):
    before = counters(ns)
    if any(not all(row[k] for k in ("binding", "poll", "probe", "key")) for row in before.values()):
        raise RuntimeError(f"missing candidate exchange or direct handshake: {before}")
    stop(discovery)
    print("PASS   stopped observer immediately after initial key installation", flush=True)

    web = listen(stack, ns, "server", 443)
    ssh = listen(stack, ns, "server", 22)
    switch(ns["laptop"])
    with socket.create_connection(web.getsockname(), timeout=8) as client, web.accept()[0] as peer:
        peer.settimeout(8)
        verify_traffic(ns, engines, client, peer, "direct")
        exchange(ns, engines, "laptop", ssh, False)
        wait_keys(lab, engines, 2)
        verify_traffic(ns, engines, client, peer, "direct")
        with udp_sizes(ns, engines, (64, 1280, 1380)) as measure:
            measure("after first rekey", "direct")
        wait_keys(lab, engines, 3)
        # Expiry is based on the start of the last successful exchange. Its
        # completion time is a conservative upper bound for this black-box test.
        expires_by = time.monotonic() + 3 * REKEY_SECONDS + 1
        verify_traffic(ns, engines, client, peer, "direct")
        print("PASS   one established TCP connection across two direct rekeys", flush=True)

        with drop_keys(ns):
            # Remain usable across a missed rekey while the previous key is valid.
            time.sleep(REKEY_SECONDS + 1)
            verify_traffic(ns, engines, client, peer, "direct")
            wait_keys(lab, engines, 3, expires_by=expires_by)
            client.sendall(os.urandom(32))
            peer.settimeout(1)
            try:
                peer.recv(32)
            except TimeoutError:
                pass
            else:
                raise RuntimeError("expired key allowed established TCP traffic")
            exchange(ns, engines, "laptop", web, False)
    wait_keys(lab, engines, 4)
    exchange(ns, engines, "laptop", web, True)
    after = counters(ns)
    for name, row in after.items():
        if (any(row[k] != before[name][k] for k in ("binding", "poll", "probe"))
                or any(row[k] <= before[name][k] for k in ("key", "wireguard"))):
            raise RuntimeError(f"unexpected underlay traffic after observer shutdown: {before} -> {after}")
    print(f"PASS   direct recovery, no further observer, relay or TCP traffic: {after}", flush=True)


def negative_trials(binary, lab, ns, fourth, initial):
    for mixed in (True, False):
        case = "diagnostic-only" if mixed else "missing-confirmation"
        with report_failures(lab), ExitStack() as active:
            _, pin = observer(active, binary, lab, fourth)
            if not mixed:
                # Drop full-size proofs in one direction. Both TLS streams and
                # smaller G08 probes must still work. No WG key may activate.
                switch(ns["laptop"])
                rule = ("OUTPUT", "-o", "eth0", *udp("laptop", external("server")),
                        *KEY_FRAME, "-m", "length", "--length", "1452", "-j", "DROP")
                firewall("-I", *rule)
                active.callback(firewall, "-D", *rule)
                active.callback(switch, ns["laptop"])
            engines = start(active, binary, lab, ns, pin, mixed=mixed)
            for name, process in engines.items():
                if process.wait(timeout=15) != 1:
                    raise RuntimeError(f"{case} failed to stop {name}")
                log = (lab / f"{name}.log").read_text(errors="replace")
                if "serial=" in log or "consent" not in log and "authorization expired" not in log:
                    raise RuntimeError(f"{case} unexpected result for {name}")
            if not mixed:
                switch(ns["laptop"])
                if not counts("OUTPUT")[0]:
                    raise RuntimeError("no full-size confirmation packets dropped")
            for name, row in counters(ns).items():
                if (not row["poll"] or row["wireguard"] or bool(row["key"]) == mixed
                        or bool(row["probe"]) == mixed):
                    raise RuntimeError(f"{case} unexpected traffic on {name}: {row}")
        check_restored(ns, initial)
        for name, fd in ns.items():
            switch(fd)
            firewall("-Z", "T15")
            (lab / f"{name}.log").rename(lab / f"{case}.{name}.log")
        print(f"PASS   {case} prevented activation at both ends", flush=True)


def run(binary, loss, negative):
    if os.geteuid() == 0:
        raise RuntimeError("use unshare as an ordinary user with --map-current-user")
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        os.environ["XTABLES_LOCKFILE"] = str(Path(tmp) / "xtables.lock")
        clients, fourth = network(stack, False)
        ns = {name: clients[name] for name, _ in PAIR}
        initial = {}
        for name, fd in ns.items():
            switch(fd)
            initial[name] = routes()
        instrument(ns)
        lab = Path(tmp) / "lab"
        subprocess.run([*SET_PRIV, binary, "demo", "--dir", lab, "--pq", "auto",
                        "--underlay", "192.0.2.0", "--path-policy", "direct-only",
                        "--rekey-seconds", str(REKEY_SECONDS)], check=True, timeout=20)
        config = auto_payload(lab)
        if (config.get("path_policy") != "direct-only" or "relay" in config
                or config["rekey_seconds"] != REKEY_SECONDS or config["network"]["mtu"] != 1380):
            raise RuntimeError("unexpected direct-only profile")
        if negative:
            negative_trials(binary, lab, ns, fourth, initial)
        with report_failures(lab), ExitStack() as active:
            discovery, pin = observer(active, binary, lab, fourth)
            with ExitStack() as impairment:
                if loss:
                    impairment.enter_context(drop_keys(ns, once=True))
                engines = start(active, binary, lab, ns, pin)
                wait_keys(lab, engines, 1)
            exercise(active, lab, ns, engines, discovery)
            # Even unchanged ACLs do not carry NAT consent to a new generation.
            issue_snapshot(binary, lab, config["network"], 2, 86400, profile="auto")
            for name, process in engines.items():
                if process.wait(timeout=8) != 1:
                    raise RuntimeError(f"{name} did not stop after generation change")
                log = (lab / f"{name}.log").read_text(errors="replace")
                if ("generation changed, repeat NAT consent" not in log
                        or status(binary, lab, name)["generation"] != 2):
                    raise RuntimeError(f"{name} did not record and retire the old path")
            print("PASS   generation 2 recorded, both nodes require fresh consent", flush=True)
        check_restored(ns, initial)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nagiori", type=Path, nargs="?", default=Path("target/release/nagiori"))
    parser.add_argument("--loss", action="store_true", help="drop the first direct key frame")
    parser.add_argument("--negative", action="store_true",
                        help="also check diagnostic-only consent and one-way proof loss")
    args = parser.parse_args()
    run(args.nagiori.resolve(strict=True), args.loss, args.negative)
