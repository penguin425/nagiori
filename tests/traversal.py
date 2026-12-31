#!/usr/bin/env python3
"""T14 IPv4 traversal between two isolated, kernel-translated UDP sockets.

    unshare --user --map-current-user --keep-caps --net -- \
        python3 -B tests/traversal.py target/release/nagiori

Requires the Linux NAT lab prerequisites including iptables length and u32.
No relay, TUN, external network, or application connection is used.
"""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import select
import subprocess
import tempfile
import time

from nat import PAIR, RELAY as OBSERVER, RELAY_ADDR as OBSERVER_ADDR, external, firewall, network
from netns import NODES, SET_PRIV, auto_payload, routes, stop, switch


def signed(name):
    index, port = NODES[name]
    return f"192.0.2.{index}", port


def endpoint(address):
    return f"{address[0]}:{address[1]}"


def allow_udp(source, target, payload, *checks):
    # OUTPUT sees the signed source socket before POSTROUTING applies SNAT.
    firewall("-A", "T14", "-p", "udp", "-s", source[0], "--sport", str(source[1]),
             "-d", target[0], "--dport", str(target[1]),
             "-m", "length", "--length", str(28 + payload), *checks, "-j", "RETURN")


def instrument(ns):
    """Count allowed traffic separately and catch all other UDP and TCP."""
    labels = {}
    for name, fd in ns.items():
        switch(fd)
        firewall("-N", "T14")
        firewall("-I", "OUTPUT", "-j", "T14")
        labels[name] = []
        if name == "observer":
            for node, _ in PAIR:
                for kind, size in (("binding", 72), ("poll", 322)):
                    allow_udp(OBSERVER, external(node), size)
                    labels[name].append((node, kind))
        else:
            peer = dict(PAIR)[name]
            allow_udp(signed(name), OBSERVER, 72)
            allow_udp(signed(name), OBSERVER, 322)
            labels[name].extend(("binding", "poll"))
            for kind, target in (("stun", external(peer)), ("lan", signed(peer))):
                # The direct reachability probes start with NGP1.
                allow_udp(signed(name), target, 136, "-m", "u32", "--u32", "28=0x4e475031")
                labels[name].append(kind)
            # Only a signed LAN peer can bypass SNAT. The observer and the
            # public candidate use the translated address and port throughout.
            addr, port = signed(peer)
            firewall("-t", "nat", "-I", "POSTROUTING", "-o", "eth0", "-p", "udp",
                     "-d", addr, "--dport", str(port), "-j", "ACCEPT")
        for protocol in ("udp", "tcp"):
            firewall("-A", "T14", "-p", protocol, "-j", "DROP")
            labels[name].append(protocol)
    return labels


def counters(ns, labels):
    counts = {}
    for name, fd in ns.items():
        switch(fd)
        rows = firewall("-n", "-v", "-x", "-L", "T14").splitlines()
        values = [int(cols[0]) for row in rows if len(cols := row.split()) >= 3
                  and cols[2] in ("RETURN", "DROP")]
        counts[name] = dict(zip(labels[name], values, strict=True))
        if counts[name]["udp"] or counts[name]["tcp"]:
            raise RuntimeError(f"{name} sent an unexpected datagram or TCP packet: {counts}")
    for node, _ in PAIR:
        tx = counts[node]
        for kind, limit in (("binding", 5), ("poll", 32), ("stun", 16), ("lan", 16)):
            if tx[kind] > limit:
                raise RuntimeError(f"{node} exceeded its {kind} limit: {counts}")
        for kind in ("binding", "poll"):
            # Request and response lengths match exactly in each class.
            if counts["observer"][node, kind] > tx[kind]:
                raise RuntimeError(f"observer amplified {node} {kind}: {counts}")
    return counts


def observer(stack, binary, lab, fd):
    switch(fd)
    process = subprocess.Popen([
        *SET_PRIV, binary, "observer", "--config", lab / "network.json",
        "--listen", OBSERVER_ADDR, "--lab",
    ], stderr=subprocess.PIPE, text=True)
    stack.callback(process.stderr.close)
    stack.callback(stop, process)
    if not select.select([process.stderr], [], [], 5)[0]:
        raise RuntimeError("observer did not publish its ephemeral key")
    line = process.stderr.readline()
    match = re.search(r"observer-key ([0-9a-f]{64})\b", line)
    if not match:
        raise RuntimeError(f"unexpected observer startup: {line}")
    return process, match[1]


def trial(binary, lab, ns, labels, case):
    """Each case starts with a fresh observer and empty candidate cache."""
    success = case in ("stun", "lan", "one-lan", "fallback")
    selected = "lan" if case == "lan" else "stun"
    with ExitStack() as active:
        for fd in ns.values():
            switch(fd)
            firewall("-Z", "T14")
        server, key = observer(active, binary, lab, ns["observer"])
        if case == "wrong-pin":
            # Ed25519 public test key from RFC 8032, independent of this observer.
            key = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        processes = {}
        for name, peer in PAIR:
            if case == "alone" and name == "server":
                continue
            switch(ns[name])
            cmd = [*SET_PRIV, binary, "nat-check", "--state", lab / name, "--peer", peer,
                   "--port", "22" if case == "denied" else "443", "--observer", OBSERVER_ADDR,
                   "--observer-key", key, "--lab"]
            if name == "server":
                cmd.append("--accept")
            if case in ("lan", "fallback") or (case == "one-lan" and name == "laptop"):
                cmd.append("--allow-lan")
            if case in ("blocked", "fallback"):
                address = external if case == "blocked" else signed
                rule = ("INPUT", "-p", "udp", "-s", address(peer)[0], "-j", "DROP")
                firewall("-I", *rule)
                active.callback(firewall, "-D", *rule)
                active.callback(switch, ns[name])
            process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            active.callback(stop, process)
            processes[name] = process

        deadline = time.monotonic() + 16
        for name, process in processes.items():
            out, err = process.communicate(timeout=max(0.1, deadline - time.monotonic()))
            if process.returncode != (0 if success else 1):
                raise RuntimeError(f"{case} {name} exited {process.returncode}: {out} {err}")
            if success:
                peer = dict(PAIR)[name]
                address = signed if selected == "lan" else external
                result = json.loads(out)
                if (result.get("reachable") is not True or result.get("provisional") is not True
                        or result.get("peer") != peer or result.get("path") != selected
                        or result.get("local_candidate") != endpoint(address(name))
                        or result.get("remote_candidate") != endpoint(address(peer))):
                    raise RuntimeError(f"{case} {name} got an unexpected path: {result}")
        if server.poll() is not None:
            raise RuntimeError("observer exited during the trial")
        counts = counters(ns, labels)
        for name, _ in PAIR:
            tx = counts[name]
            if case == "denied" or name not in processes:
                if any(tx.values()):
                    raise RuntimeError(f"{case} {name} should be silent: {counts}")
                continue
            if not tx["binding"] or not tx["poll"]:
                raise RuntimeError(f"{case} {name} did not discover and exchange candidates: {counts}")
            expected = ({"stun", "lan"} if case == "fallback" else
                        set() if case in ("alone", "wrong-pin") else {selected})
            for kind in ("stun", "lan"):
                if bool(tx[kind]) != (kind in expected):
                    raise RuntimeError(f"{case} {name} sent unexpected probes: {counts}")
        print(f"PASS   {case}  laptop={counts['laptop']}  server={counts['server']}", flush=True)


def run(binary):
    if os.geteuid() == 0:
        raise RuntimeError("use unshare as an ordinary user with --map-current-user")
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        os.environ["XTABLES_LOCKFILE"] = str(Path(tmp) / "xtables.lock")
        # Reuse only the lab topology. The fourth namespace runs a UDP
        # observer and has no credentials or service for data forwarding.
        clients, fourth = network(stack, False)
        ns = {"laptop": clients["laptop"], "server": clients["server"], "observer": fourth}
        initial = {}
        for name, fd in ns.items():
            switch(fd)
            initial[name] = routes()
        lab = Path(tmp) / "lab"
        subprocess.run([*SET_PRIV, binary, "demo", "--pq", "auto", "--underlay", "192.0.2.0",
                        "--path-policy", "direct-only", "--dir", lab], check=True, timeout=20)
        payload = auto_payload(lab)
        if payload.get("path_policy") != "direct-only" or "relay" in payload:
            raise RuntimeError("expected a signed direct-only network without any relay")
        labels = instrument(ns)
        for case in ("denied", "alone", "stun", "lan", "one-lan", "fallback", "blocked", "wrong-pin"):
            trial(binary, lab, ns, labels, case)
        for name, fd in ns.items():
            switch(fd)
            if routes() != initial[name]:
                raise RuntimeError(f"{name} routing table changed")
        print("PASS   T14 bounded UDP checks, no observer amplification, TCP or forbidden traffic")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nagiori", type=Path, nargs="?", default=Path("target/release/nagiori"))
    run(parser.parse_args().nagiori.resolve(strict=True))
