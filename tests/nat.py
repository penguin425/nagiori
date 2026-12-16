#!/usr/bin/env python3
"""Linux NAT and relay lab. Use a disposable user namespace as in netns.py.

    unshare --user --map-current-user --keep-caps --net -- \
        python3 -B tests/nat.py target/release/nagiori [--relay-only]

Requires iproute2 and iptables. Each of the three isolated clients performs
kernel SNAT on its own outside link, with a distinct test address and UDP port.
The relay runs in a fourth namespace. No external network or host rules are used.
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

from netns import (NODES, SET_PRIV, check_engines, check_restored, exchange, ip,
                   key_serials, listen, private_net, receive, report_failures,
                   routes, setup, stop, switch, tunnel)


RELAY = ("192.0.2.1", 52200)
RELAY_ADDR = f"{RELAY[0]}:{RELAY[1]}"
PAIR = (("laptop", "server"), ("server", "laptop"))


def external(name):
    index, port = NODES[name]
    return f"198.51.100.{index}", port + 3000


def firewall(*args):
    return subprocess.check_output(["iptables", *args], timeout=5, text=True)


def network(stack):
    ns = setup(stack)
    # setup leaves us in its newly created bridge namespace.
    bridge = os.open("/proc/self/ns/net", os.O_RDONLY)
    stack.callback(os.close, bridge)
    relay = private_net(stack)
    ip("link", "add", "eth0", "type", "veth", "peer", "name", "uplink1")
    ip("link", "set", "uplink1", "netns", f"/proc/self/fd/{bridge}", pass_fds=(bridge,))
    ip("addr", "add", f"{RELAY[0]}/24", "dev", "eth0")
    ip("addr", "add", "198.51.100.1/24", "dev", "eth0")
    ip("link", "set", "eth0", "up")
    ip("link", "set", "lo", "up")
    switch(bridge)
    ip("link", "set", "uplink1", "master", "br0")
    ip("link", "set", "uplink1", "up")
    for name, (idx, port) in NODES.items():
        switch(ns[name])
        address, mapped = external(name)
        ip("addr", "add", f"{address}/24", "dev", "eth0")
        ip("route", "replace", "198.51.100.0/24", "dev", "eth0", "src", f"192.0.2.{idx}")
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
        # Count only sizeable encrypted payloads. Exclude probes/heartbeats
        # and key exchange (TCP) when proving the actual data path.
        for target, dest in [RELAY, *(external(peer) for peer in NODES if peer != name)]:
            firewall("-A", "OUTPUT", "-o", "eth0", "-p", "udp", "-d", target,
                     "--dport", str(dest), "-m", "length", "--length", "1000:1500", "-j", "ACCEPT")
    return ns, relay


def verify_mapping(ns, relay):
    """Observe actual translations before starting nagiori. Use a separate receiver
    port so this preflight never establishes any of the direct peer mappings.
    """
    switch(relay)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as observer:
        observer.bind((RELAY[0], RELAY[1] - 1))
        observer.settimeout(5)
        for name, (_, port) in NODES.items():
            switch(ns[name])
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                sender.bind(("0.0.0.0", port))
                sender.settimeout(4)
                message = os.urandom(16)
                sender.sendto(message, observer.getsockname())
                received, addr = observer.recvfrom(64)
                if received != message or addr != external(name):
                    raise RuntimeError(f"{name}: unexpected UDP mapping {addr}")
                observer.sendto(message, addr)
                if sender.recvfrom(64) != (message, observer.getsockname()):
                    raise RuntimeError(f"{name}: broken reverse mapping")
                print(f"SNAT   {name} UDP {port} -> {addr[0]}:{addr[1]}", flush=True)


def start(stack, nagiori, lab, ns, relay, forced):
    def launch(name, args, **fds):
        with (lab / f"{name}.log").open("xb") as log:
            process = subprocess.Popen([*SET_PRIV, nagiori, *args], stderr=log, **fds)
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
            if forced:
                args.append("--relay-only")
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
            modes = re.findall(rf"path peer={peer} mode=(\w+)", log)
            paths[node] = modes[-1] if modes else None
        if ready and all(current == mode for current in paths.values()):
            print(f"PATH   laptop <-> server via {mode}", flush=True)
            return
        if time.monotonic() >= deadline:
            raise RuntimeError(f"waiting for {mode} timed out: paths={paths}, serials={serials}")
        time.sleep(0.1)


@contextmanager
def interrupt_direct(ns):
    """Drop the two outside UDP flows only. Leave relay and admin reachable."""
    with ExitStack() as cleanup:
        for name, peer in PAIR:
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
        switch(ns[name])
        target = RELAY[0] if mode == "relay" else external(peer)[0]
        rows = firewall("-L", "OUTPUT", "-n", "-v", "-x").splitlines()
        values = [int(cols[0]) for row in rows if len(cols := row.split()) >= 9
                  and cols[2] == "ACCEPT" and cols[8] == target]
        if len(values) != 1:
            raise RuntimeError(f"no unique UDP counter for {target}: {rows}")
        counts[name] = values[0]
    return counts


def verify_traffic(ns, processes, client, peer, mode):
    old = counters(ns, mode)
    for sender, recipient in ((client, peer), (peer, client)):
        payload = os.urandom(1100)
        sender.sendall(payload)
        receive(recipient, payload)
    check_engines(processes)
    new = counters(ns, mode)
    if any(new[name] <= count for name, count in old.items()):
        raise RuntimeError(f"bidirectional data did not traverse {mode}: {old} -> {new}")
    print(f"PASS   same TCP connection and both UDP payload counters via {mode}", flush=True)


def verify_relay_only(ns):
    for name, fd in ns.items():
        switch(fd)
        rows = firewall("-L", "OFF_RELAY", "-n", "-v", "-x").splitlines()
        counts = [int(cols[0]) for row in rows if len(cols := row.split()) >= 3
                  and cols[2] == "RETURN"]
        if counts != [0]:
            raise RuntimeError(f"{name}: unexpected off-relay TCP/UDP counters {counts}")
    print("PASS   zero non-relay TCP/UDP packets on all three outside interfaces", flush=True)


def exercise(active, lab, ns, processes, forced):
    web = listen(active, ns, "server", 443)
    ssh = listen(active, ns, "server", 22)
    mode = "relay" if forced else "direct"
    wait_path(lab, processes, mode)
    switch(ns["laptop"])
    with socket.create_connection(web.getsockname(), timeout=8) as client, web.accept()[0] as peer:
        peer.settimeout(8)
        verify_traffic(ns, processes, client, peer, mode)
        if forced:
            before = key_serials(lab, 1)
            exchange(ns, processes, "laptop", ssh, False)
            wait_path(lab, processes, "relay", after=before)
            verify_traffic(ns, processes, client, peer, "relay")
            verify_relay_only(ns)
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


def run(nagiori, forced):
    if os.geteuid() == 0:
        raise RuntimeError("use unshare as an ordinary user with --map-current-user")
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        os.environ["XTABLES_LOCKFILE"] = str(Path(tmp) / "xtables.lock")
        ns, relay = network(stack)
        verify_mapping(ns, relay)
        initial = {}
        for name, fd in ns.items():
            switch(fd)
            initial[name] = routes()
        lab = Path(tmp) / "lab"
        # Separate route failure from the key-rotation timer. Test automatic
        # rekeying over the relay in its own run with a short interval.
        subprocess.run([*SET_PRIV, nagiori, "demo", "--pq", "auto", "--underlay", "192.0.2.0",
                        "--relay", RELAY_ADDR, "--rekey-seconds", "10" if forced else "120",
                        "--dir", lab], check=True, timeout=20)
        with report_failures(lab), ExitStack() as active:
            processes = start(active, nagiori, lab, ns, relay, forced)
            exercise(active, lab, ns, processes, forced)
        check_restored(ns, initial)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nagiori", type=Path, nargs="?", default=Path("target/release/nagiori"))
    parser.add_argument("--relay-only", action="store_true", help="force the relay throughout")
    args = parser.parse_args()
    run(args.nagiori.resolve(strict=True), args.relay_only)
