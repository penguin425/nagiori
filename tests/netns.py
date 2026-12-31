#!/usr/bin/env python3
"""Run as a non-root user, from the workspace, on Linux with Python >= 3.12.

    unshare --user --map-current-user --keep-caps --net -- \
        python3 tests/netns.py target/debug/nagiori [--pq | --auto [--outage] | --guard] \
            [--path-policy direct-only]

Creates an isolated bridge and three private network namespaces. It does not use
named namespaces, modify existing links or routes, or need an external peer.
Each engine has a single inherited non-persistent TUN and no capabilities.
"""

import argparse
import errno
import fcntl
import json
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import tempfile
import time
from contextlib import ExitStack, contextmanager

NS_PATH = "/proc/self/ns/net"
NODES = {"admin": (2, 51101), "laptop": (3, 51102), "server": (5, 51103)}
SET_PRIV = [
    "setpriv", "--bounding-set=-all", "--ambient-caps=-all", "--inh-caps=-all",
    "--no-new-privs", "--pdeathsig", "SIGKILL", "--",
]
REKEY_SECONDS = 5


def private_net(stack):
    """Create a fresh namespace, fail closed before any reconfiguration."""
    previous = os.stat(NS_PATH).st_ino
    os.unshare(os.CLONE_NEWNET)
    fd = os.open(NS_PATH, os.O_RDONLY)
    stack.callback(os.close, fd)
    if os.fstat(fd).st_ino == previous or socket.if_nameindex() != [(1, "lo")]:
        raise RuntimeError("expected a fresh, isolated namespace")
    return fd


def ip(*args, pass_fds=()):
    subprocess.run(["ip", *args], pass_fds=pass_fds, check=True, timeout=5)


def switch(fd):
    os.setns(fd, os.CLONE_NEWNET)
    if os.fstat(fd).st_ino != os.stat(NS_PATH).st_ino:
        raise RuntimeError("failed to enter test namespace")


def routes():
    return subprocess.check_output(["ip", "-4", "-j", "route", "show", "table", "all"], timeout=5)


def preflight(nagiori, lab, ns, *, direct_only=False):
    """Check plan and conflict refusal before creating TUNs."""
    switch(ns["admin"])
    before = routes()
    cmd = [*SET_PRIV, nagiori, "up", "--dry-run", "--state", lab / "admin",
           "--snapshot", lab / "snapshot.json"]
    plan = json.loads(subprocess.check_output(cmd, timeout=10))
    if sorted(plan["routes"]) != ["10.250.0.3/32", "10.250.0.5/32"]:
        raise RuntimeError("unexpected dry-run plan")
    if routes() != before:
        raise RuntimeError("dry-run modified routes")
    if direct_only:
        # Reach the signed policy check, not just the CLI's ticket requirement.
        denied = subprocess.run([*cmd, "--ticket", lab / "admin.ticket", "--relay-only"],
                                capture_output=True, timeout=10)
        if denied.returncode != 1 or b"require a signed relay" not in denied.stderr or routes() != before:
            raise RuntimeError("local relay-only override was not cleanly rejected")
        print("PASS   signed direct-only policy rejected a relay override", flush=True)
    ip("route", "add", "10.250.0.3/32", "dev", "eth0")
    conflict = routes()
    denied = subprocess.run(cmd, capture_output=True, timeout=10)
    if denied.returncode == 0 or b"10.250.0.3" not in denied.stderr or routes() != conflict:
        raise RuntimeError("dry-run ignored conflict or changed the existing route")
    ip("route", "del", "10.250.0.3/32", "dev", "eth0")
    print("PASS   dry-run and conflict refusal", flush=True)


def setup(stack):
    bridge = private_net(stack)
    ip("link", "add", "br0", "type", "bridge")
    ip("link", "set", "br0", "up")
    namespaces = {}
    for name, (part, _) in NODES.items():
        namespaces[name] = private_net(stack)
        uplink = f"uplink{part}"
        ip("link", "set", "lo", "up")
        ip("link", "add", "eth0", "type", "veth", "peer", "name", uplink)
        ip("link", "set", uplink, "netns", f"/proc/self/fd/{bridge}", pass_fds=(bridge,))
        ip("addr", "add", f"192.0.2.{part}/24", "dev", "eth0")
        ip("link", "set", "eth0", "up")
        switch(bridge)
        ip("link", "set", uplink, "master", "br0")
        ip("link", "set", uplink, "up")
    return namespaces


@contextmanager
def tunnel(part):
    tun = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
    try:
        # Linux TUNSETIFF, IFF_TUN | IFF_NO_PI.
        fcntl.ioctl(tun, 0x400454CA, struct.pack("16sH22x", b"mesh0", 0x1001))
        own = f"10.250.0.{part}"
        ip("addr", "add", f"{own}/32", "dev", "mesh0")
        ip("link", "set", "mesh0", "mtu", "1380", "up")
        for remote, _ in NODES.values():
            if remote != part:
                ip("route", "add", f"10.250.0.{remote}/32", "dev", "mesh0", "src", own)
        yield tun
    finally:
        os.close(tun)


def stop(engine):
    if engine.poll() is None:
        engine.terminate()
        try:
            engine.wait(timeout=3)
        except subprocess.TimeoutExpired:
            engine.kill()
            engine.wait()


def start(stack, nagiori, lab, namespaces, *, auto=False, nodes=NODES):
    engines = {}
    for name in nodes:
        part, port = NODES[name]
        switch(namespaces[name])
        log = stack.enter_context((lab / f"{name}.log").open("xb")) if auto else None
        with tunnel(part) as tun:
            engines[name] = subprocess.Popen([
                *SET_PRIV, nagiori, "up", "--state", lab / name, "--snapshot",
                lab / "snapshot.json", "--interface", "mesh0",
                "--listen", f"0.0.0.0:{port}",
            ], stdin=tun, stdout=tun, stderr=log)
            stack.callback(stop, engines[name])
    return engines


def check_engines(engines):
    for name, engine in engines.items():
        if engine.poll() is not None:
            raise RuntimeError(f"{name} engine exited with status {engine.returncode}")


def listen(stack, ns, node, port):
    switch(ns[node])
    sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
    sock.settimeout(3)
    sock.bind((f"10.250.0.{NODES[node][0]}", port))
    sock.listen(4)
    return sock


def receive(sock, expected):
    while expected:
        data = sock.recv(len(expected))
        if not data or not expected.startswith(data):
            raise RuntimeError("application bytes did not match")
        expected = expected[len(data):]


def exchange(ns, engines, node, listener, allow):
    switch(ns[node])
    dest = listener.getsockname()
    label = f"{node} -> {dest[0]}:{dest[1]}"
    check_engines(engines)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
        client.settimeout(8 if allow else 2)
        try:
            client.connect(dest)
        except TimeoutError:
            check_engines(engines)
            if allow:
                raise
            print(f"DENY   {label}", flush=True)
            return
        if not allow:
            raise RuntimeError(f"unexpected connection: {label}")
        with listener.accept()[0] as peer:
            if peer.getpeername()[0] != f"10.250.0.{NODES[node][0]}":
                raise RuntimeError("unexpected peer IP")
            peer.settimeout(3)
            for source, target in ((client, peer), (peer, client)):
                payload = os.urandom(1024)
                source.sendall(payload)
                receive(target, payload)
    print(f"ALLOW  {label} (TCP round trip)", flush=True)


def status(nagiori, lab, name):
    return json.loads(subprocess.check_output(
        [*SET_PRIV, nagiori, "status", "--state", lab / name], timeout=5))


def reject_downgrades(nagiori, lab, version):
    """Check both entry points against a known-good, pinned hybrid state."""
    state = lab / "admin"
    checkpoint = state / "state.json"
    original = checkpoint.read_bytes()
    snapshot = lab / "snapshot.json"
    trial = lab / "invalid.json"
    mutations = ["manifest", "lease", "downgrade"]
    if version == 3:
        mutations.append("v2")
    for part in mutations:
        document = json.loads(snapshot.read_bytes())
        for field in ("manifest", "lease"):
            if document[field]["version"] != version or not document[field]["pq_signature"]:
                raise RuntimeError(f"missing v{version} {field} signature in original snapshot")
            if part in (field, "downgrade"):
                del document[field]["pq_signature"]
            if part == "downgrade":
                document[field]["version"] = 1
            if part == "v2":
                document[field]["version"] = 2
        trial.write_text(json.dumps(document), encoding="utf-8")
        for args in (["accept"], ["up", "--dry-run"]):
            result = subprocess.run([*SET_PRIV, nagiori, *args, "--state", state,
                                     "--snapshot", trial], capture_output=True, timeout=10)
            if result.returncode != 1 or checkpoint.read_bytes() != original:
                raise RuntimeError(f"{args[0]} failed to reject {part} mutation cleanly")
    print(f"PASS   required PQ signatures and v{version} version enforced", flush=True)


def stage_rotation(nagiori, lab):
    """Prepare sender secrets before up takes each node's exclusive lock."""
    offers = lab / "offers2"
    offers.mkdir(mode=0o700)
    return {
        sender: subprocess.check_output([
            *SET_PRIV, nagiori, "offer", "--state", lab / sender,
            "--config", lab / "network.json", "--epoch", "2",
            "--out", offers / f"{sender}.json",
        ], text=True, timeout=10).strip()
        for sender in ("admin", "laptop")
    }


def key_serials(lab, generation):
    """Observe both sides of every link, ignoring older manifest generations."""
    serials = {(node, peer): 0 for node in NODES for peer in NODES if node != peer}
    for node in NODES:
        log = (lab / f"{node}.log").read_text(errors="replace")
        for peer, gen, serial in re.findall(
                r"auto-key peer=(\S+) generation=(\d+) serial=(\d+)\b", log):
            if int(gen) == generation and (node, peer) in serials:
                serials[node, peer] = max(serials[node, peer], int(serial))
    return serials


def auto_payload(lab):
    snapshot = json.loads((lab / "snapshot.json").read_bytes())
    return json.loads(snapshot["manifest"]["payload"])


def wait_keys(lab, engines, generation, after=None):
    payload = auto_payload(lab)
    if payload["rekey_seconds"] != REKEY_SECONDS or "batches" in payload:
        raise RuntimeError("unexpected signed auto profile")
    deadline = time.monotonic() + 12
    while True:
        check_engines(engines)
        serials = key_serials(lab, generation)
        missing = [pair for pair, serial in serials.items() if serial <= (after or {}).get(pair, 0)]
        if not missing:
            print(f"PASS   generation {generation} keys ready on all 6 peer directions "
                  f"(minimum serial {min(serials.values())})", flush=True)
            return
        if time.monotonic() >= deadline:
            raise RuntimeError(f"generation {generation} keys missing on {missing}")
        time.sleep(0.1)


def verify_rotation(lab, ns, engines, ssh):
    wait_keys(lab, engines, 1)
    switch(ns["admin"])
    with socket.create_connection(ssh.getsockname(), timeout=8) as client, ssh.accept()[0] as peer:
        peer.settimeout(6)
        client.sendall(b"old")
        receive(peer, b"old")
        # Capture serials only after the socket became usable. Require a fresh
        # install in both directions for all pairs before reusing this socket.
        wait_keys(lab, engines, 1, after=key_serials(lab, 1))
        for sender, receiver in ((client, peer), (peer, client)):
            payload = os.urandom(512)
            sender.sendall(payload)
            receive(receiver, payload)
    print("PASS   established TCP flow survived automatic rotation", flush=True)


def verify_outage(lab, ns, engines, ssh, web):
    """Block only the test link's outer TCP. Keep WireGuard UDP reachable."""
    with ExitStack() as blocked:
        for node, remote in (("admin", "server"), ("server", "admin")):
            switch(ns[node])
            rule = ("priority", "100", "to", f"192.0.2.{NODES[remote][0]}/32",
                    "ipproto", "tcp", "unreachable")
            ip("rule", "add", *rule)
            blocked.callback(ip, "rule", "del", *rule)
            blocked.callback(switch, ns[node])
        # Demonstrate that the existing key is usable during a short outage.
        exchange(ns, engines, "admin", ssh, True)
        time.sleep(1)
        before = key_serials(lab, 1)
        time.sleep(3 * REKEY_SECONDS + 1)
        affected = {pair: before[pair] for pair in (("admin", "server"), ("server", "admin"))}
        after = key_serials(lab, 1)
        if any(after[pair] != count for pair, count in affected.items()):
            raise RuntimeError("the test link rekeyed during the simulated outage")
        exchange(ns, engines, "admin", ssh, False)
        exchange(ns, engines, "laptop", web, True)
    wait_keys(lab, engines, 1, after=affected)
    exchange(ns, engines, "admin", ssh, True)
    print("PASS   isolated rekey outage, expiration and recovery", flush=True)


def issue_snapshot(nagiori, lab, config, generation, ttl, *, profile, offers="offers"):
    renewal = status(nagiori, lab, "renew")
    extra = []
    if profile != "disabled":
        extra += ["--renew-pq-key", renewal["pq_public_key"]]
        extra += (["--rekey-seconds", str(REKEY_SECONDS)] if profile == "auto"
                  else ["--offers", lab / offers])
    # Keep the signed transport policy when updating only the ACL or lease.
    policy = auto_payload(lab).get("path_policy") if profile == "auto" else None
    if policy:
        extra += ["--path-policy", policy]
    next_config = lab / "next.json"
    next_config.write_text(json.dumps(config), encoding="utf-8")
    manifest = lab / "manifest.json"
    subprocess.run([*SET_PRIV, nagiori, "sign", "--state", lab / "owner", "--config", next_config,
                    "--generation", str(generation), "--renew-key", renewal["public_key"], *extra,
                    "--out", manifest], check=True, timeout=10)
    subprocess.run([*SET_PRIV, nagiori, "renew", "--state", lab / "renew", "--manifest", manifest,
                    "--ttl", str(ttl), "--out", lab / "snapshot.json"], check=True, timeout=10)
    if policy:
        payload = auto_payload(lab)
        if payload.get("payload_version") != 4 or payload.get("path_policy") != policy or "relay" in payload:
            raise RuntimeError(f"generation {generation} lost the signed direct-only policy")


def publish(nagiori, lab, engines, config, generation, ttl=86400, *, profile, offers="offers"):
    issue_snapshot(nagiori, lab, config, generation, ttl, profile=profile, offers=offers)
    deadline = time.monotonic() + 8
    while any(status(nagiori, lab, name)["generation"] != generation for name in engines):
        check_engines(engines)
        if time.monotonic() >= deadline:
            raise RuntimeError(f"generation {generation} not accepted")
        time.sleep(0.15)
    if profile == "auto":
        wait_keys(lab, engines, generation)


def revoke_ssh(nagiori, lab, ns, engines, ssh, *, profile):
    switch(ns["admin"])
    with socket.create_connection(ssh.getsockname(), timeout=5) as client, ssh.accept()[0] as peer:
        peer.settimeout(2)
        client.sendall(b"before")
        receive(peer, b"before")
        config = json.loads((lab / "network.json").read_bytes())
        rules = config["policy"]["rules"]
        config["policy"]["rules"] = [rule for rule in rules if rule["id"] != "ssh-admin"]
        publish(nagiori, lab, engines, config, 2, profile=profile)
        client.sendall(b"after")
        try:
            if peer.recv(1):
                raise RuntimeError("revoked TCP flow still carries data")
        except TimeoutError:
            pass
        check_engines(engines)
        print("DENY   established admin TCP 22 after signed generation change", flush=True)


def udp_and_expiry(nagiori, lab, ns, engines, *, profile, rotation=None):
    config = json.loads((lab / "next.json").read_bytes())
    # The v3 demo authorizes this port at enrollment. Later generations in
    # this test only restrict or preserve its locally approved permissions.
    if profile != "auto":
        config["policy"]["rules"].append({
            "id": "udp-test", "action": "allow", "protocol": "udp", "port": 5300,
            "src": "group:users", "dst": "group:servers",
        })
    if rotation is not None:
        # Generation 2 reused epoch 1; pin new batches only after it was applied.
        for sender, digest in rotation.items():
            subprocess.run([*SET_PRIV, nagiori, "pin-offer", "--state", lab / "owner",
                            "--node", sender, "--digest", digest, "--epoch", "2"],
                           check=True, timeout=10)
    publish(nagiori, lab, engines, config, 3, ttl=15 if profile == "auto" else 8,
            profile=profile, offers="offers2")
    snapshot = json.loads((lab / "snapshot.json").read_bytes())
    if rotation is not None:
        batches = json.loads(snapshot["manifest"]["payload"])["batches"]
        if (sorted(batch["from"] for batch in batches) != sorted(rotation)
                or any(batch["epoch"] != 2 for batch in batches)):
            raise RuntimeError("signed generation 3 did not rotate all batches to epoch 2")
        print("PASS   applied PQ key epoch 2 on all running nodes", flush=True)
    expires = snapshot["lease"]["expires"]
    max_payload = config["mtu"] - 20 - 8  # IPv4 and UDP headers
    with ExitStack() as stack:
        def bind(node, port):
            switch(ns[node])
            sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            sock.bind((f"10.250.0.{NODES[node][0]}", port))
            # Linux IP_MTU_DISCOVER = IP_PMTUDISC_DO. Never fragment.
            sock.setsockopt(socket.IPPROTO_IP, 10, 2)
            sock.settimeout(2)
            return sock

        client = bind("laptop", 0)
        server = bind("server", 5300)
        server.sendto(b"unsolicited", client.getsockname())
        client.settimeout(0.35)
        try:
            client.recv(65535)
        except TimeoutError:
            print("DENY   unsolicited reverse UDP", flush=True)
        else:
            raise RuntimeError("reverse UDP allowed before request")
        client.settimeout(2)
        for size in (1, max_payload - 1, max_payload):
            for src, dst in ((client, server), (server, client)):
                payload = os.urandom(size)
                src.sendto(payload, dst.getsockname())
                if dst.recvfrom(65535) != (payload, src.getsockname()):
                    raise RuntimeError("UDP payload or peer mismatch")
        print(f"ALLOW  bidirectional UDP through {max_payload} bytes", flush=True)
        try:
            client.sendto(os.urandom(max_payload + 1), server.getsockname())
        except OSError as error:
            if error.errno != errno.EMSGSIZE:
                raise
        else:
            raise RuntimeError("kernel accepted UDP exceeding TUN MTU")
        print(f"PASS   UDP {max_payload + 1} bytes exceeds TUN MTU", flush=True)
        # Keep active UDP sockets open while the lease expires on all engines.
        while time.time() < expires - 0.1:
            check_engines(engines)
            time.sleep(0.05)
        for name, engine in engines.items():
            if engine.wait(timeout=3) != 1:
                raise RuntimeError(f"{name}: unexpected expiry exit status")
        print("PASS   all engines stopped on lease expiry", flush=True)


@contextmanager
def report_failures(lab):
    try:
        yield
    except Exception:
        for log in sorted(lab.glob("*.log")):
            print(log.name, log.read_text(errors="replace")[-1600:], flush=True)
        raise


def check_restored(ns, initial):
    for name, fd in ns.items():
        switch(fd)
        deadline = time.monotonic() + 2
        while "mesh0" in dict(socket.if_nameindex()).values():
            if time.monotonic() >= deadline:
                raise RuntimeError("TUN survived closing the engine")
            time.sleep(0.05)
        if routes() != initial[name]:
            raise RuntimeError(f"{name}: stale IPv4 routes")
    scope = "all" if len(ns) == len(NODES) else "affected"
    print(f"PASS   {scope} TUN interfaces removed, original IPv4 routes restored", flush=True)


def verify_guard(active, nagiori, lab, ns, initial):
    """A signed expansion needs independent local consent at both ends."""
    engines = start(active, nagiori, lab, ns, auto=True)
    wait_keys(lab, engines, 1)
    with ExitStack() as listeners:
        web = listen(listeners, ns, "server", 443)
        ssh = listen(listeners, ns, "server", 22)
        exchange(ns, engines, "laptop", web, True)
        exchange(ns, engines, "laptop", ssh, False)

    snapshot = lab / "snapshot.json"
    old = lab / "generation1.json"
    old.write_bytes(snapshot.read_bytes())
    config = json.loads((lab / "network.json").read_bytes())
    config["policy"]["rules"].insert(0, {
        "id": "new-ssh", "action": "allow", "protocol": "tcp", "port": 22,
        "src": "group:users", "dst": "group:servers",
    })
    # Do not wait for new keys while two nodes should be stopped.
    issue_snapshot(nagiori, lab, config, 2, 86400, profile="auto")
    affected = ("laptop", "server")
    for name in affected:
        if engines[name].wait(timeout=8) != 1:
            raise RuntimeError(f"{name}: expansion did not stop the engine")
        log = lab / f"{name}.log"
        if "requires local review" not in log.read_text(errors="replace"):
            raise RuntimeError(f"{name}: stopped for a reason other than local review")
        # Give the restarted process an empty log for fresh install evidence.
        log.rename(lab / f"{name}.previous.log")
    check_restored({node: ns[node] for node in affected}, initial)
    deadline = time.monotonic() + 5
    while status(nagiori, lab, "admin")["generation"] != 2:
        if time.monotonic() >= deadline:
            raise RuntimeError("unaffected admin did not advance to generation 2")
        time.sleep(0.1)
    check_engines({"admin": engines["admin"]})
    for name in NODES:
        info = status(nagiori, lab, name)
        if info["generation"] != 2 or info["local_policy_accepted"] is not (name == "admin"):
            raise RuntimeError(f"{name}: inconsistent local guard checkpoint")
    print("PASS   signed expansion stopped only laptop and server at generation 2", flush=True)

    digests = {}
    for name in affected:
        switch(ns[name])
        state = lab / name
        stale = subprocess.run([*SET_PRIV, nagiori, "accept", "--state", state,
                                "--snapshot", old], capture_output=True, timeout=5)
        if stale.returncode != 1 or b"generation rollback" not in stale.stderr:
            raise RuntimeError(f"{name}: previous generation not rejected as stale")
        review = json.loads(subprocess.check_output([
            *SET_PRIV, nagiori, "review", "--state", state, "--snapshot", snapshot], timeout=5))
        expected = {"src": "laptop", "dst": "server", "protocol": "tcp",
                    "port_start": 22, "port_end": 22, "granted": True}
        if (review["changes"] != [expected] or not review["approval_required"]
                or review["node"] != name or review["generation"] != 2):
            raise RuntimeError(f"{name}: incorrect local access review")
        digests[name] = review["digest"]
    for name, digest in digests.items():
        switch(ns[name])
        args = [*SET_PRIV, nagiori, "approve", "--state", lab / name,
                "--snapshot", snapshot, "--digest"]
        other = "laptop" if name == "server" else "server"
        mismatch = subprocess.run([*args, digests[other]], capture_output=True, timeout=5)
        if mismatch.returncode != 1 or b"review digest mismatch" not in mismatch.stderr:
            raise RuntimeError(f"{name}: approval not bound to the reviewing node")
        subprocess.run([*args, digest], check=True, timeout=5)
        if status(nagiori, lab, name)["local_policy_accepted"] is not True:
            raise RuntimeError(f"{name}: approval did not persist")
    print("PASS   rollback and cross-node approval rejected, both local approvals saved", flush=True)
    engines.update(start(active, nagiori, lab, ns, auto=True, nodes=affected))
    wait_keys(lab, engines, 2)
    ssh = listen(active, ns, "server", 22)
    exchange(ns, engines, "laptop", ssh, True)
    print("PASS   new access works after both affected nodes restart", flush=True)


def run(nagiori, profile="disabled", outage=False, guard=False, policy=None):
    if os.geteuid() == 0:
        raise RuntimeError("run unshare as a normal user with --map-current-user")
    auto = profile == "auto"
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        ns = setup(stack)
        lab = Path(tmp) / "fixture"
        extra = ["--pq", profile] if profile != "disabled" else []
        if auto:
            extra += ["--rekey-seconds", str(REKEY_SECONDS)]
        if policy:
            extra += ["--path-policy", policy]
        subprocess.run([*SET_PRIV, nagiori, "demo", "--dir", lab, "--underlay", "192.0.2.0", *extra],
                       check=True, timeout=20)
        for name in NODES:
            info = status(nagiori, lab, name)
            if info["pq"] != profile or (auto and info["rekey_seconds"] != REKEY_SECONDS):
                raise RuntimeError(f"{name}: unexpected security profile")
            if policy and (info["payload_version"] != 4 or info["path_policy"] != policy
                           or info["relay"] is not None or not info["local_policy_accepted"]):
                raise RuntimeError(f"{name}: expected locally approved signed {policy} policy")
        initial = {}
        for name, fd in ns.items():
            switch(fd)
            initial[name] = routes()
        preflight(nagiori, lab, ns, direct_only=policy == "direct-only")
        rotation = None
        if profile != "disabled":
            reject_downgrades(nagiori, lab, 3 if auto else 2)
            if not auto:
                rotation = stage_rotation(nagiori, lab)
        if guard:
            with report_failures(lab), ExitStack() as active:
                verify_guard(active, nagiori, lab, ns, initial)
            check_restored(ns, initial)
            return
        with report_failures(lab), ExitStack() as active:
            engines = start(active, nagiori, lab, ns, auto=auto)
            ssh = listen(active, ns, "server", 22)
            web = listen(active, ns, "server", 443)
            reverse = listen(active, ns, "laptop", 443)
            if auto:
                verify_rotation(lab, ns, engines, ssh)
                if outage:
                    verify_outage(lab, ns, engines, ssh, web)
            # The first SYN may precede engine startup. Normal TCP retransmits.
            exchange(ns, engines, "admin", ssh, True)
            exchange(ns, engines, "laptop", web, True)
            exchange(ns, engines, "laptop", ssh, False)
            exchange(ns, engines, "server", reverse, False)
            revoke_ssh(nagiori, lab, ns, engines, ssh, profile=profile)
            if auto:
                exchange(ns, engines, "admin", web, True)
            exchange(ns, engines, "admin", ssh, False)
            exchange(ns, engines, "laptop", web, True)
            udp_and_expiry(nagiori, lab, ns, engines, profile=profile, rotation=rotation)
        check_restored(ns, initial)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nagiori", nargs="?", type=Path, default=Path("target/debug/nagiori"))
    profiles = parser.add_mutually_exclusive_group()
    profiles.add_argument("--pq", dest="profile", action="store_const", const="required",
                          help="require v2 hybrid credentials on all peers")
    profiles.add_argument("--auto", dest="profile", action="store_const", const="auto",
                          help="exercise v3 automatic rekeying every 5 seconds")
    parser.add_argument("--path-policy", choices=("direct-only",),
                        help="sign payload v4 for all generations (requires --auto or --guard)")
    parser.set_defaults(profile="disabled")
    scenarios = parser.add_mutually_exclusive_group()
    scenarios.add_argument("--outage", action="store_true",
                           help="also interrupt v3 key updates on one isolated link")
    scenarios.add_argument("--guard", action="store_true",
                           help="run a separate v3 local approval and restart scenario")
    args = parser.parse_args()
    if args.guard:
        if args.profile == "required":
            parser.error("--guard cannot be combined with --pq")
        args.profile = "auto"
    if args.outage and args.profile != "auto":
        parser.error("--outage requires --auto")
    if args.path_policy and args.profile != "auto":
        parser.error("--path-policy requires --auto or --guard")
    run(args.nagiori.resolve(strict=True), profile=args.profile, outage=args.outage, guard=args.guard,
        policy=args.path_policy)
