#!/usr/bin/env python3
"""Live Linux VPN sync with three isolated nodes and a loopback mTLS service.

    unshare --user --map-current-user --keep-caps --net -- \
        python3 -B tests/notification_vpn.py target/debug/nagiori

Only admin uses --sync-config. The other nodes follow the signed file so
the test can distinguish remote delivery from ordinary local file reloads.
"""
import argparse
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading

import netns
from notification_sync import Service, strong_etag, wait_for


@contextmanager
def control_service(root):
    # Create the listener and its worker inside admin's private namespace.
    with Service(root) as service:
        worker = threading.Thread(target=service.serve_forever, daemon=True)
        worker.start()
        try:
            yield service
        finally:
            if service.events:
                service.events.put(False)
            service.shutdown()
            worker.join()


def start_admin(stack, binary, lab, active, config):
    part, port = netns.NODES["admin"]
    log = stack.enter_context((lab / "admin.log").open("xb"))
    with netns.tunnel(part) as tun:
        process = subprocess.Popen([
            *netns.SET_PRIV, binary, "up", "--state", lab / "admin", "--snapshot", active,
            "--sync-config", config, "--interface", "mesh0", "--listen", f"0.0.0.0:{port}",
        ], stdin=tun, stdout=tun, stderr=log)
        stack.callback(netns.stop, process)
    return process


def exercise(binary, lab, ns, initial, service, drop_websocket):
    config = service.config(lab.parent, "websocket")
    if drop_websocket:
        config.write_text(json.dumps(dict(json.loads(config.read_bytes()), interval_seconds=5)))
    active = lab / "admin-synced.json"

    def publish():
        netns.switch(ns["admin"])
        subprocess.run([*netns.SET_PRIV, binary, "publish", "--state", lab / "renew",
                        "--config", config], check=True, timeout=15)
        if json.loads(service.snapshot) != json.loads((lab / "snapshot.json").read_bytes()):
            raise RuntimeError("published snapshot differs from the signed file")

    def check_active(generation):
        netns.wait_keys(lab, engines, generation)
        if json.loads(active.read_bytes()) != json.loads(service.snapshot):
            raise RuntimeError("admin did not export the verified snapshot")
        if netns.status(binary, lab, "admin")["generation"] != generation:
            raise RuntimeError(f"admin did not adopt generation {generation}")

    publish()
    first_etag = strong_etag(service.snapshot)
    with ExitStack() as stack:
        engines = netns.start(stack, binary, lab, ns, auto=True, nodes=("server", "laptop"))
        netns.switch(ns["admin"])
        if active.exists():
            raise RuntimeError("expected a missing initial sync output")
        engines["admin"] = start_admin(stack, binary, lab, active, config)
        check_active(1)
        wait_for("admin WebSocket subscription", lambda: service.events is not None)
        if service.fetches[:2] != [("/v1/sync", None), ("/v1/snapshot", None)]:
            raise RuntimeError("unexpected initial mTLS fetch sequence")
        print("PASS   admin bootstrapped from the loopback sync service", flush=True)

        ssh = netns.listen(stack, ns, "server", 22)
        web = netns.listen(stack, ns, "server", 443)
        netns.exchange(ns, engines, "admin", ssh, True)
        if drop_websocket:
            subscriptions = service.subscriptions
            service.upgrades_blocked = True
            service.events.put(False)
            wait_for("blocked WebSocket reconnect", lambda: service.upgrade_denials > 0, timeout=10)
            baseline = service.unchanged
            wait_for("conditional sync while disconnected", lambda: service.unchanged > baseline, timeout=9)
            netns.exchange(ns, engines, "admin", ssh, True)
            print("PASS   VPN remained active through WebSocket loss and HTTPS 304", flush=True)
        draft = json.loads((lab / "network.json").read_bytes())
        rules = draft["policy"]["rules"]
        draft["policy"]["rules"] = [rule for rule in rules if rule["id"] != "ssh-admin"]
        netns.issue_snapshot(binary, lab, draft, 2, 86400, profile="auto")
        publish()
        if not drop_websocket:
            service.events.put(True)
        check_active(2)
        if ("/v1/snapshot", first_etag) not in service.fetches:
            raise RuntimeError("admin skipped the conditional snapshot fetch")
        netns.exchange(ns, engines, "admin", ssh, False)
        netns.exchange(ns, engines, "admin", web, True)
        if drop_websocket and service.subscriptions != subscriptions:
            raise RuntimeError("unexpected WebSocket recovery during the polling test")
        print("PASS   signed update revoked TCP 22 and preserved TCP 443", flush=True)

        service.denied = True
        if not drop_websocket:
            service.events.put(True)
        code = engines["admin"].wait(timeout=9)
        if code != 1 or "/v1/sync" not in service.denied_paths or "401/403" not in (lab / "admin.log").read_text():
            raise RuntimeError("expected the live engine to stop on HTTP 403")
        # Check before the cleanup stack terminates either peer.
        netns.check_engines({name: engine for name, engine in engines.items() if name != "admin"})
        netns.check_restored({"admin": ns["admin"]}, initial)
        print("PASS   HTTP 403 stopped admin while the other nodes stayed up", flush=True)
    netns.check_restored(ns, initial)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    parser.add_argument("--drop-websocket", action="store_true",
                        help="disconnect after startup and require HTTPS polling to enforce changes")
    args = parser.parse_args()
    if os.geteuid() == 0:
        parser.error("run unshare as a normal user with --map-current-user")
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        ns = netns.setup(stack)
        initial = {}
        for name, fd in ns.items():
            netns.switch(fd)
            initial[name] = netns.routes()
        lab = Path(tmp) / "fixture"
        subprocess.run([*netns.SET_PRIV, args.binary, "demo", "--dir", lab, "--pq", "auto",
                        "--rekey-seconds", str(netns.REKEY_SECONDS), "--underlay", "192.0.2.0"],
                       check=True, timeout=20)
        netns.switch(ns["admin"])
        with control_service(Path(tmp)) as service, netns.report_failures(lab):
            exercise(args.binary, lab, ns, initial, service, args.drop_websocket)


if __name__ == "__main__":
    main()
