"""Smoke-test the disposable local stack, including startup and Ctrl+C.

    python3 -B -u tests/dev.py
"""
import base64
import contextlib
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import ssl
import subprocess
import sys
import time
from urllib.parse import urlsplit

from enrollment import denied
from management import api_client


ROOT = Path(__file__).resolve().parents[1]
ROLES = ("Administrator", "Operator", "Viewer", "Owner", "Publisher")
HOST = "127.0.0.1"


def ready(process):
    # First launch can build Rust and install the locked Node dependencies.
    # Never echo the captured banner, even on failure. It contains bearer URLs.
    deadline = time.monotonic() + 1200
    output = bytearray()
    while b"nagiori dev ready" not in output:
        if not select.select([process.stdout], [], [], max(0, deadline - time.monotonic()))[0]:
            raise TimeoutError("make dev did not become ready")
        chunk = os.read(process.stdout.fileno(), 8192)
        if not chunk:
            raise RuntimeError("make dev exited before readiness")
        output.extend(chunk)
    fields = {}
    for line in output.decode(errors="replace").splitlines():
        label, _, value = line.strip().partition(":")
        if label in (*ROLES, "Control API", "Lab", "Binary"):
            fields[label] = value.strip()
    return fields


def dashboards(fields):
    clients = {}
    tokens = set()
    manifests = set()
    members = {"admin", "laptop", "server"}
    for role in ROLES:
        url = fields[role]
        assert re.fullmatch(r"http://127\.0\.0\.1:[0-9]+/#[a-f0-9]{64}", url), role
        address = urlsplit(url)
        tokens.add(address.fragment)
        with contextlib.closing(http.client.HTTPConnection(HOST, address.port, timeout=5)) as client:
            client.request("GET", "/")
            response = client.getresponse()
            assert response.status == 200 and b"nagiori" in response.read(), role
        api = clients[role] = api_client(role, url)
        api(auth=None, expect=401)
        api(auth="Bearer invalid", expect=401)
        state = api()
        assert state["role"] == role.lower() and state["origin"] == fields["Control API"]
        assert state["network"] == "lab" and state["generation"] == 1
        manifests.add(state["digest"])
        if role in ("Owner", "Publisher"):
            assert {node["id"] for node in state["nodes"]} == members
        if role != "Owner":
            assert state["organization"] == "demo" and state["remote"]["current"]
            assert {c["node"] for c in state["credentials"] if c["active"] == 1} == members
            assert [entry["node"] for entry in state["pending"]] == ["tablet"]
    assert len(tokens) == len(ROLES) and len(manifests) == 1
    admin = clients["Administrator"]
    admin(auth="Bearer " + urlsplit(fields["Viewer"]).fragment, expect=401)
    print("PASS   five isolated dashboards, signed demo network and pending tablet")
    return clients


def exercise(fields, lab):
    assert lab.is_absolute() and lab.is_dir() and not lab.stat().st_mode & 0o077
    assert all(not key.stat().st_mode & 0o077 for key in lab.glob("*.key"))
    assert re.fullmatch(r"https://127\.0\.0\.1:[0-9]+", fields["Control API"])
    port = urlsplit(fields["Control API"]).port
    clients = dashboards(fields)
    admin = clients["Administrator"]()

    def connect(peer):
        tls = ssl.create_default_context(cafile=lab / "ca.pem")
        tls.minimum_version = ssl.TLSVersion.TLSv1_3
        if peer:
            tls.load_cert_chain(lab / f"{peer}.pem", lab / f"{peer}.key")
        return http.client.HTTPSConnection(HOST, port, context=tls, timeout=25)

    def get(peer, path, headers=None, expect=200):
        with contextlib.closing(connect(peer)) as client:
            client.request("GET", "/v1/" + path, headers=headers or {})
            response = client.getresponse()
            assert response.status == expect, (peer, path, response.status)
            return response.getheader("ETag"), response.read()

    forged = {"X-Test-Cert": admin["actor"]}
    try:
        get(None, "admin", forged)
    except (ssl.SSLError, BrokenPipeError, ConnectionResetError, http.client.RemoteDisconnected):
        pass
    else:
        raise AssertionError("client certificate required")
    get("laptop", "admin", forged, expect=403)
    get("laptop", "sync", {"Origin": fields["Control API"]}, expect=403)
    denied(lab, port, "spare")
    denied(lab, port, "tablet")
    tag, sync = get("laptop", "sync")
    snapshot_tag, snapshot = get("laptop", "snapshot")
    assert snapshot_tag == '"' + hashlib.sha256(snapshot).hexdigest() + '"'
    assert json.loads(sync) == {"snapshot_etag": snapshot_tag, "requests": []}
    assert tag and get("laptop", "sync", {"If-None-Match": tag}, 304) == (tag, b"")
    print("PASS   mTLS, identity isolation, D1 snapshot and conditional polling")

    command = [sys.executable, "-I", ROOT / "scripts/edge_check.py",
               "--config", "laptop.json", "--denied-config", "spare.json",
               "--snapshot", "laptop-current.json"]

    def edge_check(expected):
        result = subprocess.run([*command, "--websocket"], cwd=lab, capture_output=True, timeout=60)
        assert result.returncode == expected and not result.stderr
        report = json.loads(result.stdout)
        assert report["result"] == ("pass" if expected == 0 else "fail")
        return report["checks"]

    baseline = dict.fromkeys((
        "inputs", "sync", "snapshot", "sync_conditional", "sync_denied",
        "snapshot_conditional", "snapshot_denied", "websocket", "websocket_denied",
    ), True)
    assert edge_check(0) == baseline
    print("PASS   read-only edge check with a Rust-verified reference and WebSocket upgrade")

    @contextlib.contextmanager
    def events(peer):
        with contextlib.closing(connect(peer)) as client:
            client.request("GET", "/v1/events", headers={
                "Connection": "Upgrade", "Upgrade": "websocket", "Sec-WebSocket-Version": "13",
                "Sec-WebSocket-Key": base64.b64encode(os.urandom(16)).decode(),
            })
            with client.getresponse() as response:
                assert response.status == 101 and response.getheader("Upgrade").lower() == "websocket"
                yield response.fp

    with events("server") as server:
        subprocess.run([fields["Binary"], "request", "--state", "laptop", "--config", "laptop.json",
                        "--peer", "server", "--protocol", "tcp", "--port", "443"],
                       cwd=lab, capture_output=True, check=True, timeout=30)
        # Uncompressed text frame. The hint itself must contain no request data.
        assert server.read(6) == b"\x81\x04sync"
        request, = json.loads(get("server", "sync")[1])["requests"]
        assert (request["sender"], request["recipient"], request["port"]) == ("laptop", "server", 443)
        sync_command = [fields["Binary"], "sync", "--state", "server", "--config", "server.json",
                        "--snapshot", "server-current.json", "--once"]
        delivered = subprocess.check_output(sync_command, cwd=lab, timeout=30)
        assert json.loads(delivered)["id"] == request["id"]
        assert not subprocess.check_output(sync_command, cwd=lab, timeout=30), "duplicate delivery"
        action = {"base": admin["digest"], "node": "laptop", "confirm": "laptop"}
        clients["Viewer"]("disable", action, expect=403)
    with subprocess.Popen([*command, "--watch-revocation"], cwd=lab, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as watcher:
        try:
            assert select.select([watcher.stderr], [], [], 60)[0], "watcher readiness timeout"
            assert watcher.stderr.readline(128) == b"READY Disable API access for the test device now.\n"
            clients["Administrator"]("disable", action)
            # Miniflare can take 10 seconds to forward a hibernatable socket's
            # close. Access to D1 must already be denied during this interval.
            denied(lab, port, "laptop")
            assert edge_check(1) == {"inputs": True, "sync": False}
            output, errors = watcher.communicate(timeout=40)
            assert watcher.returncode == 0 and not errors
            report = json.loads(output)
            assert report["result"] == "pass"
            assert report["checks"] == baseline | dict.fromkeys((
                "revocation_close", "revoked_sync", "revoked_snapshot", "revoked_reconnect",
            ), True)
        finally:
            if watcher.poll() is None:
                watcher.kill()
    print("PASS   live WebSocket closed with 1008, revoked conditional GETs and reconnect denied")
    assert any(e["action"] == "device.disable" for e in clients["Administrator"]()["audit"])
    print("PASS   signed request, Durable Object notification, revocation and audit")


def main():
    if not (ROOT / "control/dev/server.js").is_file():
        raise SystemExit("Run make dev-test in a full source checkout.")
    with subprocess.Popen(["make", "dev"], cwd=ROOT, start_new_session=True, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as process:
        try:
            fields = ready(process)
            lab = Path(fields["Lab"])
            exercise(fields, lab)
            assert process.poll() is None
        finally:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(process.pid, signal.SIGINT)
            try:
                process.communicate(timeout=20)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(process.pid, signal.SIGKILL)
                raise

    assert not lab.exists(), "lab survived Ctrl+C"
    for name in (*ROLES, "Control API"):
        with socket.socket() as probe:
            probe.settimeout(1)
            assert probe.connect_ex((HOST, urlsplit(fields[name]).port)) != 0, name
    print("PASS   Ctrl+C removed private lab and closed the console and API listeners")


if __name__ == "__main__":
    main()
