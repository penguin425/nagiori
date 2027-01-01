"""Linux CLI integration with disposable mTLS credentials and a loopback HTTPS/WSS service."""
import argparse
import base64
import contextlib
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import queue
import ssl
import subprocess
import tempfile
import threading
import time


def certificates(root):
    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=root, capture_output=True, check=True, timeout=10)

    key = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
    openssl("req", "-new", "-x509", *key, "-days", "1", "-subj", "/CN=Lab CA",
            "-addext", "basicConstraints=critical,CA:true",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout", "ca.key", "-out", "ca.pem")
    for serial, role in enumerate(("server", "client"), start=1):
        openssl("req", "-new", *key, "-subj", f"/CN={role}",
                "-keyout", f"{role}.key", "-out", f"{role}.csr")
        (root / f"{role}.key").chmod(0o600)
        (root / "extensions").write_text(
            "basicConstraints=critical,CA:false\nkeyUsage=critical,digitalSignature\n"
            f"extendedKeyUsage={role}Auth\n"
            + ("subjectAltName=DNS:localhost,IP:127.0.0.1\n" if role == "server" else ""))
        openssl("x509", "-req", "-in", f"{role}.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                "-days", "1", "-set_serial", str(serial), "-extfile", "extensions",
                "-out", f"{role}.pem")
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    tls.load_cert_chain(root / "server.pem", root / "server.key")
    tls.load_verify_locations(cafile=root / "ca.pem")
    tls.verify_mode = ssl.CERT_REQUIRED
    return tls


def strong_etag(data):
    return '"' + hashlib.sha256(data).hexdigest() + '"'


class Service(ThreadingHTTPServer):
    def __init__(self, root):
        self.tls = certificates(root)
        self.snapshot = None
        self.posted = []
        self.requests = []
        self.fetches = []
        self.malformed_sent = threading.Event()
        self.events = None
        self.upgrades_blocked = False
        self.upgrade_denials = 0
        self.subscriptions = 0
        self.unchanged = 0
        self.denied = False
        self.denied_paths = []
        super().__init__(("127.0.0.1", 0), Handler)

    def config(self, root, mode):
        path = root / f"{mode}.json"
        path.write_text(json.dumps({
            "origin": f"https://localhost:{self.server_port}",
            "ca": str(root / "ca.pem"), "cert": str(root / "client.pem"),
            "key": str(root / "client.key"), "notifications": mode,
            "interval_seconds": 5 if mode == "poll" else 15,
        }))
        path.chmod(0o600)
        return path


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self):
        self.request.settimeout(8)
        self.request = self.server.tls.wrap_socket(self.request, server_side=True)
        super().setup()

    def log_message(self, *args):
        pass

    def respond(self, status, body=b"", etag=None):
        self.send_response(status)
        if status not in (204, 304):
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
        if etag:
            self.send_header("ETag", etag)
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        if self.path == "/v1/publish":
            self.server.snapshot = body
        elif self.path == "/v1/requests":
            # The test releases the batch explicitly, including any simulated edits.
            self.server.posted.append(json.loads(body))
        else:
            return self.respond(404)
        self.respond(204)

    def do_GET(self):
        service = self.server
        if service.denied:
            service.denied_paths.append(self.path)
            return self.respond(403)
        if self.path in ("/v1/sync", "/v1/snapshot"):
            previous = self.headers.get("If-None-Match")
            service.fetches.append((self.path, previous))
            data = service.snapshot
            if data is None:
                return self.respond(404)
            if self.path == "/v1/sync":
                if service.requests is None:
                    # Valid HTTP and strong ETag, but deliberately truncated JSON.
                    broken = b'{"snapshot_etag":'
                    self.respond(200, broken, strong_etag(broken))
                    service.malformed_sent.set()
                    return
                data = json.dumps({"snapshot_etag": strong_etag(data), "requests": service.requests},
                                  separators=(",", ":")).encode()
            etag = strong_etag(data)
            if previous == etag:
                if self.path == "/v1/sync":
                    service.unchanged += 1
                return self.respond(304, etag=etag)
            return self.respond(200, data, etag)
        if self.path != "/v1/events" or self.headers.get("Upgrade", "").lower() != "websocket":
            return self.respond(404)

        if service.upgrades_blocked:
            service.upgrade_denials += 1
            return self.respond(426)
        # Only server-initiated text and close frames are needed for these short sessions.
        key = self.headers["Sec-WebSocket-Key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
        self.send_response(101)
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        accept = base64.b64encode(hashlib.sha1(key.encode()).digest()).decode()
        self.send_header("Sec-WebSocket-Accept", accept)
        self.end_headers()
        self.close_connection = True
        self.server.subscriptions += 1
        channel = queue.Queue()
        self.server.events = channel
        try:
            while channel.get(timeout=25):
                self.wfile.write(b"\x81\x04sync")
            self.wfile.write(b"\x88\x02\x03\xe8")
        except (queue.Empty, OSError):
            pass


def wait_for(description, condition, timeout=4):
    deadline = time.monotonic() + timeout
    while not condition():
        if time.monotonic() >= deadline:
            raise AssertionError(f"timed out waiting for {description}")
        time.sleep(0.03)


def exercise(binary, root, service, worker_check=False):
    lab = root / "lab"
    ws = service.config(root, "websocket")
    poll = service.config(root, "poll")
    env = {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")}

    def cli(*args, reject=False):
        result = subprocess.run([binary, *args], timeout=12, env=env, capture_output=True, text=True)
        assert result.returncode == int(reject), (args, result.returncode, result.stderr)
        return result

    def status(name):
        return json.loads(cli("status", "--state", lab / name).stdout)

    cli("demo", "--pq", "auto", "--dir", lab)
    renewal = status("renew")

    def publish(generation):
        if generation > 1:
            cli("sign", "--state", lab / "owner", "--config", lab / "network.json",
                "--generation", str(generation), "--renew-key", renewal["public_key"],
                "--renew-pq-key", renewal["pq_public_key"], "--out", lab / "manifest.json")
            cli("renew", "--state", lab / "renew", "--manifest", lab / "manifest.json",
                "--out", lab / "snapshot.json")
        cli("publish", "--state", lab / "renew", "--config", ws)
        assert json.loads(service.snapshot) == json.loads((lab / "snapshot.json").read_bytes())
        assert json.loads(service.snapshot)["manifest"]["generation"] == generation
        return service.snapshot

    def sync(node, config):
        return ["sync", "--state", lab / node, "--snapshot", lab / f"{node}.json", "--config", config]

    @contextlib.contextmanager
    def watch(node, config):
        output = root / f"{node}.log"
        errors = root / f"{node}.stderr"
        with output.open("wb") as stream, errors.open("wb") as log, subprocess.Popen(
                [binary, *sync(node, config)], stdout=stream, stderr=log, env=env) as process:
            try:
                yield process, output
            except Exception as error:
                raise AssertionError(f"{node} sync log: {errors.read_text()}") from error
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        process.kill()

    def matches(node, snapshot):
        path = lab / f"{node}.json"
        return path.exists() and json.loads(path.read_bytes()) == json.loads(snapshot)

    once = [*sync("laptop", poll), "--once"]
    bad = cli("sync", "--state", lab / "laptop", "--config", poll,
              "--snapshot", poll, "--once", reject=True)
    assert "replace a sync input" in bad.stderr and not service.fetches
    cli(*once, reject=True)
    assert service.fetches == [("/v1/sync", None)] and not (lab / "laptop.json").exists()
    first = publish(1)
    cli(*once)
    assert service.fetches[1:] == [("/v1/sync", None), ("/v1/snapshot", None)]
    assert matches("laptop", first)
    request = ["--peer", "server", "--protocol", "tcp", "--port", "22", "--config", ws]
    denied = cli("request", "--state", lab / "laptop", *request, reject=True)
    assert "denied by policy" in denied.stderr and not service.posted
    with watch("admin", poll) as (sender, _):
        wait_for("sender's active sync", lambda: matches("admin", first))
        cli("request", "--state", lab / "admin", *request)
        assert sender.poll() is None
    hint, = service.posted
    assert (hint["sender"], hint["recipient"], hint["port"]) == ("admin", "server", 22)
    if worker_check:
        control = Path(__file__).resolve().parents[1] / "control"
        owner = status("owner")
        public = root / "owner-public.json"
        public.write_text(json.dumps({k: owner[k] for k in ("public_key", "pq_public_key")}))
        pin = subprocess.check_output(["node", control / "tools/owner-pin.js", public],
                                      timeout=10, text=True).strip()
        payload = {"pin": pin, "raw": first.decode(), "request": hint}
        subprocess.run(["node", control / "test/interop.js"], input=json.dumps(payload),
                       timeout=10, text=True, check=True)
    service.fetches.clear()

    def snapshot_fetches():
        return [tag for path, tag in service.fetches if path == "/v1/snapshot"]

    with watch("server", ws) as (process, output):
        wait_for("initial sync and WSS upgrade", lambda: service.events and matches("server", first))
        before = service.unchanged
        service.events.put(True)
        wait_for("conditional /v1/sync 304", lambda: service.unchanged > before)
        assert snapshot_fetches() == [None]
        # A truncated /v1/sync must not stop this watcher or prevent its next fetch.
        service.requests = None
        service.events.put(True)
        wait_for("malformed /v1/sync delivery", service.malformed_sent.is_set)
        assert process.poll() is None and not output.stat().st_size
        # 443 is allowed too, but the original signatures only cover 22.
        service.requests = [dict(hint, port=443), hint, hint]
        expected = {k: v for k, v in hint.items() if k not in ("signature", "pq_signature")}
        service.events.put(True)
        wait_for("new signed request", lambda: output.read_bytes().endswith(b"\n"))
        assert process.poll() is None and json.loads(output.read_bytes()) == expected
        assert snapshot_fetches() == [None], "inbox-only changes fetched the snapshot again"
        print("PASS   concurrent send, 304, malformed sync recovery and inbox-only update")
        second = publish(2)
        service.events.put(True)
        wait_for("pushed generation 2", lambda: matches("server", second))
        assert snapshot_fetches() == [None, strong_etag(first)]
        print("PASS   mTLS publish, ACL denial, signed request, tamper and replay filtering, WSS sync")

        # Lose the only notification, then disconnect. No replacement event is sent.
        third = publish(3)
        original = service.events
        original.put(False)
        # Require recovery before the 15-second periodic fallback.
        wait_for("reconnect and missed generation 3",
                 lambda: service.events is not original and matches("server", third), timeout=8)
        assert snapshot_fetches() == [None, strong_etag(first), strong_etag(second)]
        assert json.loads(output.read_bytes()) == expected
        service.denied = True
        service.events.put(True)
        result = process.wait(timeout=5)
        assert result == 1 and "401/403" in (root / "server.stderr").read_text()
        assert matches("server", third)
        service.denied = False
        print("PASS   reconnect recovers missed update, HTTP 403 stops live sync")

    service.requests = []
    subscriptions = service.subscriptions
    service.snapshot = second
    with watch("laptop", poll) as (process, output):
        wait_for("initial poll", lambda: matches("laptop", second))
        service.snapshot = third
        wait_for("periodic poll", lambda: matches("laptop", third), timeout=9)
        assert process.poll() is None and service.subscriptions == subscriptions
        assert not output.stat().st_size
    print("PASS   polling follows new snapshots without WebSockets")

    blocked = root / "blocked.json"
    blocked.write_text(json.dumps(dict(json.loads(ws.read_bytes()), interval_seconds=5)))
    service.upgrades_blocked = True
    before = service.unchanged
    with watch("server", blocked) as (process, output):
        wait_for("unsuccessful upgrade", lambda: service.upgrade_denials > 0)
        wait_for("fallback after failed upgrade", lambda: service.unchanged > before, timeout=9)
        assert process.poll() is None and service.subscriptions == subscriptions
        assert not output.stat().st_size
    print("PASS   blocked WebSocket upgrade leaves HTTPS polling active")

    previous = (lab / "laptop.json").read_bytes()
    service.denied = True
    forbidden = cli(*once, reject=True)
    assert "401/403" in forbidden.stderr
    service.denied = False
    service.snapshot = first
    stale = cli(*once, reject=True)
    assert "generation rollback" in stale.stderr

    # A fully signed expansion must be available for review but cannot grant access.
    network = json.loads((lab / "network.json").read_bytes())
    network["policy"]["rules"].insert(0, {
        "id": "new-ssh", "action": "allow", "src": "group:users", "dst": "group:servers",
        "protocol": "tcp", "port": 22,
    })
    (lab / "network.json").write_text(json.dumps(network))
    fourth = publish(4)
    tampered = json.loads(fourth)
    tampered["lease"]["pq_signature"] = "0" * len(tampered["lease"]["pq_signature"])
    service.snapshot = json.dumps(tampered).encode()
    cli(*once, reject=True)
    assert (lab / "laptop.json").read_bytes() == previous and status("laptop")["generation"] == 3
    service.snapshot = fourth
    cli(*once, reject=True)
    info = status("laptop")
    assert matches("laptop", fourth) and info["generation"] == 4 and not info["local_policy_accepted"]
    print("PASS   HTTP 403, rollback and modified lease rejected; signed ACL expansion awaits approval")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    parser.add_argument("--worker", action="store_true", help="also check Worker signature interoperability")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp, Service(Path(tmp)) as service:
        worker = threading.Thread(target=service.serve_forever, daemon=True)
        worker.start()
        try:
            exercise(args.binary, Path(tmp), service, args.worker)
        finally:
            if service.events:
                service.events.put(False)
            service.shutdown()
            worker.join()


if __name__ == "__main__":
    main()
