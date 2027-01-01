"""Read-only checks for one dedicated nagiori test origin. See docs/edge-check.md."""
import argparse
import base64
from contextlib import closing, contextmanager, suppress
from datetime import datetime, timezone
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import ssl
import stat
import sys
import time
from typing import NamedTuple


DOCUMENT = 1024 * 1024
INDEX = 270 * 1024
WATCH_SECONDS = 120


def require(ok):
    if not ok:
        raise ValueError("check failed")


def unique(pairs):
    fields = dict(pairs)
    require(len(fields) == len(pairs))
    return fields


def read(path, limit=DOCUMENT, private=False):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= limit)
    if private and os.name == "posix":
        require(info.st_uid == os.geteuid() and not info.st_mode & 0o077)
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    require(len(data) == info.st_size)
    return data


class Profile(NamedTuple):
    authority: str
    ca: bytes | None
    leaf: bytes
    tls: ssl.SSLContext


def profile(path):
    cfg = json.loads(read(path, 65536).decode(), object_pairs_hook=unique)
    require(set(cfg) <= {"origin", "ca", "cert", "key", "notifications",
                         "report_status", "interval_seconds"})
    require(cfg.get("notifications", "poll") in ("poll", "websocket"))
    require(isinstance(cfg.get("report_status", False), bool))
    interval = cfg.get("interval_seconds")
    require(interval is None or (type(interval) is int and 5 <= interval <= 120))
    match = re.fullmatch(r"https://([a-zA-Z0-9.-]{1,253})(?::([0-9]{1,5}))?/?", cfg["origin"])
    require(match)
    host, port = match.groups()
    if host == "127.0.0.1":
        require(port and 0 < int(port) <= 65535)
    else:
        require(port in (None, "443") and "." in host and host.split(".")[-1].isalpha())
        require(all(re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", part)
                    for part in host.split(".")))
    cert, key = path.parent / cfg["cert"], path.parent / cfg["key"]
    pem = read(cert).decode("ascii").strip()
    leaf, marker, _ = pem.partition("-----END CERTIFICATE-----")
    require(marker)
    der = ssl.PEM_cert_to_DER_cert(leaf + marker)
    read(key, private=True)
    # Do not inherit SSLKEYLOGFILE. A supplied test CA replaces system trust.
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    ca = None
    if cfg.get("ca") is None:
        tls.load_default_certs()
    else:
        ca = read(path.parent / cfg["ca"])
        tls.load_verify_locations(cadata=ca.decode("ascii"))
    tls.load_cert_chain(cert, key, password=b"")
    return Profile(cfg["origin"][8:].removesuffix("/"), ca, der, tls)


@contextmanager
def get(client, endpoint, status, headers=None):
    # Fresh connection per GET. http.client never follows redirects.
    with closing(http.client.HTTPSConnection(client.authority, context=client.tls, timeout=15)) as conn:
        conn.request("GET", "/v1/" + endpoint, headers=headers or {})
        with conn.getresponse() as response:
            require(response.status == status)
            if status == 403:
                require(response.getheader("ETag") is None and not response.read(1))
            yield response, conn.sock


def etag(data):
    return '"' + hashlib.sha256(data).hexdigest() + '"'


def fetch(client, endpoint, limit):
    with get(client, endpoint, 200) as (response, _):
        require(response.getheader("Content-Encoding", "identity") == "identity")
        data = response.read(limit + 1)
        require(0 < len(data) <= limit)
        require(response.length in (None, 0))
        require(response.getheader("ETag", "").removeprefix("W/") == etag(data))
        return data


@contextmanager
def websocket(client, denied):
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    headers = {"Connection": "Upgrade", "Upgrade": "websocket",
               "Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": key}
    with get(client, "events", 403 if denied else 101, headers) as (response, sock):
        if denied:
            yield None
            return
        # RFC 6455 section 4.2.2. The nonce binds the upgrade response.
        challenge = (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")
        accept = base64.b64encode(hashlib.sha1(challenge, usedforsecurity=False).digest()).decode()
        require(response.getheader("Sec-WebSocket-Accept") == accept)
        require(response.getheader("Upgrade", "").lower() == "websocket")
        require("upgrade" in {v.strip().lower() for v in response.getheader("Connection", "").split(",")})
        require(response.getheader("Sec-WebSocket-Extensions") is None)
        require(response.getheader("Sec-WebSocket-Protocol") is None)
        require(response.version == 11 and not response.will_close)
        # The HTTP parser may already have buffered the first frame.
        yield response.fp, sock


def send_control(sock, opcode, data):
    # Clients must mask even control frames (RFC 6455 section 5.3).
    require(opcode in (0x89, 0x88) and len(data) <= 125)
    mask = os.urandom(4)
    payload = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
    sock.settimeout(5)
    sock.sendall(bytes((opcode, 0x80 | len(data))) + mask + payload)


def receive_control(stream, sock, expected, timeout):
    # This quiet lab expects exactly a Pong then a Close. Reject data,
    # fragmentation, masking and extended lengths before reading a payload.
    deadline = time.monotonic() + timeout

    def read_exact(size):
        data = bytearray()
        while len(data) < size:
            remaining = deadline - time.monotonic()
            require(remaining > 0)
            sock.settimeout(remaining)
            chunk = stream.read1(size - len(data))
            require(chunk and time.monotonic() <= deadline)
            data.extend(chunk)
        return bytes(data)

    opcode, length = read_exact(2)
    require(opcode == expected and length <= 125)
    return read_exact(length)


def watch_revocation(stream, sock, lease_expires):
    # A successful upgrade alone cannot distinguish a live channel from an
    # immediate rejection. Require a matching Pong before the operator acts.
    nonce = os.urandom(16)
    send_control(sock, 0x89, nonce)
    require(receive_control(stream, sock, 0x8a, 10) == nonce)
    require(type(lease_expires) is int and lease_expires > time.time() + WATCH_SECONDS + 60)
    print("READY Disable API access for the test device now.", file=sys.stderr, flush=True)
    payload = receive_control(stream, sock, 0x88, WATCH_SECONDS)
    require(payload[:2] == b"\x03\xf0")  # Policy violation (1008).
    payload[2:].decode("utf-8")  # Check the optional reason without logging it.
    with suppress(OSError):
        send_control(sock, 0x88, payload[:2])


class Parser(argparse.ArgumentParser):
    def error(self, message):
        # Argument errors can contain input values or private file paths.
        raise ValueError("invalid arguments")


def run(argv):
    checks = {}
    report = {"schema": 1, "observed_at": datetime.now(timezone.utc).isoformat(),
              "result": "fail", "checks": checks}
    stage = "inputs"
    try:
        parser = Parser(allow_abbrev=False, add_help=False)
        for option in ("--config", "--denied-config", "--snapshot"):
            parser.add_argument(option, type=Path, required=True)
        parser.add_argument("--websocket", action="store_true")
        parser.add_argument("--watch-revocation", action="store_true")
        args = parser.parse_args(argv)
        allowed, denied = profile(args.config), profile(args.denied_config)
        require(allowed.authority == denied.authority and allowed.ca == denied.ca)
        require(allowed.leaf != denied.leaf)
        reference = read(args.snapshot)
        snapshot = json.loads(reference.decode(), object_pairs_hook=unique)
        require(set(snapshot) == {"manifest", "lease"})
        require(all(part["version"] == 3 for part in snapshot.values()))
        checks[stage] = True

        stage = "sync"
        index = fetch(allowed, stage, INDEX)
        require(json.loads(index.decode(), object_pairs_hook=unique) ==
                {"snapshot_etag": etag(reference), "requests": []})
        checks[stage] = True
        stage = "snapshot"
        require(fetch(allowed, stage, DOCUMENT) == reference)
        checks[stage] = True
        for endpoint, data in (("sync", index), ("snapshot", reference)):
            stage = endpoint + "_conditional"
            tag = etag(data)
            headers = {"If-None-Match": tag}
            with get(allowed, endpoint, 304, headers) as (response, _):
                require(response.getheader("ETag", "").removeprefix("W/") == tag)
            checks[stage] = True
            stage = endpoint + "_denied"
            for request in (None, headers):
                with get(denied, endpoint, 403, request):
                    pass
            checks[stage] = True
        if args.websocket or args.watch_revocation:
            stage = "websocket"
            with websocket(allowed, False) as channel:
                checks[stage] = True
                stage = "websocket_denied"
                with websocket(denied, True):
                    checks[stage] = True
                if args.watch_revocation:
                    stage = "revocation_close"
                    watch_revocation(*channel, snapshot["lease"]["expires"])
                    checks[stage] = True
        if args.watch_revocation:
            for endpoint, data in (("sync", index), ("snapshot", reference)):
                stage = "revoked_" + endpoint
                with get(allowed, endpoint, 403, {"If-None-Match": etag(data)}):
                    checks[stage] = True
            stage = "revoked_reconnect"
            with websocket(allowed, True):
                checks[stage] = True
        report["result"] = "pass"
    except (Exception, KeyboardInterrupt):
        # Never include a response, error message, path, origin or identity.
        checks[stage] = False
    return report


if __name__ == "__main__":
    result = run(sys.argv[1:])
    print(json.dumps(result))
    sys.exit(0 if result["result"] == "pass" else 1)
