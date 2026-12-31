"""G03 role separation and membership changes using real TLS over loopback.

    python3 -B -u tests/management.py target/debug/nagiori

Run with the same Linux, Node.js and OpenSSL prerequisites as enrollment.py.
The Worker runs with a temporary CA and in-memory SQLite. No cloud access.
"""
import argparse
import contextlib
import http.client
import json
import os
from pathlib import Path
import re
import select
import subprocess
import tempfile
from urllib.parse import urlsplit

from enrollment import denied, worker


BAD_DIGEST = "0" * 64


@contextlib.contextmanager
def console(binary, lab, state, *args):
    with subprocess.Popen([binary, "console", "--state", state, *args], cwd=lab,
                          stdout=subprocess.PIPE, text=True) as process:
        try:
            if not select.select([process.stdout], [], [], 15)[0]:
                raise RuntimeError("console did not start")
            address = urlsplit(process.stdout.readline().strip())
            assert address.hostname == "127.0.0.1" and re.fullmatch("[0-9a-f]{64}", address.fragment)
            yield address.geturl()
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()


def api_client(state, url):
    address = urlsplit(url)
    origin = "http://" + address.netloc
    bearer = "Bearer " + address.fragment

    def api(action="", data=None, *, expect=200, auth=bearer, source=origin):
        headers = {"Content-Type": "application/json"}
        if auth:
            headers["Authorization"] = auth
        if source:
            headers["Origin"] = source
        with contextlib.closing(http.client.HTTPConnection(
                address.hostname, address.port, timeout=30)) as client:
            body = json.dumps(data) if data is not None else None
            client.request("POST" if body else "GET", "/api/admin" + ("/" + action if action else ""),
                           body, headers)
            response = client.getresponse()
            assert response.status == expect, (state, action, response.status, expect)
            assert "no-store" in response.getheader("Cache-Control")
            assert "frame-ancestors 'none'" in response.getheader("Content-Security-Policy")
            raw = response.read().decode("utf-8")
            assert address.fragment not in raw and "PRIVATE KEY" not in raw
            value = json.loads(raw)
            assert "token" not in value and "secret" not in value
            return value

    return api


@contextlib.contextmanager
def management_lab(binary):
    def cli(*args, rejected=False):
        result = subprocess.run([binary, *args], cwd=lab, capture_output=True, timeout=30)
        # Do not include credentials, local URLs or signed documents in logs.
        assert result.returncode == int(rejected), (args[0], result.returncode)
        return result.stdout

    with tempfile.TemporaryDirectory() as root:
        lab = Path(root) / "lab"
        subprocess.run([binary, "demo", "--dir", lab, "--pq", "auto", "--underlay", "192.0.2.0",
                        "--path-policy", "direct-only"], check=True, timeout=20)
        keys = json.loads(cli("status", "--state", "owner"))
        with worker(binary, lab, keys) as (origin, port):
            cli("publish", "--state", "renew", "--config", "publisher.json")
            yield lab, origin, port, cli


def exercise(binary, lab, origin, port, cli):
    outbox = lab / "outbox"

    def artifact(filename):
        path = outbox / filename
        assert not Path(filename).is_absolute() and path.resolve().is_relative_to(outbox.resolve())
        assert not path.is_symlink() and path.is_file() and not path.stat().st_mode & 0o077
        return path

    with contextlib.ExitStack() as stack:
        def api_console(state, *args):
            url = stack.enter_context(console(binary, lab, state, *args))
            return api_client(state, url)

        cli("console", "--state", "admin", "--owner-origin", origin,
            "--outbox", "denied", rejected=True)
        cli("console", "--state", "owner", "--publisher-config", "publisher.json", rejected=True)
        cli("console", "--state", "owner", "--owner-origin", "http://example.invalid",
            "--outbox", "denied", rejected=True)
        owner = api_console("owner", "--owner-origin", origin, "--outbox", outbox)
        publisher = api_console("renew", "--publisher-config", "publisher.json")
        viewer = api_console("admin", "--snapshot", "snapshot.json")
        assert not outbox.stat().st_mode & 0o077
        base = owner()["digest"]
        for role, api in (("owner", owner), ("publisher", publisher)):
            summary = api()
            assert summary["role"] == role and summary["network"] == "lab"
            assert summary["origin"] == origin
            assert summary["digest"] == base and summary["generation"] == 1
            assert {n["id"] for n in summary["nodes"]} == {"laptop", "admin", "server"}
            assert all("auth_key" not in n and "public_key" not in n for n in summary["nodes"])
            api(auth=None, expect=401)
            api(auth="Bearer invalid", expect=401)
        create = {"base": base, "node": "tablet", "ttl": 600}
        viewer(expect=403)
        for api in (viewer, publisher):
            api("invite", create, expect=403)
        owner("invite", create, source=None, expect=403)
        owner("invite", create, source="https://example.invalid", expect=403)
        owner("invite", create, auth=None, expect=401)
        owner("invite", expect=405)
        owner("invite", {**create, "base": BAD_DIGEST}, expect=409)
        owner("invite", {**create, "out": "../escape.invite"}, expect=400)
        owner("invite", {**create, "ttl": 601}, expect=400)
        owner("invite", {**create, "node": "../escape"}, expect=422)
        owner("invite", {**create, "node": "admin"}, expect=422)
        assert not (lab / "escape.invite").exists() and not list(outbox.iterdir())
        print("PASS   role, bearer, origin, generation, invitation scope and output path checks")

        def apply(node, state, config):
            invitation = owner("invite", {"base": owner()["digest"], "node": node, "ttl": 600})
            file = artifact(invitation["file"])
            token = json.loads(file.read_bytes())["token"]
            assert token not in json.dumps(invitation)
            receipt = json.loads(cli("join", "--state", state, "--config", config,
                                     "--invite-file", file, "--owner-fingerprint",
                                     invitation["owner_fingerprint"]))
            summary = publisher()
            entry, = summary["pending"]
            assert entry["request_id"] == receipt["request_id"] and entry["node"] == node
            assert entry["fingerprint"] == receipt["fingerprint"]
            assert token not in json.dumps(summary)
            return receipt

        first = apply("reader", "declined", "other.json")
        reject = {"base": base, "request_id": first["request_id"], "confirm": "reader"}
        owner("reject", reject, expect=403)
        publisher("reject", {**reject, "base": BAD_DIGEST}, expect=409)
        publisher("reject", {**reject, "confirm": "tablet"}, expect=403)
        publisher("reject", reject)
        assert not publisher()["pending"]
        assert json.loads(cli("join-status", "--state", "declined",
                              "--config", "other.json"))["status"] == "rejected"
        denied(lab, port, "other")
        print("PASS   publisher rejection requires a matching device and leaves the client isolated")

        def publish(change, current):
            # If an operator loses one hand-off file, a fresh export must
            # recover precisely what was signed without advancing state.
            recovered = owner("export", {"base": owner()["digest"]})
            assert recovered["generation"] == change["generation"]
            for key in ("manifest", "grant"):
                if change[key] is None:
                    assert recovered[key] is None
                else:
                    assert recovered[key] != change[key]
                    assert artifact(recovered[key]).read_bytes() == artifact(change[key]).read_bytes()
            files = {"base": current, "manifest": artifact(change["manifest"]).read_text(),
                     "grant": artifact(change["grant"]).read_text() if change["grant"] else None}
            corrupted = json.loads(files["manifest"])
            corrupted["pq_signature"] = "0" * len(corrupted["pq_signature"])
            publisher("publish-review", {**files, "manifest": json.dumps(corrupted)}, expect=422)
            if files["grant"]:
                publisher("publish-review", {**files, "grant": None}, expect=422)
                corrupt_grant = json.loads(files["grant"])
                corrupt_grant["fingerprint"] = BAD_DIGEST
                publisher("publish-review", {**files, "grant": json.dumps(corrupt_grant)}, expect=422)
            review = publisher("publish-review", files)
            assert review["action"] == ("add" if files["grant"] else "remove")
            assert review["generation"] == change["generation"]
            payload = {**files, "digest": review["digest"]}
            publisher("publish", {**payload, "digest": BAD_DIGEST}, expect=409)
            assert publisher()["digest"] == current
            # Lose the first upload after the lease is saved. The same
            # signed files must still display the original membership delta.
            (lab / "fail-publish-once").touch()
            publisher("publish", payload, expect=503)
            interrupted = publisher()
            assert interrupted["digest"] == owner()["digest"] and not interrupted["remote"]["current"]
            files["base"] = interrupted["digest"]
            retry = publisher("publish-review", files)
            assert retry["retry"] and retry["lease_expires"] == interrupted["expires"]
            for key in ("action", "node", "fingerprint", "request_id", "changes"):
                assert retry[key] == review[key]
            publisher("publish", {**files, "digest": review["digest"]}, expect=409)
            payload = {**files, "digest": retry["digest"]}
            if files["grant"]:
                publisher("publish-review", {**files, "grant": None}, expect=422)
                # The next failure occurs after publication but before
                # activation. Don't let the operator reject a signed member.
                (lab / "fail-enroll-once").touch()
                publisher("publish", payload, expect=503)
                pending = publisher()
                assert pending["remote"]["current"] and pending["pending"]
                publisher("reject", {"base": files["base"], "request_id": retry["request_id"],
                                     "confirm": retry["node"]}, expect=403)
                assert publisher("publish-review", files) == retry
            result = publisher("publish", payload)
            assert result["generation"] == change["generation"]
            publisher("publish", payload, expect=422)
            summary = publisher()
            assert owner()["digest"] == summary["digest"] and summary["remote"]["current"]
            publisher("publish-review", {**files, "base": summary["digest"]}, expect=422)
            assert "publication_base" not in json.loads((lab / "renew" / "state.json").read_bytes())

        def approve(node, config, address):
            current = owner()["digest"]
            receipt = apply(node, node, config)
            fetch = {"base": current, "request_id": receipt["request_id"]}
            owner("fetch", fetch, expect=403)
            app = publisher("fetch", fetch)
            assert app["request_id"] == receipt["request_id"]
            assert app["invite"]["node"] == node
            assignment = {"application": json.dumps(app), "ip": f"10.250.0.{address}",
                          "endpoint": f"192.0.2.{address}:5110{address}", "groups": ["users"]}
            plan = {"base": current, "assignment": assignment}
            forged = json.dumps({**app, "certificate": BAD_DIGEST})
            owner("join-review", {**plan, "assignment": {**assignment, "application": forged}}, expect=422)
            preview = owner("join-review", plan)
            assert preview["fingerprint"] == receipt["fingerprint"] and preview["node"] == node
            assert any(c["granted"] and c["src"] == node for c in preview["changes"])
            approval = {**plan, "fingerprint": receipt["fingerprint"], "digest": preview["digest"]}
            publisher("approve", approval, expect=403)
            owner("approve", {**approval, "fingerprint": BAD_DIGEST}, expect=422)
            owner("approve", {**approval, "assignment": {**assignment, "groups": ["servers"]}},
                  expect=422)
            assert owner()["digest"] == current
            change = owner("approve", approval)
            owner("approve", approval, expect=409)
            assert change["grant"] and publisher()["digest"] == current
            denied(lab, port, Path(config).stem)
            publish(change, current)
            summary = publisher()
            assert not summary["pending"]
            assert any(c["node"] == node and c["active"] == 1 for c in summary["credentials"])
            for api in (owner, publisher):
                permissions = api("permissions", {"base": summary["digest"], "node": node})
                assert permissions["changes"] == preview["changes"]
            assert json.loads(cli("join-status", "--state", node, "--config", config,
                                  "--snapshot", f"{node}-initial.json"))["status"] == "approved"

        approve("tablet", "tablet.json", 6)
        local = ["--state", "tablet", "--snapshot", "tablet-initial.json"]
        review = json.loads(cli("review", *local))
        assert review["approval_required"]
        cli("approve", *local, "--digest", review["digest"])
        cli("sync", "--state", "tablet", "--config", "tablet.json", "--once",
            "--snapshot", "synced.json")
        print("PASS   offline approval, exact review, publication, local consent and mTLS sync")

        current = owner()["digest"]
        target = {"base": current, "node": "tablet"}
        preview = owner("revoke-review", target)
        assert preview["generation"] == 3
        assert preview["changes"] and not any(c["granted"] for c in preview["changes"])
        remove = {**target, "digest": preview["digest"], "confirm": "tablet"}
        publisher("revoke", remove, expect=403)
        owner("revoke", {**remove, "confirm": "admin"}, expect=403)
        owner("revoke", {**remove, "node": "admin", "confirm": "admin"}, expect=409)
        assert owner()["digest"] == current
        removed = owner("revoke", remove)
        owner("revoke", remove, expect=409)
        assert not removed["grant"] and removed["generation"] == 3
        assert any(n["id"] == "tablet" for n in publisher()["nodes"])
        publish(removed, current)
        denied(lab, port, "tablet")
        assert all(n["id"] != "tablet" for n in publisher()["nodes"])
        # A removed device cannot fetch a new snapshot. A separately delivered
        # copy must still retire the previous enrollment and prevent rollback.
        renewal = json.loads((lab / "renew" / "state.json").read_bytes())
        (lab / "removed.json").write_text(json.dumps(renewal["accepted"]["snapshot"]))
        for file in ("removed.json", "tablet-initial.json"):
            cli("accept", "--state", "tablet", "--snapshot", file, rejected=True)
        old = json.loads(cli("status", "--state", "tablet"))
        assert old["generation"] == 3 and old["checkpoint_member"] is False
        print("PASS   signed removal retires credentials, recorded revocation prevents rollback")

        approve("reader", "other.json", 7)
        disable = {"base": publisher()["digest"], "node": "reader", "confirm": "reader"}
        owner("disable", disable, expect=403)
        publisher("disable", {**disable, "base": current}, expect=409)
        publisher("disable", {**disable, "confirm": "tablet"}, expect=403)
        publisher("disable", disable)
        denied(lab, port, "other")
        summary = publisher()
        assert summary["generation"] == 4 and summary["digest"] == disable["base"]
        assert any(c["node"] == "reader" and c["active"] == 0 and c["disabled"] == 1
                   for c in summary["credentials"])
        assert any(n["id"] == "reader" for n in summary["nodes"])
        print("PASS   immediate API suspension is distinct from signed membership removal")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nagiori", type=Path, nargs="?", default=Path("target/debug/nagiori"))
    binary = parser.parse_args().nagiori.resolve(strict=True)
    os.umask(0o077)
    with management_lab(binary) as fixture:
        exercise(binary, *fixture)
