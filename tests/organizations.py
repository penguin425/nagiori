"""T16 and partial G05. Operator roles and status reports over loopback mTLS.

    python3 -B -u tests/organizations.py target/debug/nagiori

Prerequisites match enrollment.py. No deployment, external service or credentials.
"""
import argparse
import contextlib
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import select
import ssl
import subprocess
import tempfile
from urllib.parse import urlsplit

from enrollment import CONTROL, credentials, denied
from management import api_client, console


def fingerprint(lab, name):
    return sha256(ssl.PEM_cert_to_DER_cert((lab / f"{name}.pem").read_text())).hexdigest()


@contextlib.contextmanager
def background(lab, *args):
    # Keep credential-bearing URLs out of captured logs, even on failures.
    with subprocess.Popen(args, cwd=lab, stdout=subprocess.PIPE, text=True) as process:
        try:
            if not select.select([process.stdout], [], [], 15)[0]:
                raise RuntimeError("test server did not start")
            address = process.stdout.readline().strip()
            if not address:
                raise RuntimeError("test server closed before listening")
            yield address
        finally:
            process.terminate()
            try:
                process.wait(5)
            except subprocess.TimeoutExpired:
                process.kill()


def operator_args(name, org="demo", network="lab", keys="owner-public.json"):
    return ["console", "--operator-config", f"{name}.json", "--organization", org,
            "--network", network, "--owner-keys", keys]


@contextlib.contextmanager
def operator_console(binary, lab, name):
    with background(lab, binary, *operator_args(name)) as url:
        address = urlsplit(url)
        assert address.hostname == "127.0.0.1" and re.fullmatch("[0-9a-f]{64}", address.fragment)
        yield url


@contextlib.contextmanager
def organization_lab(binary, *, mfa=False):
    def cli(*args, rejected=False):
        result = subprocess.run([binary, *args], cwd=lab, capture_output=True, timeout=30)
        assert result.returncode == int(rejected), (args[0], result.returncode)
        return result.stdout

    with tempfile.TemporaryDirectory() as root:
        lab = Path(root) / "lab"
        subprocess.run([binary, "demo", "--dir", lab, "--pq", "auto", "--underlay", "192.0.2.0",
                        "--path-policy", "direct-only"], capture_output=True, check=True, timeout=20)
        credentials(binary, lab)
        names = ("admin", "operator", "viewer", "spare", "laptop")
        for serial, name in enumerate(names, start=5):
            cli("join-csr", "--node", name, "--key", f"{name}.key", "--out", f"{name}.csr")
            subprocess.run([
                "openssl", "x509", "-req", "-in", f"{name}.csr",
                "-CA", "ca.pem", "-CAkey", "ca.key", "-days", "1",
                "-set_serial", str(serial), "-extfile", "client.ext", "-out", f"{name}.pem",
            ], cwd=lab, check=True, capture_output=True, timeout=10)
        ski = subprocess.check_output([
            "openssl", "x509", "-in", "ca.pem", "-noout", "-ext", "subjectKeyIdentifier",
        ], cwd=lab, timeout=10, text=True).splitlines()[-1].strip().replace(":", "").lower()
        assert re.fullmatch("[0-9a-f]{40}", ski)
        owner = json.loads(cli("status", "--state", "owner"))
        public = {k: owner[k] for k in ("public_key", "pq_public_key")}
        (lab / "owner-public.json").write_text(json.dumps(public))
        pin = subprocess.check_output(["node", CONTROL / "tools/owner-pin.js", "owner-public.json"],
                                      cwd=lab, timeout=10)
        (lab / "owner-pin.txt").write_bytes(pin)
        options = ["--mfa"] if mfa else []
        with background(lab, "node", CONTROL / "test/enrollment-server.js", ski, *options) as port:
            origin = f"https://127.0.0.1:{int(port)}"
            for name in (*names, "tablet", "other", "publisher"):
                leaf = "client" if name == "publisher" else name
                config = {"origin": origin, "ca": "ca.pem", "cert": f"{leaf}.pem", "key": f"{leaf}.key"}
                if mfa and name in {"admin", "operator", "viewer", "publisher"}:
                    config["admin_token_file"] = f"{leaf}.jwt"
                (lab / f"{name}.json").write_text(json.dumps(config))
            cli("publish", "--state", "renew", "--config", "publisher.json")
            yield lab, origin, int(port), cli


LAPTOP_SYNC = ("sync", "--state", "laptop", "--config", "laptop.json", "--once",
               "--snapshot", "synced.json")


def report_laptop(lab, cli):
    config = lab / "laptop.json"
    config.write_text(json.dumps({**json.loads(config.read_bytes()), "report_status": True}))
    cli(*LAPTOP_SYNC)


def check_receipts(lab, cli, viewer, renew):
    cli(*LAPTOP_SYNC)
    assert viewer()["receipts"] == []  # No report without explicit opt-in.
    report_laptop(lab, cli)
    initial, = viewer()["receipts"]
    assert initial["node"] == "laptop" and initial["generation"] == 1 and initial["current"]

    # Fetching and checkpointing a valid change is insufficient. This new
    # SSH permission must go through local approval before a receipt is sent.
    network = json.loads((lab / "network.json").read_bytes())
    network["policy"]["rules"].insert(0, {
        "id": "new-ssh", "action": "allow", "src": "group:users",
        "dst": "group:servers", "protocol": "tcp", "port": 22,
    })
    (lab / "expanded.json").write_text(json.dumps(network))
    cli("sign", "--state", "owner", "--config", "expanded.json", "--generation", "2",
        "--path-policy", "direct-only", "--renew-key", renew["public_key"],
        "--renew-pq-key", renew["pq_public_key"], "--out", "manifest2.json")
    cli("renew", "--state", "renew", "--manifest", "manifest2.json", "--out", "snapshot2.json")
    cli("publish", "--state", "renew", "--config", "publisher.json")
    cli(*LAPTOP_SYNC, rejected=True)
    assert viewer()["receipts"] == [{**initial, "current": False}]
    local = ["--state", "laptop", "--snapshot", "synced.json"]
    review = json.loads(cli("review", *local))
    assert review["approval_required"]
    cli("approve", *local, "--digest", review["digest"])
    cli(*LAPTOP_SYNC)
    current, = viewer()["receipts"]
    assert current["node"] == "laptop" and current["generation"] == 2 and current["current"]
    print("PASS   opt-in receipts follow local approval and never imply live connectivity")


def exercise(binary, lab, origin, port, cli):
    # All certificates chain to the same lab CA. Registration, scope and the
    # locally pinned owner still have to match before opening an operator URL.
    renew = json.loads(cli("status", "--state", "renew"))
    (lab / "wrong-public.json").write_text(json.dumps({
        k: renew[k] for k in ("public_key", "pq_public_key")
    }))
    cli(*operator_args("admin")[:-2], rejected=2)  # No owner pin file.
    cli(*operator_args("admin"), "--state", "renew", rejected=2)
    for invalid in (operator_args("admin", org="elsewhere"), operator_args("admin", network="other"),
                    operator_args("admin", keys="wrong-public.json"), operator_args("spare"),
                    operator_args("laptop"), operator_args("publisher")):
        cli(*invalid, rejected=True)
    with contextlib.ExitStack() as stack:
        def manager(name):
            return api_client(name, stack.enter_context(operator_console(binary, lab, name)))

        admin, operator, viewer = (manager(name) for name in ("admin", "operator", "viewer"))
        publisher = api_client("publisher", stack.enter_context(console(
            binary, lab, "renew", "--publisher-config", "publisher.json", "--organization", "demo")))
        base = admin()["digest"]
        for api, role, name in ((admin, "administrator", "admin"), (operator, "operator", "operator"),
                                (viewer, "viewer", "viewer"), (publisher, "publisher", "client")):
            overview = api()
            assert overview["organization"] == "demo" and overview["network"] == "lab"
            assert overview["role"] == role and overview["actor"] == fingerprint(lab, name)
            assert overview["digest"] == base and overview["origin"] == origin
            if role in ("viewer", "operator"):
                assert overview["admins"] == [] and overview["audit"] == []
            else:
                assert len(overview["admins"]) == 3
                assert any(e["action"] == "snapshot.publish" for e in overview["audit"])
            if role != "publisher":
                assert overview["nodes"] == []
                api("permissions", {"base": base, "node": "laptop"}, expect=403)
                api("invite", {"base": base, "node": "tablet", "ttl": 600}, expect=403)
                api("export", {"base": base}, expect=403)
                api("publish-review", {"base": base, "manifest": "{}"}, expect=403)
            denied(lab, port, name)
        print("PASS   organization, owner and certificate pinned. Management roles lack peer access")

        invite = json.loads(cli("invite", "--state", "owner", "--origin", origin,
                                "--node", "tablet", "--out", "tablet.invite"))
        receipt = json.loads(cli("join", "--state", "tablet", "--config", "tablet.json",
                                 "--invite-file", "tablet.invite", "--owner-fingerprint",
                                 invite["owner_fingerprint"]))
        request = {"base": base, "request_id": receipt["request_id"]}
        assert viewer()["pending"][0]["fingerprint"] == receipt["fingerprint"]
        viewer("fetch", request, expect=403)
        viewer("reject", {**request, "confirm": "tablet"}, expect=403)
        assert operator("fetch", request)["invite"]["node"] == "tablet"
        operator("reject", {**request, "confirm": "other"}, expect=403)
        operator("reject", {**request, "confirm": "tablet"})
        assert not viewer()["pending"]
        assert json.loads(cli("join-status", "--state", "tablet",
                              "--config", "tablet.json"))["status"] == "rejected"
        print("PASS   viewer sees the queue. Operator can verify and reject an application")

        target = fingerprint(lab, "spare")
        grant = {"base": base, "fingerprint": target, "role": "viewer", "previous": None,
                 "confirm": target}
        for denied_role in (publisher, operator, viewer):
            denied_role("role", grant, expect=403)
        admin("role", grant, auth=None, expect=401)
        admin("role", grant, source=None, expect=403)
        admin("role", {**grant, "base": "0" * 64}, expect=409)
        admin("role", {**grant, "confirm": fingerprint(lab, "viewer")}, expect=403)
        admin("role", grant)
        admin("role", grant, expect=409)
        guest = manager("spare")
        assert guest()["role"] == "viewer"
        action = {"base": base, "node": "laptop", "confirm": "laptop"}
        guest("disable", action, expect=403)
        admin("role", {**grant, "previous": "viewer", "role": "operator"})
        guest(expect=403)
        guest("disable", action, expect=403)
        promoted = manager("spare")
        assert promoted()["role"] == "operator"
        check_receipts(lab, cli, viewer, renew)
        promoted("disable", action, expect=409)
        base = admin()["digest"]
        action["base"] = base
        promoted("disable", {**action, "confirm": "admin"}, expect=403)
        promoted("disable", action)
        denied(lab, port, "laptop")
        assert not viewer()["receipts"]
        retire = {"base": base, "fingerprint": target, "previous": "operator", "confirm": target}
        admin("retire", {**retire, "previous": "viewer"}, expect=409)
        admin("retire", retire)
        admin("role", {**grant, "base": base}, expect=409)
        promoted(expect=403)
        cli(*operator_args("spare"), rejected=True)
        audit = admin()["audit"]
        assert [e["action"] for e in reversed(audit)] == [
            "snapshot.publish", "application.reject", "role.grant.viewer", "role.change.operator",
            "snapshot.publish", "device.disable", "role.retire",
        ]
        assert any(e["action"] == "device.disable" and e["actor"] == target for e in audit)
        assert any(a["fingerprint"] == target and not a["active"] for a in publisher()["admins"])
        assert not viewer()["audit"]
        print("PASS   grant, role change, stale session denial, suspension, retirement, scoped audit")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nagiori", type=Path, nargs="?", default=Path("target/debug/nagiori"))
    binary = parser.parse_args().nagiori.resolve(strict=True)
    os.umask(0o077)
    with organization_lab(binary) as fixture:
        exercise(binary, *fixture)
