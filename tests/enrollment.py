"""T11. Exercise the Rust CLI against the Worker over real loopback mTLS.

    python3 -B tests/enrollment.py target/debug/nagiori

Requires Linux, OpenSSL, Node.js 24 and the locked control/ dependencies.
Uses an ephemeral CA, an in-memory SQLite database and no Cloudflare account.
"""
import argparse
import contextlib
import http.client
import json
import os
from pathlib import Path
import select
import ssl
import subprocess
import tempfile

from notification_sync import certificates


CONTROL = Path(__file__).resolve().parents[1] / "control"


def credentials(binary, lab):
    # Reuse the notification lab's CA, HTTPS server and publisher ("client").
    certificates(lab)
    (lab / "client.ext").write_text(
        "basicConstraints=critical,CA:false\nkeyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=clientAuth\n")
    for serial, name in enumerate(("tablet", "other"), start=3):
        subprocess.run([
            binary, "join-csr", "--node", name, "--key", f"{name}.key", "--out", f"{name}.csr",
        ], cwd=lab, check=True, timeout=10)
        assert (lab / f"{name}.key").stat().st_mode & 0o077 == 0
        subprocess.run(["openssl", "req", "-verify", "-noout", "-in", f"{name}.csr"],
                       cwd=lab, check=True, capture_output=True, timeout=10)
        subprocess.run([
            "openssl", "x509", "-req", "-in", f"{name}.csr",
            "-CA", "ca.pem", "-CAkey", "ca.key", "-days", "1",
            "-set_serial", str(serial), "-extfile", "client.ext", "-out", f"{name}.pem",
        ], cwd=lab, check=True, capture_output=True, timeout=10)


@contextlib.contextmanager
def worker(binary, lab, owner):
    credentials(binary, lab)
    public = {k: owner[k] for k in ("public_key", "pq_public_key")}
    (lab / "owner-public.json").write_text(json.dumps(public))
    pin = subprocess.check_output(["node", CONTROL / "tools/owner-pin.js", "owner-public.json"],
                                  cwd=lab, timeout=10)
    (lab / "owner-pin.txt").write_bytes(pin)
    with subprocess.Popen(["node", CONTROL / "test/enrollment-server.js"], cwd=lab,
                          stdout=subprocess.PIPE, text=True) as node:
        try:
            if not select.select([node.stdout], [], [], 10)[0]:
                raise RuntimeError("loopback server did not start")
            line = node.stdout.readline()
            if not line:
                raise RuntimeError("loopback server closed before listening")
            port = int(line)
            origin = f"https://127.0.0.1:{port}"
            for name in ("publisher", "tablet", "other"):
                leaf = "client" if name == "publisher" else name
                (lab / f"{name}.json").write_text(json.dumps({
                    "origin": origin, "ca": "ca.pem", "cert": f"{leaf}.pem", "key": f"{leaf}.key",
                }))
            yield origin, port
        finally:
            node.terminate()
            try:
                node.wait(3)
            except subprocess.TimeoutExpired:
                node.kill()


def denied(lab, port, name):
    tls = ssl.create_default_context(cafile=lab / "ca.pem")
    tls.load_cert_chain(lab / f"{name}.pem", lab / f"{name}.key")
    for path in ("snapshot", "sync", "events"):
        conn = http.client.HTTPSConnection("127.0.0.1", port, context=tls, timeout=5)
        with contextlib.closing(conn):
            conn.request("GET", "/v1/" + path)
            response = conn.getresponse()
            assert response.status == 403 and not response.read(), (name, path, response.status)


def exercise(binary, lab):
    def cli(*args, reject=False, stdin=None):
        result = subprocess.run([binary, *args], cwd=lab, capture_output=True, text=True,
                                input=stdin, timeout=20)
        # Never echo the command line, stdout or stderr into the CI log.
        assert result.returncode == int(reject), (args[0], result.returncode)
        return result

    def output(*args):
        return json.loads(cli(*args).stdout)

    def status(role):
        return output("status", "--state", role)

    with worker(binary, lab, status("owner")) as (origin, port):
        publish = ["publish", "--state", "renew", "--config", "publisher.json"]
        cli(*publish)
        denied(lab, port, "tablet")
        invite = output("invite", "--state", "owner", "--origin", origin, "--node", "tablet",
                        "--out", "invite.json")
        assert (lab / "invite.json").stat().st_mode & 0o077 == 0
        join = ["join", "--invite-file", "invite.json", "--owner-fingerprint",
                invite["owner_fingerprint"]]
        applicant = ["--state", "tablet", "--config", "tablet.json"]
        # A mismatched out-of-band pin must fail before consuming the invitation.
        cli("join", "--invite-file", "invite.json", "--owner-fingerprint", "0" * 64,
            "--state", "wrong-pin", "--config", "other.json", reject=True)
        assert not (lab / "wrong-pin").exists()
        # Reject permissive files and modified invites before writing state.
        raw = (lab / "invite.json").read_bytes()
        (lab / "invite.json").chmod(0o644)
        cli(*join, *applicant, reject=True)
        (lab / "invite.json").chmod(0o600)
        for key in ("signature", "pq_signature", "manifest_hash"):
            forged = json.loads(raw)
            forged["invite"][key] = "0" * len(forged["invite"][key])
            (lab / "invite.json").write_text(json.dumps(forged))
            cli(*join, *applicant, reject=True)
        (lab / "invite.json").write_bytes(raw)
        assert not (lab / "tablet").exists()
        receipt = output(*join, *applicant)
        request_id = receipt["request_id"]
        replay = cli(*join, "--state", "competitor", "--config", "other.json", reject=True)
        assert "HTTP 409" in replay.stderr or "HTTP 403" in replay.stderr
        check = ["join-status", *applicant]
        report = output(*check)
        assert report["status"] == "pending" and report["request_id"] == request_id
        cli(*check, "--snapshot", "pending.json", reject=True)
        assert not (lab / "pending.json").exists()
        cli("join-status", "--state", "tablet", "--config", "other.json",
            "--snapshot", "wrong-cert.json", reject=True)
        cli("join-fetch", "--request-id", request_id, "--config", "tablet.json",
            "--out", "wrong-role.json", reject=True)
        assert not (lab / "wrong-cert.json").exists() and not (lab / "wrong-role.json").exists()
        denied(lab, port, "tablet")
        denied(lab, port, "other")
        print("PASS   one application, replay rejected, pending and competing certificates isolated")

        cli("join-fetch", "--request-id", request_id, "--config", "publisher.json",
            "--out", "application.json")
        plan = ["--state", "owner", "--application", "application.json", "--ip", "10.250.0.6",
                "--endpoint", "192.0.2.6:51106", "--group", "users"]
        raw = (lab / "application.json").read_bytes()
        for field in ("public_key", "auth_key", "certificate", "request_id", "signature", "pq_signature"):
            modified = json.loads(raw)
            modified[field] = "0" * len(modified[field])
            (lab / "application.json").write_text(json.dumps(modified))
            cli("join-review", *plan, reject=True)
        (lab / "application.json").write_bytes(raw)
        review = output("join-review", *plan)
        assert review["fingerprint"] == receipt["fingerprint"]
        approve = ["join-approve", *plan, "--out", "manifest2.json", "--grant", "grant.json"]
        cli(*approve, "--fingerprint", "0" * 64, "--digest", review["digest"], reject=True)
        cli(*approve, "--fingerprint", receipt["fingerprint"], "--digest", "0" * 64, reject=True)
        cli(*approve, "--fingerprint", receipt["fingerprint"], "--digest", review["digest"],
            "--group", "extra", reject=True)
        assert status("owner")["generation"] == 1 and not (lab / "grant.json").exists()
        cli(*approve, "--fingerprint", receipt["fingerprint"], "--digest", review["digest"])
        assert status("owner")["generation"] == 2
        cli("join-review", *plan, reject=True)
        old = json.loads((lab / "snapshot.json").read_bytes())["manifest"]
        new = json.loads((lab / "manifest2.json").read_bytes())
        assert old["expires"] == new["expires"]
        baseline, updated = json.loads(old["payload"]), json.loads(new["payload"])
        assert updated["network"]["nodes"].pop()["id"] == "tablet"
        assert updated == baseline
        cli("export", "--state", "owner", "--out", "recovered.json", "--grant", "recovered-grant.json")
        for saved, recovered in (("manifest2.json", "recovered.json"), ("grant.json", "recovered-grant.json")):
            assert (lab / saved).read_bytes() == (lab / recovered).read_bytes()
        print("PASS   owner recovered the identical manifest and grant")
        config = json.loads(json.loads((lab / "manifest2.json").read_bytes())["payload"])
        node = next(n for n in config["network"]["nodes"] if n["id"] == "tablet")
        pending = status("tablet")
        assert node["public_key"] == pending["public_key"]
        assert node["auth_key"] == pending["pq_public_key"]
        assert node["groups"] == ["users"] and node["ip"] == "10.250.0.6"
        assert node["endpoint"] == "192.0.2.6:51106"
        cli("renew", "--state", "renew", "--manifest", "manifest2.json",
            "--out", "snapshot2.json", "--ttl", "3600")
        cli(*publish)
        denied(lab, port, "tablet")
        assert output(*check)["status"] == "pending"
        # Even an out-of-band copy of the authentic snapshot cannot skip
        # the application state or expose a local authorization digest.
        for operation in ("accept", "review"):
            cli(operation, "--state", "tablet", "--snapshot", "snapshot2.json", reject=True)
        assert status("tablet")["generation"] is None
        print("PASS   owner fingerprint, review digest and separate certificate approval required")

        for field in ("manifest_hash", "signature", "pq_signature"):
            forged = json.loads((lab / "grant.json").read_bytes())
            forged[field] = "0" * len(forged[field])
            (lab / "invalid-grant.json").write_text(json.dumps(forged))
            cli(*publish, "--enrollment", "invalid-grant.json", reject=True)
        cli(*publish, "--enrollment", "grant.json")
        snapshot = ["--snapshot", "tablet-snapshot.json"]
        assert output(*check, *snapshot)["status"] == "approved"
        assert json.loads((lab / "tablet-snapshot.json").read_bytes()) == json.loads(
            (lab / "snapshot2.json").read_bytes())
        denied(lab, port, "other")
        local = ["--state", "tablet", *snapshot]
        cli("accept", *local, reject=True)
        assert not status("tablet")["local_policy_accepted"]
        report = output("review", *local)
        assert report["approval_required"]
        cli("approve", *local, "--digest", "0" * 64, reject=True)
        cli("approve", *local, "--digest", report["digest"])
        cli("sync", *applicant, "--snapshot", "synced.json", "--once")
        final = status("tablet")
        assert final["generation"] == 2 and final["local_policy_accepted"]
        assert final["path_policy"] == "direct-only" and final["checkpoint_member"]
        print("PASS   signed generation 2 activated only after local review, mTLS sync succeeds")

        # Rejection spends the invitation. Only a new invitation and a new
        # application may reuse this otherwise unregistered certificate.
        issue = ["invite", "--state", "owner", "--origin", origin, "--node", "reader"]
        other = ["--config", "other.json"]
        for attempt in ("first", "second"):
            file = f"{attempt}.invite.json"
            pin = output(*issue, "--out", file)["owner_fingerprint"]
            private = (lab / file).read_text()
            token = json.loads(private)["token"]
            args = ["join", "--state", attempt, *other, "--invite-file", "-", "--owner-fingerprint", pin]
            result = cli(*args, stdin=private)
            assert token not in result.stdout + result.stderr
            assert token not in (lab / attempt / "state.json").read_text()
            request = json.loads(result.stdout)["request_id"]
            query = ["join-status", "--state", attempt, *other]
            assert output(*query)["status"] == "pending"
            cli("join-reject", "--config", "publisher.json", "--request-id", request)
            assert output(*query)["status"] == "rejected"
            replay = cli(*args, stdin=private, reject=True)
            assert "HTTP 409" in replay.stderr and token not in replay.stdout + replay.stderr
            denied(lab, port, "other")
        print("PASS   private stdin, rejection, spent invitation and fresh reapplication")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nagiori", type=Path, nargs="?", default=Path("target/debug/nagiori"))
    binary = parser.parse_args().nagiori.resolve(strict=True)
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as root:
        lab = Path(root) / "lab"
        subprocess.run([binary, "demo", "--dir", lab, "--pq", "auto", "--underlay", "192.0.2.0",
                        "--path-policy", "direct-only"], check=True, timeout=20)
        exercise(binary, lab)
