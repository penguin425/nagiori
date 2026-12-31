"""T16. Verify optional, certificate-bound MFA for scoped management.

    python3 -B -u tests/management_mfa.py target/debug/nagiori

Uses organizations.py's local TLS lab, a disposable ES256 identity provider
fixture and the actual Worker. No external account or service is required.
"""
import argparse
import contextlib
import json
import os
from pathlib import Path
import subprocess

from management import api_client, console
from organizations import LAPTOP_SYNC, fingerprint, operator_args, operator_console, organization_lab


def exercise(binary):
    with contextlib.ExitStack() as stack:
        lab, _, _, cli = stack.enter_context(organization_lab(binary, mfa=True))
        tokens = {}
        for path in lab.glob("*.jwt"):
            assert path.is_file() and not path.is_symlink() and not path.stat().st_mode & 0o077
            tokens[path.stem] = path.read_bytes()
        assert len(tokens) == len(set(tokens.values())) == 8

        def check_private(data):
            assert all(token not in data for token in tokens.values())
            assert b"PRIVATE KEY" not in data

        def expect_rejected(*args):
            result = subprocess.run([binary, *args], cwd=lab, capture_output=True, timeout=20)
            check_private(result.stdout + result.stderr)
            assert result.returncode == 1, (args[0], result.returncode)

        def replace(name, source):
            # Atomic file rotation mirrors the independent token provider.
            temporary = lab / f"{name}.new"
            temporary.write_bytes(tokens[source])
            temporary.replace(lab / f"{name}.jwt")

        def session(name, process):
            url = stack.enter_context(process)
            check_private(url.encode())
            request = api_client(name, url)

            def checked(*args, **kwargs):
                response = request(*args, **kwargs)
                check_private(json.dumps(response).encode())
                return response

            return checked

        publish = ("publish", "--state", "renew", "--config", "publisher.json")
        (lab / "admin.jwt").rename(lab / "admin.saved")
        expect_rejected(*operator_args("admin"))
        (lab / "admin.saved").rename(lab / "admin.jwt")
        # Missing configuration must also fail at the Worker with valid mTLS.
        config = json.loads((lab / "admin.json").read_bytes())
        del config["admin_token_file"]
        (lab / "unbound.json").write_text(json.dumps(config))
        expect_rejected(*operator_args("unbound"))
        replace("client", "viewer")
        expect_rejected(*publish)
        replace("client", "client-next")
        cli(*publish)
        print("PASS   missing file, absent token and wrong certificate binding rejected")

        admin = session("admin", operator_console(binary, lab, "admin"))
        operator = session("operator", operator_console(binary, lab, "operator"))
        viewer = session("viewer", operator_console(binary, lab, "viewer"))
        publisher = session("publisher", console(binary, lab, "renew", "--publisher-config",
                                                  "publisher.json", "--organization", "demo"))
        for api, role in ((admin, "administrator"), (operator, "operator"),
                          (viewer, "viewer"), (publisher, "publisher")):
            summary = api()
            assert summary["remote"]["current"] and summary["role"] == role
        target = fingerprint(lab, "spare")
        body = {"base": summary["digest"], "fingerprint": target, "previous": None,
                "role": "viewer", "confirm": target}
        viewer("role", body, expect=403)
        operator("role", body, expect=403)
        publisher("role", body, expect=403)
        replace("admin", "operator")
        admin(expect=403)
        admin("role", body, expect=403)
        assert not any(item["fingerprint"] == target for item in publisher()["admins"])
        replace("admin", "admin-next")
        admin("role", body)
        assert any(item["fingerprint"] == target for item in admin()["admins"])
        print("PASS   running console reloads rotated MFA and preserves role boundaries")

        replace("client", "admin")
        unavailable = publisher()
        assert unavailable["remote"] is None and not unavailable["admins"] and not unavailable["audit"]
        replace("client", "client")
        assert publisher()["remote"]["current"]
        assert "admin_token_file" not in json.loads((lab / "laptop.json").read_bytes())
        cli(*LAPTOP_SYNC)
        assert (lab / "synced.json").is_file()
        print("PASS   publisher refresh, private console responses and ordinary node sync")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nagiori", type=Path, nargs="?", default=Path("target/debug/nagiori"))
    os.umask(0o077)
    exercise(parser.parse_args().nagiori.resolve(strict=True))
