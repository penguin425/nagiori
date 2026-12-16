#!/usr/bin/env python3
"""Check how both endpoints handle a signed access grant without starting a VPN."""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile


NODES = ("admin", "laptop", "server")
ENDS = ("laptop", "server")


def check(condition, message):
    # Keep checks enabled even when Python runs with -O.
    if not condition:
        raise RuntimeError(message)


def demo(nagiori, root):
    def run(command, *args, refusal=None):
        result = subprocess.run(
            [nagiori, command, *args], cwd=root, capture_output=True,
            text=True, encoding="utf-8", timeout=30, check=False,
        )
        if refusal:
            check(result.returncode == 1 and refusal in result.stderr,
                  f"nagiori {command} did not report the expected reason for denial.")
        else:
            check(result.returncode == 0,
                  f"nagiori {command} failed. Check that the executable supports v3.")
        return result.stdout

    def status(node):
        return json.loads(run("status", "--state", f"lab/{node}"))

    def verify(node, generation, approved):
        saved = status(node)
        check(saved["pq"] == "auto" and saved["generation"] == generation
              and saved["checkpoint_member"] is True
              and saved["local_policy_accepted"] is approved,
              f"Unexpected generation or approval state on {node}.")

    def issue(generation, config, grant):
        change = {
            "src": "laptop", "dst": "server", "protocol": "tcp",
            "port_start": 22, "port_end": 22, "granted": grant,
        }
        draft = json.loads(run("review", "--state", "lab/owner", "--config", config))
        check(draft["changes"] == [change], "Unexpected access changes in the owner review.")
        manifest = f"manifest-{generation}.json"
        snapshot = f"snapshot-{generation}.json"
        renew = status("renew")
        run("sign", "--state", "lab/owner", "--config", config,
            "--generation", str(generation), "--renew-key", renew["public_key"],
            "--renew-pq-key", renew["pq_public_key"], "--out", manifest)
        run("renew", "--state", "lab/renew", "--manifest", manifest, "--out", snapshot)
        reviews = {}
        for node in NODES:
            report = json.loads(run("review", "--state", f"lab/{node}", "--snapshot", snapshot))
            check(report["node"] == node and report["generation"] == generation
                  and report["initial"] is False
                  and report["changes"] == ([change] if node in ENDS else [])
                  and report["approval_required"] is (grant and node in ENDS),
                  f"Unexpected access changes on {node}.")
            reviews[node] = report["digest"]
        return snapshot, reviews

    def accept(node, snapshot, refusal=None):
        run("accept", "--state", f"lab/{node}", "--snapshot", snapshot, refusal=refusal)

    print("Local approval demo  |  v3  |  offline")
    print("This demo simulates three nodes in a temporary directory without starting a VPN or sending traffic.")
    run("demo", "--pq", "auto", "--dir", "lab")
    for node in NODES:
        verify(node, 1, True)
    original = "lab/network.json"
    for node, refusal in (("admin", None), ("laptop", "deny")):
        run("eval", "--config", original, "--from", node, "--to", "server",
            "--port", "22", refusal=refusal)
    print("\n1. All three nodes accepted generation 1 as their baseline.")
    print("   The policy allows admin to reach server over SSH (TCP 22) and denies laptop the same access.")

    proposed = json.loads((root / original).read_text(encoding="utf-8"))
    laptop = next(n for n in proposed["nodes"] if n["id"] == "laptop")
    laptop["groups"].append("trusted")
    (root / "expanded.json").write_text(json.dumps(proposed), encoding="utf-8")
    expanded, digests = issue(2, "expanded.json", True)
    print("\n2. The owner added laptop to the trusted group and signed generation 2.")
    print("   The renewal authority issued a lease. The review showed one new permission.")
    print("   Allow  laptop -> server  TCP 22 (SSH)")

    accept("admin", expanded)
    verify("admin", 2, True)
    for node in ENDS:
        accept(node, expanded, "new access requires local review")
        verify(node, 2, False)
        accept(node, "lab/snapshot.json", "generation rollback")
        verify(node, 2, False)
    print("\n3. Both endpoints rejected the new permission pending local approval.")
    print("   Generation 2 as reported by nagiori status")
    print("   admin    Applied with no change in access")
    print("   laptop   Awaiting approval at the source")
    print("   server   Awaiting approval at the destination")
    print("   Both endpoints recorded generation 2 and refused a rollback to generation 1.")

    print("\n4. The demo now simulates an administrator reviewing the change on each endpoint.")
    for node in ENDS:
        digest = digests[node]
        print(f"   {node} approves its own review with nagiori approve (digest prefix {digest[:12]}).")
        run("approve", "--state", f"lab/{node}", "--snapshot", expanded, "--digest", digest)
        verify(node, 2, True)
        if node == "laptop":
            run("approve", "--state", "lab/server", "--snapshot", expanded,
                "--digest", digest, refusal="review digest mismatch")
            verify("server", 2, False)
            print("   server rejected the digest from laptop and still requires its own approval.")
    print("   Both endpoints have now approved the change in generation 2.")

    restricted, _ = issue(3, original, False)
    for node in NODES:
        accept(node, restricted)
        verify(node, 3, True)
    for node in ENDS:
        accept(node, expanded, "generation rollback")
        verify(node, 3, True)
    print("\n5. Generation 3 revoked SSH access from laptop to server.")
    print("   All nodes applied the restriction without further approval. Both endpoints refused generation 2.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nagiori", nargs="?", type=Path,
                        default=Path(__file__).resolve().parents[1] / "bin" / "nagiori",
                        help="Path to the nagiori executable (defaults to bin/nagiori)")
    binary = parser.parse_args().nagiori.resolve()
    try:
        with tempfile.TemporaryDirectory(prefix="nagiori-approval-") as folder:
            demo(binary, Path(folder))
    except subprocess.TimeoutExpired:
        raise SystemExit("Stopped because nagiori did not finish within 30 seconds.") from None
    except RuntimeError as exc:
        raise SystemExit(str(exc)) from None
    except (OSError, ValueError, KeyError, StopIteration, TypeError):
        raise SystemExit("Demo failed. Check the path to the executable and its v3 support.") from None
    print("\nChecks passed. The temporary directory, keys and configuration have been removed.")


if __name__ == "__main__":
    main()
