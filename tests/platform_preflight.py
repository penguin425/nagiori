"""Check all three native demo plans and the host before and after. No tunnel."""
from importlib.util import module_from_spec, spec_from_file_location
from ipaddress import IPv4Interface
from pathlib import Path
import subprocess
import sys
import tempfile

# Load the same observer under python -I without adding the checkout to sys.path.
spec = spec_from_file_location("platform_check", Path(__file__).resolve().parents[1] / "scripts/platform_check.py")
observer = module_from_spec(spec)
spec.loader.exec_module(observer)

DEMO = {"admin": 2, "laptop": 3, "server": 5}


def expected_plans():
    name = "utunN" if sys.platform == "darwin" else "mesh0"
    nodes = {node: IPv4Interface(f"10.250.0.{host}/32") for node, host in DEMO.items()}
    routes = frozenset(address.network for address in nodes.values())
    return {node: observer.Plan(name, address, routes - {address.network}, 1380)
            for node, address in nodes.items()}


def observe(binary, checks, details):
    plans = expected_plans()
    # Each plan covers the same interface and the same three addresses.
    overlay = plans["admin"]
    details["stage"] = "before"
    before = observer.capture()
    checks["baseline_clear"] = observer.clear(overlay, before, overlay.name)
    if not checks["baseline_clear"]:
        return "fail"

    try:
        details["stage"] = "demo"
        with tempfile.TemporaryDirectory(prefix="nagiori-platform-") as root:
            lab = Path(root) / "demo"

            def run(*args):
                # Windows creates and verifies the private ACLs via multiple
                # PowerShell invocations while provisioning the demo roles.
                timeout = 300 if sys.platform == "win32" and args[0] == "demo" else 120
                return subprocess.run([binary, *args], cwd=root, stdin=subprocess.DEVNULL,
                                      capture_output=True, check=True, timeout=timeout).stdout

            run("demo", "--pq", "auto", "--dir", lab)
            for index, (node, expected) in enumerate(plans.items(), 1):
                details["stage"] = f"dry_run_{index}"
                raw = run("up", "--dry-run", "--state", lab / node, "--snapshot", lab / "snapshot.json")
                details["stage"] = f"plan_{index}"
                checks[f"plan_{index}"] = observer.parse_plan(raw, sys.platform) == expected
            details["stage"] = "cleanup"
    finally:
        # Observe the host even if a command or plan validation failed.
        stage = details["stage"]
        details["stage"] = "after"
        after = observer.capture()
        checks["overlay_clear"] = observer.clear(overlay, after, overlay.name)
        checks["defaults_unchanged"] = observer.defaults(before) == observer.defaults(after)
        checks["links_unchanged"] = before.links == after.links
        checks["addresses_unchanged"] = before.addresses == after.addresses
        checks["routes_unchanged"] = before.routes == after.routes
        details["stage"] = stage
    del details["stage"]
    if not all(checks[key] for key in ("overlay_clear", "defaults_unchanged", "plan_1", "plan_2", "plan_3")):
        return "fail"
    return "ready" if all(checks.values()) else "inconclusive"


def main(argv):
    checks = {}
    details = {"stage": "binary"}
    try:
        observer.require(len(argv) == 1)
        binary = Path(argv[0]).resolve(strict=True)
        observer.require(binary.is_file())
        result = observe(binary, checks, details)
    except (OSError, ValueError, IndexError, KeyError, TypeError, RecursionError, AttributeError,
            OverflowError, KeyboardInterrupt, subprocess.SubprocessError) as exc:
        # Never print command lines, paths, captured streams, plans or exception messages.
        if isinstance(exc, subprocess.TimeoutExpired):
            details["reason"] = "timeout"
        elif isinstance(exc, subprocess.SubprocessError):
            details["reason"] = "command_failed"
        elif isinstance(exc, OSError):
            details["reason"] = "io_error"
        elif isinstance(exc, KeyboardInterrupt):
            details["reason"] = "interrupted"
        else:
            details["reason"] = "invalid_data"
        result = "inconclusive"
    return observer.emit("native_preflight", result, checks, **details)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
