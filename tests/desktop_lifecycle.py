"""Exercise a real tunnel in a trusted, disposable desktop VM. Never run on a workstation."""
import ctypes
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time


spec = spec_from_file_location("platform_preflight", Path(__file__).with_name("platform_preflight.py"))
native = module_from_spec(spec)
spec.loader.exec_module(native)
observer = native.observer
ENDPOINTS = {"admin": "127.0.0.1:51101", "laptop": "127.0.0.1:51102", "server": "127.0.0.1:51103"}
WARNINGS = (b"skipping changed or unavailable route", b"could not remove route",
            b"Wintun route cleanup failed")


def privileges():
    if sys.platform == "darwin":
        return os.geteuid() == 0
    if sys.platform == "win32":
        # CTRL_BREAK_EVENT must target the child's own process group on a shared
        # console. A noninteractive service runner may not have a console yet.
        kernel = ctypes.windll.kernel32
        pids = (ctypes.c_ulong * 1)()
        return bool(ctypes.windll.shell32.IsUserAnAdmin() and
                    (kernel.GetConsoleProcessList(pids, 1) or kernel.AllocConsole()))
    return False


def demo_commands(binary, root, checks, details):
    lab = root / "demo"

    def run(*args):
        return subprocess.run([binary, *args], cwd=root, stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=300, check=True).stdout

    details["stage"] = "demo"
    run("demo", "--pq", "auto", "--dir", lab)
    network = json.loads((lab / "network.json").read_bytes(), object_pairs_hook=observer.unique)
    actual = [(node["id"], node["endpoint"]) for node in network["nodes"]]
    checks["loopback"] = sorted(actual) == sorted(ENDPOINTS.items())
    if not checks["loopback"]:
        return None
    args = ["up", "--state", lab / "admin", "--snapshot", lab / "snapshot.json",
            "--listen", ENDPOINTS["admin"]]
    details["stage"] = "plan"
    plan = observer.parse_plan(run(*args, "--dry-run"), sys.platform)
    checks["plan"] = plan == native.expected_plans()["admin"]
    return (plan, [binary, *args]) if checks["plan"] else None


def diagnostics(log):
    # Only a fixed vocabulary can leave this VM. Never forward native errors.
    with log.open("rb") as stream:
        data = stream.read(65537)
    observer.require(len(data) <= 65536)
    return data


def started(child, log):
    deadline = time.monotonic() + 120
    while child.poll() is None and time.monotonic() < deadline:
        if b"nagiori up:" in diagnostics(log):
            # The signal handler is installed just after the startup message.
            time.sleep(1)
            return child.poll() is None
        time.sleep(0.25)
    return False


def stop(child, forced):
    if child.poll() is not None:
        return False
    if forced:
        child.kill()
        expected = 1 if sys.platform == "win32" else -signal.SIGKILL
    else:
        child.send_signal(signal.CTRL_BREAK_EVENT if sys.platform == "win32" else signal.SIGTERM)
        expected = 0
    return child.wait(timeout=60) == expected


def observe_restore(plan, device, before, checks):
    # Device removal can be asynchronous, especially during Windows PnP cleanup.
    deadline = time.monotonic() + 45
    while True:
        after = observer.capture()
        result = observer.restored_checks(plan, device, before, after, checks)
        if after == before or time.monotonic() >= deadline or not checks["defaults_after"]:
            return result
        time.sleep(1)


def exercise(binary, root, forced, checks, details):
    demo = demo_commands(binary, root, checks, details)
    if demo is None:
        return "fail"
    plan, command = demo
    details["stage"] = "baseline"
    before = observer.capture()
    checks["baseline_clear"] = observer.clear(plan, before, plan.name)
    if not checks["baseline_clear"]:
        return "fail"

    details["stage"] = "start"
    log = root / "engine.log"
    flags = subprocess.CREATE_NEW_PROCESS_GROUP if sys.platform == "win32" else 0
    with log.open("xb") as errors:
        child = subprocess.Popen(command, cwd=root, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                 stderr=errors, creationflags=flags)
    device = plan.name
    try:
        checks["running"] = started(child, log)
        if checks["running"]:
            details["stage"] = "active"
            device = observer.active_checks(plan, before, observer.capture(), checks)
            details["stage"] = "shutdown"
            checks["expected_exit"] = stop(child, forced)
    finally:
        # A timeout or observer failure must never leave the child behind.
        if child.poll() is None:
            child.kill()
            child.wait(timeout=20)
        data = diagnostics(log)
        checks["no_cleanup_warning"] = not any(marker in data for marker in WARNINGS)
        if not checks.get("running"):
            for marker, reason in [(b"unexpected Wintun GUID", "adapter_identity"),
                                   (b"NetTCPIP:", "windows_configuration"),
                                   (b"create signed Wintun", "wintun_open"),
                                   (b"create macOS utun", "utun_open"),
                                   (b"utun configuration mismatch", "utun_configuration"),
                                   (b"route selection mismatch", "route_selection"),
                                   (b"bind ", "listener")]:
                if marker in data:
                    details["reason"] = reason
                    break
        stage = details["stage"]
        details["stage"] = "restore"
        result = observe_restore(plan, device, before, checks)
        if not checks.get("expected_exit") or not checks["no_cleanup_warning"]:
            details["stage"] = stage
    return result


def main(argv):
    checks, details = {}, {"stage": "prerequisites"}
    try:
        observer.require(len(argv) == 3 and argv[0] == "--disposable-vm" and argv[1] in ("normal", "forced"))
        details["mode"] = argv[1]
        binary = Path(argv[2]).resolve(strict=True)
        observer.require(binary.is_file() and privileges())
        with tempfile.TemporaryDirectory(prefix="nagiori-tunnel-") as tmp:
            result = exercise(binary, Path(tmp), argv[1] == "forced", checks, details)
        if result == "pass":
            del details["stage"]
    except (OSError, ValueError, TypeError, KeyError, IndexError, OverflowError, AttributeError,
            RecursionError, KeyboardInterrupt, subprocess.SubprocessError) as exc:
        details["reason"] = "timeout" if isinstance(exc, subprocess.TimeoutExpired) else "unavailable"
        result = "fail" if any(not ok for ok in checks.values()) else "inconclusive"
    return observer.emit("desktop_lifecycle", result, checks, **details)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
