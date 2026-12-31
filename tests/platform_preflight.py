"""Manual CI dry run for a native nagiori binary. Never opens the tunnel."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def main(binary):
    observer = Path(__file__).resolve().parents[1] / "scripts" / "platform_check.py"
    with tempfile.TemporaryDirectory(prefix="nagiori-platform-") as root:
        lab = Path(root) / "demo"
        plan = Path(root) / "plan.json"
        # Neither the disposable state nor the raw plan belongs in Actions logs.
        def run(*command):
            return subprocess.run(command, cwd=root, stdin=subprocess.DEVNULL,
                                  capture_output=True, check=True, timeout=120).stdout

        run(binary, "demo", "--pq", "auto", "--dir", lab)
        raw = run(binary, "up", "--dry-run", "--state", lab / "admin", "--snapshot", lab / "snapshot.json")
        value = json.loads(raw)
        if (value["address"] != "10.250.0.2/32" or sorted(value["routes"]) != ["10.250.0.3/32", "10.250.0.5/32"]
                or value["ifname"] != ("utunN" if sys.platform == "darwin" else "mesh0")):
            raise ValueError("unexpected demo plan")
        plan.write_bytes(raw)
        report = json.loads(run(sys.executable, "-I", observer, "preflight", "--plan", plan))
        if (report["platform"] != sys.platform or report["result"] != "ready"
                or report["checks"] != {"baseline_clear": True}):
            raise ValueError("preflight did not establish a clean baseline")
        print(json.dumps(report))


if __name__ == "__main__":
    try:
        main(Path(sys.argv[1]).resolve(strict=True))
    except (OSError, ValueError, TypeError, IndexError, KeyError, subprocess.SubprocessError):
        sys.exit("Preflight failed. Check local tooling, route conflicts and the demo plan in a private lab.")
