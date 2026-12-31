"""Start an isolated control plane with disposable keys and real loopback mTLS."""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parents[1]
CONTROL = ROOT / "control"
TEAM = ("administrator", "operator", "viewer")
MEMBERS = ("admin", "laptop", "server")
CLIENTS = ("publisher", *TEAM, *MEMBERS, "tablet", "spare")
stopping = False


def interrupt(*_):
    # Make can forward a signal the terminal has already sent. Never raise
    # asynchronously between spawning a child and recording it, or in cleanup.
    global stopping
    stopping = True


def checkpoint():
    if stopping:
        raise KeyboardInterrupt


def progress(message):
    print(message, file=sys.stderr, flush=True)


def check_tools():
    if sys.version_info < (3, 11) or os.name != "posix":
        raise RuntimeError("Use Python 3.11+ on Linux or macOS.")
    for tool in ("node", "npm", "openssl"):
        if not shutil.which(tool):
            raise RuntimeError(f"Missing {tool}. See docs/development.md for prerequisites.")
    if int(subprocess.check_output(["node", "-p", "process.versions.node.split('.')[0]"])) < 24:
        raise RuntimeError("Install Node.js 24 or later.")
    if not subprocess.check_output(["openssl", "version"]).startswith(b"OpenSSL 3."):
        raise RuntimeError("Select the OpenSSL 3 CLI on PATH.")


def build_binary():
    configured = os.environ.get("NAGIORI_BIN")
    if configured:
        binary = Path(configured).expanduser().resolve()
    elif shutil.which("cargo"):
        progress("Building nagiori with the locked Rust dependencies...")
        subprocess.run(["cargo", "build", "--locked", "--bin", "nagiori", "--features",
                        "vendored-openssl", "--target-dir", ROOT / "target"], cwd=ROOT, check=True)
        binary = ROOT / "target/debug/nagiori"
    else:
        binary = ROOT / "target/debug/nagiori"
        if binary.is_file():
            progress("Cargo unavailable. Reusing target/debug/nagiori without rebuilding.")
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise RuntimeError("Install Rust and Cargo or set NAGIORI_BIN to a working nagiori executable.")
    return binary


def prepare_runtime(runtime):
    # Keep installs out of control/node_modules. Publish a complete cache atomically
    # so simultaneous labs never see one another's partial npm installations.
    identity = subprocess.check_output(
        ["node", "-p", "[process.platform,process.arch,process.versions.modules].join('-')"])
    digest = hashlib.sha256(identity)
    manifests = ("package.json", "package-lock.json")
    for filename in manifests:
        digest.update((CONTROL / filename).read_bytes())
    cache = ROOT / "target/nagiori-dev" / digest.hexdigest()
    if not cache.is_dir():
        progress("Installing the locked local Worker dependencies...")
        cache.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=cache.parent) as temp:
            for filename in manifests:
                shutil.copyfile(CONTROL / filename, Path(temp) / filename)
            subprocess.run(["npm", "ci", "--include=dev", "--ignore-scripts", "--prefer-offline",
                            "--no-audit", "--no-fund"], cwd=temp, check=True, stdout=sys.stderr)
            try:
                Path(temp).rename(cache)
            except OSError:
                if not cache.is_dir():
                    raise
    runtime.mkdir()
    (runtime / "node_modules").symlink_to(cache / "node_modules", target_is_directory=True)
    for filename in ("package.json", "schema.sql"):
        shutil.copyfile(CONTROL / filename, runtime / filename)
    for folder in ("src", "dev"):
        (runtime / folder).mkdir()
        for file in (CONTROL / folder).glob("*.js"):
            shutil.copyfile(file, runtime / folder / file.name)


def certificates(lab, cli):
    def openssl(*args):
        return subprocess.check_output(["openssl", *args], cwd=lab, stderr=subprocess.PIPE,
                                       text=True, timeout=20)

    ec = ("-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes")
    openssl("req", "-new", "-x509", *ec, "-days", "1", "-subj", "/CN=nagiori development CA",
            "-addext", "basicConstraints=critical,CA:true", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-addext", "subjectKeyIdentifier=hash", "-keyout", "ca.key", "-out", "ca.pem")
    ski = openssl("x509", "-in", "ca.pem", "-noout", "-ext", "subjectKeyIdentifier")
    ski = ski.splitlines()[-1].strip().replace(":", "").lower()
    if not re.fullmatch("[0-9a-f]{40}", ski):
        raise RuntimeError("Cannot read the development CA identifier.")
    (lab / "issuer-ski.txt").write_text(ski)
    openssl("req", "-new", *ec, "-subj", "/CN=localhost", "-keyout", "edge.key", "-out", "edge.csr")
    leaf = "basicConstraints=critical,CA:false\nkeyUsage=critical,digitalSignature\n"
    (lab / "edge.ext").write_text(leaf + "extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n")
    (lab / "client.ext").write_text(leaf + "extendedKeyUsage=clientAuth\n")
    for serial, name in enumerate(("edge", *CLIENTS), 1):
        if name != "edge":
            cli("join-csr", "--node", name, "--key", f"{name}.key", "--out", f"{name}.csr")
        openssl("x509", "-req", "-in", f"{name}.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                "-days", "1", "-set_serial", str(serial), "-out", f"{name}.pem",
                "-extfile", "edge.ext" if name == "edge" else "client.ext")
    (lab / "ca.key").unlink()


def seed(lab, cli, origin):
    for name in CLIENTS:
        config = {"origin": origin, "ca": "ca.pem", "cert": f"{name}.pem", "key": f"{name}.key"}
        if name in MEMBERS:
            config.update(report_status=True, notifications="websocket")
        (lab / f"{name}.json").write_text(json.dumps(config))
    cli("publish", "--state", "renew", "--config", "publisher.json")
    for node in MEMBERS:
        cli("sync", "--once", "--state", node, "--config", f"{node}.json",
            "--snapshot", f"{node}-current.json")
    invitation = json.loads(cli("invite", "--state", "owner", "--origin", origin,
                                "--node", "tablet", "--out", "tablet.invite", "--ttl", "600"))
    receipt = json.loads(cli("join", "--state", "tablet", "--config", "tablet.json",
                             "--invite-file", "tablet.invite", "--owner-fingerprint",
                             invitation["owner_fingerprint"]))
    return receipt["fingerprint"]


@contextlib.contextmanager
def services():
    processes = {}

    def launch(name, command, cwd, pattern, *, env=None, stop_on_eof=False):
        checkpoint()
        process = subprocess.Popen(command, cwd=cwd, env=env,
                                   stdin=subprocess.PIPE if stop_on_eof else subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, start_new_session=True)
        processes[name] = process
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            checkpoint()
            if select.select([process.stdout], [], [], 0.25)[0]:
                address = process.stdout.readline(512).decode("ascii").strip()
                if re.fullmatch(pattern, address):
                    return address
                break
        raise RuntimeError(f"{name} did not report a loopback address.")

    try:
        yield launch, processes
    finally:
        for process in reversed(processes.values()):
            if process.stdin is not None:
                # EOF lets Miniflare dispose its workerd child before Node exits.
                process.stdin.close()
            elif process.poll() is None:
                process.terminate()
        for process in processes.values():
            try:
                process.wait(timeout=6)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(process.pid, signal.SIGKILL)
                process.wait()
            process.stdout.close()


def run(binary, root):
    checkpoint()
    runtime = root / "runtime"
    prepare_runtime(runtime)
    checkpoint()
    progress("Creating the demo network, temporary CA and client certificates...")
    lab = root / "lab"

    def cli(*args):
        checkpoint()
        return subprocess.check_output([binary, *args], cwd=lab, timeout=45, stderr=subprocess.PIPE)

    subprocess.run([binary, "demo", "--dir", lab, "--pq", "auto", "--underlay", "192.0.2.0",
                    "--path-policy", "direct-only"], cwd=root, capture_output=True, check=True, timeout=45)
    certificates(lab, cli)
    owner = json.loads(cli("status", "--state", "owner"))
    public = {k: owner[k] for k in ("public_key", "pq_public_key")}
    (lab / "owner-public.json").write_text(json.dumps(public))
    pin = subprocess.check_output(["node", CONTROL / "tools/owner-pin.js", "owner-public.json"], cwd=lab)
    (lab / "owner-pin.txt").write_bytes(pin)
    progress("Starting local Workers, D1 and Durable Objects...")
    with services() as (launch, processes):
        env = {"PATH": os.environ["PATH"], "HOME": str(root), "TMPDIR": str(root),
               "XDG_CONFIG_HOME": str(root), "WRANGLER_SEND_METRICS": "false"}
        origin = launch("Miniflare", ["node", "dev/server.js", lab], runtime,
                        r"https://127\.0\.0\.1:[0-9]+", env=env, stop_on_eof=True)
        progress("Publishing generation 1, syncing devices and submitting the tablet application...")
        fingerprint = seed(lab, cli, origin)
        roles = {name: ["--operator-config", f"{name}.json", "--organization", "demo", "--network",
                        "lab", "--owner-keys", "owner-public.json"] for name in TEAM}
        roles["owner"] = ["--state", "owner", "--owner-origin", origin, "--outbox", "outbox"]
        roles["publisher"] = ["--state", "renew", "--publisher-config", "publisher.json",
                              "--organization", "demo"]
        urls = {name: launch(name, [binary, "console", *args], lab,
                             r"http://127\.0\.0\.1:[0-9]+/#[0-9a-f]{64}") for name, args in roles.items()}
        checkpoint()
        print(f"Binary: {binary}\nLab: {lab}\nControl API: {origin}")
        print(f"Tablet fingerprint: {fingerprint}")
        print("Open Administrator first. Keep these private session URLs on this device.")
        for role, url in urls.items():
            print(f"{role.title()}: {url}")
        print("Press Ctrl+C to stop and delete the lab. Console sessions last 30 minutes.")
        print("nagiori dev ready", flush=True)
        while True:
            checkpoint()
            for name, process in processes.items():
                if process.poll() is not None:
                    raise RuntimeError(f"{name} exited unexpectedly.")
            time.sleep(0.5)


if __name__ == "__main__":
    os.umask(0o077)
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, interrupt)
    try:
        check_tools()
        executable = build_binary()
        with tempfile.TemporaryDirectory(prefix="nagiori-dev-") as directory:
            run(executable, Path(directory).resolve())
    except KeyboardInterrupt:
        progress("nagiori dev stopped.")
    except subprocess.SubprocessError as error:
        if stopping:
            sys.exit(0)
        # Exceptions can include invitation arguments. Log only the failed step.
        command = error.cmd
        label = Path(command[0]).name + " " + command[1]
        sys.exit(f"nagiori dev failed during {label}. Check docs/development.md.")
    except (OSError, RuntimeError) as error:
        sys.exit(f"nagiori dev failed. {error}")
