"""Optional interop with a stock wireguard-go userspace peer in isolated namespaces."""
import argparse
import ctypes
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
from contextlib import ExitStack

from netns import SET_PRIV, setup, switch, tunnel, exchange, listen, stop


def private_runtime():
    # Stock Linux wireguard-go watches this exact path with inotify even
    # when its control socket is inherited. Never use the host /run.
    previous = os.stat("/proc/self/ns/mnt").st_ino
    os.unshare(os.CLONE_NEWNS)
    if os.stat("/proc/self/ns/mnt").st_ino == previous:
        raise RuntimeError("expected private mounts")
    # mount(8) drops a non-root user's capabilities, even when running
    # in that user's own namespace. Request only these two scoped mounts.
    mount = ctypes.CDLL(None, use_errno=True).mount
    mount.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
                      ctypes.c_ulong, ctypes.c_char_p]
    ms_private, ms_rec = 1 << 18, 1 << 14
    if mount(None, b"/", None, ms_private | ms_rec, None) != 0:
        raise OSError(ctypes.get_errno(), "cannot mark temporary namespace private")
    if mount(b"tmpfs", b"/run", b"tmpfs", 2 | 4 | 8, b"size=1M,mode=0700") != 0:
        raise OSError(ctypes.get_errno(), "cannot isolate wireguard-go socket")
    Path("/run/wireguard").mkdir(mode=0o700)


def wireguard_peer(stack, binary, lab):
    control = stack.enter_context(socket.socket(socket.AF_UNIX))
    path = "/run/wireguard/mesh0.sock"
    control.bind(path)
    control.listen(1)
    # Private throwaway test key. UAPI uses hexadecimal, not wg(8) base64.
    private = (lab / "admin" / "secret").read_bytes().hex()
    nodes = json.loads((lab / "network.json").read_bytes())["nodes"]
    server = next(n for n in nodes if n["id"] == "server")
    request = (
        "set=1\nprivate_key=" + private + "\nlisten_port=51101\n"
        "public_key=" + server["public_key"] + "\nendpoint=" + server["endpoint"]
        + "\nallowed_ip=" + server["ip"] + "/32\n\n"
    ).encode("ascii")
    with tunnel(2) as fd:
        env = dict(os.environ, WG_TUN_FD=str(fd), WG_UAPI_FD=str(control.fileno()),
                   WG_PROCESS_FOREGROUND="1")
        # Stock wireguard-go sets the inherited TUN's MTU itself. Only
        # this peer retains NET_ADMIN inside its disposable namespace.
        caps = ["setpriv", "--bounding-set=-all,+net_admin",
                "--inh-caps=-all,+net_admin", "--ambient-caps=-all,+net_admin",
                "--no-new-privs", "--pdeathsig", "SIGKILL", "--"]
        proc = subprocess.Popen([*caps, binary, "-f", "mesh0"], env=env,
                                pass_fds=(fd, control.fileno()))
        stack.callback(stop, proc)
    with socket.socket(socket.AF_UNIX) as cli:
        cli.settimeout(5)
        cli.connect(path)
        cli.sendall(request)
        reply = cli.makefile("rb").readline()
        if reply.strip() != b"errno=0":
            raise RuntimeError("wireguard-go rejected test configuration")
    return proc


def run(nagiori, wireguard):
    if os.geteuid() == 0:
        raise RuntimeError("run unshare as a normal user with --map-current-user")
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        private_runtime()
        ns = setup(stack)
        lab = Path(tmp) / "fixture"
        subprocess.run([*SET_PRIV, nagiori, "demo", "--dir", lab, "--underlay", "192.0.2.0"],
                       check=True, timeout=20)
        switch(ns["server"])
        with tunnel(5) as tun:
            server = subprocess.Popen([*SET_PRIV, nagiori, "up", "--state", lab / "server",
                                       "--snapshot", lab / "snapshot.json"], stdin=tun, stdout=tun)
            stack.callback(stop, server)
        switch(ns["admin"])
        admin = wireguard_peer(stack, wireguard, lab)
        engines = {"server": server, "admin": admin}
        ssh = listen(stack, ns, "server", 22)
        denied = listen(stack, ns, "server", 8443)
        exchange(ns, engines, "admin", ssh, True)
        exchange(ns, engines, "admin", denied, False)
        exchange(ns, engines, "admin", ssh, True)
        print("PASS   wireguard-go peer and nagiori inbound ACL")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wireguard", type=Path)
    parser.add_argument("nagiori", nargs="?", type=Path, default=Path("target/debug/nagiori"))
    args = parser.parse_args()
    run(args.nagiori.resolve(strict=True), args.wireguard.resolve(strict=True))
