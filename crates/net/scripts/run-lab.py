"""Linux lab launcher for a disposable network namespace. Run with python3 -I."""
import argparse
import ctypes
import fcntl
import ipaddress
import json
import os
import pwd
import re
import resource
import struct
import subprocess
import sys

IP = "/usr/sbin/ip"
TUNSETIFF = 0x400454CA  # Linux x86-64 / AArch64
IFF_TUN, IFF_NO_PI, IFF_TUN_EXCL = 0x0001, 0x1000, 0x8000
PR_SET_NO_NEW_PRIVS = 38


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def ip(*args):
    return subprocess.run(
        [IP, *args], env={}, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, check=True, timeout=5,
    ).stdout


def read_ip(*args):
    return json.loads(ip("-j", *args))


def validate(args):
    require(re.fullmatch("[A-Za-z][A-Za-z0-9_-]{0,14}", args.interface),
            "invalid interface name")
    require(576 <= args.mtu <= 9000, "MTU must be between 576 and 9000")
    require(1 <= len(args.peer) <= 255 and len(args.endpoint) <= 256,
            "invalid peer or endpoint count")
    if args.relay:
        require(len(args.endpoint) == 1 and args.mtu <= 1280 and len(args.peer) <= 15,
                "relay requires one endpoint, mtu <= 1280 and at most 15 peers")
    ips = {args.address, *args.peer}
    require(len(ips) == 1 + len(args.peer), "duplicate address")
    for addr in ips:
        require(not (addr.is_loopback or addr.is_link_local or addr.is_multicast
                     or addr.is_reserved or addr.packed[0] == 0),
                f"invalid virtual IP {addr}")
    require(ips.isdisjoint(args.endpoint), "outer endpoint in virtual IPs")
    return ips


def preflight(args, ips):
    require(read_ip("-4", "rule", "show") == [
        {"priority": 0, "src": "all", "table": "local"},
        {"priority": 32766, "src": "all", "table": "main"},
        {"priority": 32767, "src": "all", "table": "default"},
    ], "unsupported policy routing")
    links = read_ip("-d", "address", "show")
    limits = {link["ifname"]: link["mtu"] for link in links}
    require(args.interface not in limits, "interface already exists")
    for link in links:
        info = link.get("linkinfo", {})
        require("vrf" not in (info.get("info_kind"), info.get("info_slave_kind")),
                "unsupported VRF")
        for a in link["addr_info"]:
            if a["family"] == "inet":
                network = ipaddress.IPv4Network((a["local"], a["prefixlen"]), strict=False)
                require(not any(addr in network for addr in ips), f"conflict with {network}")
    for route in read_ip("-4", "route", "show", "table", "all"):
        if "gateway" in route:
            require(ipaddress.IPv4Address(route["gateway"]) not in ips,
                    "gateway conflict")
        if route["dst"] not in ("default", "0.0.0.0/0"):
            network = ipaddress.IPv4Network(route["dst"])
            require(not any(addr in network for addr in ips), f"route conflict with {network}")
    for endpoint in set(args.endpoint):
        path, = read_ip("-4", "route", "get", str(endpoint))
        limit = min([limits[path["dev"]], path.get("mtu", 65536)]
                    + [m["mtu"] for m in path.get("metrics", []) if "mtu" in m])
        extra = 93 if args.relay else 0
        require(((args.mtu + 15) // 16) * 16 + 60 + extra <= limit, "MTU too large")


def drop_privileges(user):
    # PR_SET_NO_NEW_PRIVS also prevents a later exec from gaining privileges.
    prctl = ctypes.CDLL(None, use_errno=True).prctl
    require(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0, "prctl failed")
    os.setgroups([])
    os.setresgid(user.pw_gid, user.pw_gid, user.pw_gid)
    os.setresuid(user.pw_uid, user.pw_uid, user.pw_uid)
    with open("/proc/self/status", encoding="ascii") as status:
        for line in status:
            if line.startswith(("CapEff:", "CapPrm:", "CapInh:", "CapAmb:")):
                require(int(line.split()[1], 16) == 0, "unexpected retained capabilities")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--user", required=True)
    parser.add_argument("--interface", default="mesh0")
    parser.add_argument("--address", type=ipaddress.IPv4Address, required=True)
    parser.add_argument("--peer", action="append", type=ipaddress.IPv4Address, required=True)
    parser.add_argument("--endpoint", action="append", type=ipaddress.IPv4Address, default=[])
    parser.add_argument("--mtu", type=int, default=1380)
    parser.add_argument("--relay", action="store_true", help="preflight the signed relay IP and envelope")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    ips = validate(args)
    require(len(args.command) >= 3 and args.command[0] == "--"
            and os.path.isabs(args.command[1]) and args.command[2] == "up",
            "expected -- /absolute/path/to/nagiori up ...")
    require(sys.flags.isolated and os.geteuid() == 0, "use python3 -I as root in an isolated lab")
    require(not os.path.samefile("/proc/self/ns/net", "/proc/1/ns/net"),
            "refusing the network namespace used by PID 1")
    user = pwd.getpwnam(args.user)
    require(user.pw_uid > 0 and user.pw_gid > 0, "non-root user and group required")
    require(os.uname().machine in ("x86_64", "aarch64"), "unsupported Linux architecture")
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.chdir("/")
    preflight(args, ips)

    # No TUNSETPERSIST. On any error, closing the final fd removes the link
    # and its link-bound routes without relying on cleanup by interface name.
    fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        name = args.interface
        flags = IFF_TUN | IFF_NO_PI | IFF_TUN_EXCL
        fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH22x", name.encode("ascii"), flags))
        ip("-4", "addr", "add", f"{args.address}/32", "dev", name)
        ip("link", "set", "dev", name, "mtu", str(args.mtu), "addrgenmode", "none", "up")
        for peer in args.peer:
            ip("-4", "route", "add", f"{peer}/32", "dev", name, "src", str(args.address))
        drop_privileges(user)
        os.dup2(fd, 0)
        os.dup2(fd, 1)
    finally:
        if fd > 1:
            os.close(fd)
    os.closerange(3, os.sysconf("SC_OPEN_MAX"))
    os.execve(args.command[1], args.command[1:], {
        "PATH": "/usr/bin:/bin", "HOME": user.pw_dir, "LANG": "C.UTF-8",
    })


if __name__ == "__main__":
    main()
