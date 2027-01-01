#!/usr/bin/env python3
"""Run the Linux T14 and T15 labs and emit only a redacted JSON summary."""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
ISOLATE = ("unshare", "--user", "--map-current-user", "--keep-caps", "--net", "--")


def check_namespace(loss, double_nat):
    """Probe kernel features inside a disposable namespace before starting either lab."""
    from nat import carrier_namespace, firewall
    from netns import SET_PRIV, ip, private_net, switch, tunnel

    with ExitStack() as stack:
        # private_net also checks the new namespace inode and its loopback-only link set.
        switch(private_net(stack))
        ip("link", "add", "br0", "type", "bridge")
        ip("link", "add", "eth0", "type", "veth", "peer", "name", "uplink")
        firewall("-t", "nat", "-A", "POSTROUTING", "-p", "udp", "-j", "SNAT",
                 "--to-source", "198.51.100.3:54102")
        limit = ("-m", "limit", "--limit", "1/hour") if loss else ()
        firewall("-A", "OUTPUT", "-p", "udp", "-m", "length", "--length", "164",
                 "-m", "u32", "--u32", "28=0x4e475031", *limit, "-j", "RETURN")
        with tunnel(3):
            subprocess.run([*SET_PRIV, sys.executable, "-B", "-c", "pass"], check=True, timeout=5)
        if double_nat:
            carrier_namespace(stack)


def isolated(command, timeout):
    # Never forward child output, including demo paths and observer keys on failures.
    # Nested temporary directories also disappear if a lab exceeds its deadline.
    with tempfile.TemporaryDirectory() as temp:
        env = dict(os.environ, LC_ALL="C", TMPDIR=temp, XTABLES_LOCKFILE=f"{temp}/xtables.lock")
        return subprocess.run(
            [*ISOLATE, sys.executable, "-B", *command], cwd=HERE, env=env, timeout=timeout,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        ).returncode == 0


def prerequisites(binary):
    if sys.platform != "linux" or sys.version_info < (3, 12):
        return "linux_python_312_required"
    if os.getuid() == 0 or os.geteuid() == 0:
        return "ordinary_user_required"
    if not binary.is_file() or not os.access(binary, os.X_OK):
        return "binary_unavailable"
    for tool in ("unshare", "ip", "iptables", "setpriv"):
        if not shutil.which(tool):
            return f"{tool}_unavailable"
    if not os.access("/dev/net/tun", os.R_OK | os.W_OK):
        return "tun_unavailable"
    return None


class Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse diagnostics include raw command arguments.
        raise ValueError("invalid arguments")


def main(argv=None):
    parser = Parser(add_help=False, allow_abbrev=False)
    parser.add_argument("nagiori", type=Path)
    parser.add_argument("--loss", action="store_true")
    parser.add_argument("--negative", action="store_true")
    parser.add_argument("--double-nat", action="store_true")
    checks = {"T14": "not_run", "T15": "not_run"}
    record = {"scope": "linux_isolated_snat", "checks": checks}

    def finish(code, issue=None):
        record["result"] = ("pass", "fail", "unavailable")[code]
        if issue:
            record["reason"] = issue
        print(json.dumps(record, sort_keys=True))
        return code

    try:
        args = parser.parse_args(argv)
    except ValueError:
        return finish(2, "invalid_arguments")
    record.update(loss=args.loss, negative=args.negative, double_nat=args.double_nat)
    try:
        binary = args.nagiori.resolve()
        problem = prerequisites(binary)
        if problem:
            return finish(2, problem)
        probe = f"from nat_acceptance import check_namespace; check_namespace({args.loss}, {args.double_nat})"
        if not isolated(["-c", probe], 30):
            return finish(2, "namespace_preflight")
    except (OSError, RuntimeError, subprocess.SubprocessError):
        return finish(2, "namespace_preflight")

    flags = [flag for flag, enabled in (("--loss", args.loss), ("--negative", args.negative)) if enabled]
    topology = ["--double-nat"] if args.double_nat else []
    for name, command in (("T14", ["traversal.py", binary, *topology]),
                          ("T15", ["direct.py", binary, *flags, *topology])):
        try:
            passed = isolated(command, 180)
        except (OSError, subprocess.SubprocessError):
            passed = False
        checks[name] = "pass" if passed else "fail"
    return finish(0 if all(check == "pass" for check in checks.values()) else 1)


if __name__ == "__main__":
    raise SystemExit(main())
