"""Convert one node's path-stats log, including optional --adaptive-fec data.

    python3 scripts/path_metrics.py < node.log
    python3 scripts/path_metrics.py --check-sizes sender.log receiver.log

For --check-sizes, bracket the same isolated traffic burst on both nodes.
Logs must be from one stable path and generation. Results are diagnostic only.

Peer labels are signed node IDs. Treat the resulting text as local operational
data. Only fields on the explicit metric list below may leave the parser.
"""

from itertools import chain
import json
import math
import re
import sys


PREFIX = b"path-stats "
MAX_LINE = 65536
MAX_PEERS = 15  # A relay network has at most 16 nodes including this node.
PATH_KEYS = {"direct": "direct", "relay": "relay", "peer-relay": "peer_relay"}
PATH_POLICIES = ("direct-only", "relay-allowed", "relay-only", "adaptive")
OUTER_BYTES = ("0-512", "513-1200", "1201-1400", "1401+")


def unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError
    return obj


def integer(value, lower=0, upper=2**64 - 1):
    if type(value) is not int or not lower <= value <= upper:
        raise ValueError
    return value


def number(value, upper=2**64):
    if type(value) not in (int, float) or not 0 <= value <= upper or not math.isfinite(value):
        raise ValueError
    return value


def node_id(name):
    # Match crates/policy's valid_name. No label escaping is needed for this alphabet.
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}", name):
        raise ValueError
    return name


def probe_samples(probes, labels, *, available, timed):
    """Use only end-to-end replies for timing, including on idle paths."""
    for field in ("sent_total", "reply_total", "timeout_total", "cancelled_total"):
        yield "path_probe_" + field, labels, integer(probes[field])
    if probes.get("response_ratio") is not None:
        ratio = number(probes["response_ratio"], 1)
        if available:
            yield "path_probe_response_ratio", labels, ratio
    for field in ("rtt_ms", "jitter_ms"):
        if probes[field] is not None:
            value = number(probes[field])
            if timed:
                yield "path_" + field, labels, value


def mtu_samples(row, path, labels):
    """Publish only fresh, acknowledged per-direction MSP1 size bounds."""
    discovery = row.get("mtu_discovery")
    if discovery is None:
        return
    probe = discovery[path]
    for field in ("sent_total", "ack_total", "timeout_total", "send_errors_total", "mtu_errors_total"):
        yield "path_mtu_probe_" + field, labels, integer(probe[field])
    outer, inner = probe["confirmed_outer_bytes"], probe["confirmed_inner_bytes"]
    if outer is None and inner is None:
        return
    # IPv4 + UDP + MSP1 + WireGuard, then 16-byte alignment of the inner packet.
    outer = integer(outer, 729, integer(row["required_outer_mtu"], 729, 1433))
    inner = integer(inner, 576, 1280)
    if outer != 153 + (inner + 15) // 16 * 16:
        raise ValueError
    if (row["selected"] == "unavailable" or not probe["ack_total"]
            or probe["state"] not in ("search", "confirmed", "limited")):
        return
    # A sender can keep a verified idle path while selecting the other path.
    if path == "direct":
        if row.get("direct_verified") is not True or row.get("effective_path_policy") == "relay-only":
            return
    else:
        age = row.get("relay_contact_age_ms")
        if age is None or number(age) >= 15_000 or row.get("effective_path_policy") == "direct-only":
            return
    yield "path_mtu_bytes", labels, outer
    yield "path_mtu_inner_bytes", labels, inner


def fec_samples(row, labels):
    """FEC statistics cover the peer across paths. Keep parity out of data totals."""
    fec = row.get("fec")
    if fec is None:
        return
    size = integer(fec["group_size"])
    if size not in (0, 2, 4):
        raise ValueError
    yield "path_fec_group_size", labels, size if row["selected"] in ("direct", "relay") else 0
    for field in ("parity_sent_total", "parity_received_total", "parity_bytes_total",
                  "recovery_attempts_total", "recovered_total", "rejected_total",
                  "skipped_total", "send_errors_total"):
        yield "path_fec_" + field, labels, integer(fec[field])


def host_samples(row):
    """The host repeats one aggregate on all peer rows in a batch."""
    host = row.get("peer_relay_host")
    if host is None:
        return
    yield "peer_relay_host_limit_bytes_per_second", integer(host["limit_bytes_per_second"], 8192, 16777216)
    for key in ("forwarded_packets_total", "forwarded_bytes_total", "quota_drops_total", "send_errors_total"):
        yield "peer_relay_host_" + key, integer(host[key])


def peer_samples(row):
    """Validate the selected fields before producing any output."""
    peer = node_id(row["peer"])
    selected = row["selected"]
    if selected != "unavailable" and selected not in PATH_KEYS:
        raise ValueError
    if selected == "peer-relay" and row.get("peer_relay") is None:
        raise ValueError
    labels = f'peer="{peer}"'
    available = selected != "unavailable"
    if "effective_path_policy" in row:
        policy = row["effective_path_policy"]
        if policy not in PATH_POLICIES:
            raise ValueError
        yield "path_effective_policy", f'{labels},policy="{policy}"', 1
    # Legacy logs always selected a verified direct route. Adaptive senders
    # can prefer relay while keeping that route verified for receive.
    verified = row.get("direct_verified", selected == "direct")
    if type(verified) is not bool:
        raise ValueError
    if "direct_verified" in row:
        yield "path_direct_verified", labels, int(available and verified)
    peer_verified = row.get("peer_relay_verified", False)
    if type(peer_verified) is not bool:
        raise ValueError
    if row.get("peer_relay") is not None:
        yield "path_peer_relay_verified", labels, int(available and peer_verified)
    yield "path_switch_total", labels, integer(row["switch_total"])
    yield from fec_samples(row, labels)
    yield "path_direct_control_send_errors_total", labels, integer(row["direct_control"]["send_errors_total"])
    if row.get("relay_probe_control") is not None:
        errors = row["relay_probe_control"]["send_errors_total"]
        yield "path_relay_control_send_errors_total", labels, integer(errors)
    comparison = row.get("comparison")
    if comparison is not None and comparison["candidate"] not in (None, "direct", "relay"):
        raise ValueError
    # A budget and the largest locally sent packet are not confirmed PMTU.
    yield "path_required_outer_mtu_bytes", labels, integer(row["required_outer_mtu"], 1, 65535)
    yield "relay_bytes_total", labels, integer(row["relay"]["tx_bytes_total"])
    timing = {"direct": verified, "relay": True, "peer-relay": peer_verified}
    for path, key in PATH_KEYS.items():
        if path == "peer-relay" and row.get(key) is None:
            continue
        data = row[key]
        pair = f'{labels},path="{path}"'
        timed = available and timing[path]
        yield "path_selected", pair, int(selected == path)
        if path != "peer-relay" and comparison is not None:
            yield "path_candidate", pair, int(available and comparison["candidate"] == path)
            median = comparison[path + "_median_ms"]
            if median is not None:
                median = number(median)
                if timed or (available and "direct_verified" not in row):
                    yield "path_median_rtt_ms", pair, median
        probes = row["probes"] if path == "direct" else row.get(key + "_probes")
        if path == "direct" or probes is not None:
            yield from probe_samples(probes, pair, available=available, timed=timed)
        if path != "peer-relay":
            yield from mtu_samples(row, path, pair)
        yield "path_active_seconds", pair, number(data["active_seconds"])
        for field in ("tx_bytes_total", "tx_packets_total", "send_errors_total", "mtu_errors_total"):
            yield "path_" + field, pair, integer(data[field])
        for field in ("max_tx_outer_bytes", "max_verified_rx_outer_bytes", "min_rejected_outer_bytes"):
            if data[field] is not None:
                yield "path_" + field, pair, integer(data[field], 1, 65535)
        # These are disjoint size counts, not cumulative histogram buckets.
        for direction in ("tx", "verified_rx"):
            counts = data[direction + "_by_size"]
            if not isinstance(counts, list) or len(counts) != len(OUTER_BYTES):
                raise ValueError
            for size, count in zip(OUTER_BYTES, counts):
                yield f"path_{direction}_size_packets_total", f'{pair},outer_bytes="{size}"', integer(count)


class TruncatedRecord(ValueError):
    """The last measurement is incomplete."""


def records(source, *, allow_truncated=False):
    """Yield one bounded record at a time, skipping other stderr messages."""
    while line := source.readline(MAX_LINE + 1):
        if not line.startswith(PREFIX):
            # Skip an entire diagnostic even if it exceeded the line limit.
            while line and not line.endswith(b"\n"):
                line = source.readline(MAX_LINE + 1)
            continue
        if len(line) > MAX_LINE:
            raise ValueError
        try:
            row = json.loads(line[len(PREFIX):].decode("utf-8"), object_pairs_hook=unique_object)
        except (json.JSONDecodeError, UnicodeDecodeError):
            # Prometheus can use the preceding complete sample. A size
            # comparison must never mistake a partial write for a lost packet.
            if line.endswith(b"\n"):
                raise
            if allow_truncated:
                break
            raise TruncatedRecord from None
        integer(row["schema"], 1, 1)
        integer(row["generation"], 1)
        yield row


def render(source):
    """Read a single binary log stream, keeping bounded state across generations."""
    generation = 0
    latest = {}
    host = []
    for row in records(source, allow_truncated=True):
        current = row["generation"]
        if current < generation:
            continue
        if current > generation:
            generation = current
            latest.clear()
        latest[row["peer"]] = list(peer_samples(row))
        host = list(host_samples(row))
        if len(latest) > MAX_PEERS:
            raise ValueError

    if not latest:
        return ""
    families = {"path_generation": [("", generation)]}
    for key, value in host:
        families[key] = [("", value)]
    for peer in sorted(latest):
        for key, labels, value in latest[peer]:
            families.setdefault(key, []).append(("{" + labels + "}", value))
    lines = []
    for key, samples in sorted(families.items()):
        name = "nagiori_" + key
        kind = "counter" if key.endswith("_total") else "gauge"
        lines.append(f"# TYPE {name} {kind}\n")
        lines.extend(f"{name}{labels} {value}\n" for labels, value in samples)
    return "".join(lines)


def window(rows, first, peer, direction):
    """Require a stable pair and monotonic counters over the whole capture."""
    start = end = delta = None
    for row in chain((first,), rows):
        if row["local"] != first["local"] or row["generation"] != first["generation"]:
            return None
        if row["peer"] != peer:
            continue
        mode = row["selected"]
        if mode not in PATH_KEYS:
            return None
        if mode == "peer-relay" and (row.get("peer_relay_verified") is not True or row.get("peer_relay") is None):
            return None
        key = mode, integer(row["switch_total"])
        elapsed = integer(row["elapsed_ms"])
        path = row[PATH_KEYS[mode]]
        counts = path[direction + "_by_size"]
        if not isinstance(counts, list) or len(counts) != len(OUTER_BYTES):
            raise ValueError
        values = (*map(integer, counts), integer(path["send_errors_total"]),
                  integer(path["mtu_errors_total"]))
        if start is None:
            start, identity = values, key
        elif (key != identity or elapsed <= last_ms or
              any(new < old for old, new in zip(end, values))):
            return None
        else:
            delta = tuple(new - old for old, new in zip(start, values))
        end, last_ms = values, elapsed
    if delta is None:
        return None
    return identity[0], delta


def check_sizes(sender, receiver):
    """Compare one direction. Local send success by itself proves no delivery."""
    unknown = {"result": "inconclusive"}
    a, b = records(sender), records(receiver)
    try:
        src, dst = next(a, None), next(b, None)
        if not src or not dst or src["generation"] != dst["generation"]:
            return unknown
        local, peer = node_id(src["local"]), node_id(dst["local"])
        if local == peer:
            return unknown
        sent = window(a, src, peer, "tx")
        received = window(b, dst, local, "verified_rx")
    except TruncatedRecord:
        return unknown
    if not sent or not received or sent[0] != received[0]:
        return unknown
    tx, rx = sent[1], received[1]
    result = "inconclusive"
    if tx[5]:
        result = "local_mtu_error"
    elif tx[4]:
        result = "local_send_error"
    elif tx[2] == rx[2] >= 3 and tx[3] >= 3:
        if rx[3] == 0:
            result = "possible_size_selective_loss"
        elif rx[3] == tx[3]:
            result = "large_packets_observed"
    return dict(result=result, path=sent[0], generation=src["generation"],
                tx_by_size=tx[:4], verified_rx_by_size=rx[:4],
                send_errors=tx[4], mtu_errors=tx[5])


if __name__ == "__main__":
    try:
        if len(sys.argv) == 1:
            sys.stdout.write(render(sys.stdin.buffer))
        elif len(sys.argv) == 4 and sys.argv[1] == "--check-sizes":
            with open(sys.argv[2], "rb") as sender, open(sys.argv[3], "rb") as receiver:
                print(json.dumps(check_sizes(sender, receiver)))
        else:
            sys.exit(__doc__)
    except (KeyError, TypeError, ValueError, RecursionError, OSError):
        sys.exit("Unreadable, invalid or unsupported path-stats input")
