"""Offline tests for Prometheus export and directional size comparisons."""

from io import BytesIO
import json
import subprocess
import sys
import unittest

from scripts import path_metrics


def sample(**changes):
    path = dict(tx_packets_total=2, tx_bytes_total=400, active_seconds=12.3,
                send_errors_total=1, mtu_errors_total=0, max_tx_outer_bytes=250,
                tx_by_size=[2, 0, 0, 0], verified_rx_by_size=[0, 0, 0, 0],
                min_rejected_outer_bytes=None, max_verified_rx_outer_bytes=None)
    row = dict(schema=1, generation=5, peer="peer-1", selected="direct", switch_total=2,
               direct=path, relay=dict(path, tx_bytes_total=320, max_tx_outer_bytes=188),
               direct_control=dict(path, send_errors_total=3),
               required_outer_mtu=1433, path_mtu_bytes=None,
               probes=dict(sent_total=4, reply_total=2, timeout_total=1, cancelled_total=1,
                           rtt_ms=20.5, jitter_ms=1.5, response_ratio=2 / 3))
    row.update(changes)
    return row


def active_sample():
    row = sample(relay_contact_age_ms=4000, relay_control_errors_total=777)
    row["relay_probes"] = dict(row["probes"], rtt_ms=10.25, jitter_ms=0.75, response_ratio=0.8)
    row["relay_probe_control"] = dict(send_errors_total=2)
    row["comparison"] = dict(candidate="relay", reason="latency",
                             direct_median_ms=22.0, relay_median_ms=11.0)
    return row


def encode(*rows):
    return b"".join(b"path-stats " + json.dumps(row).encode() + b"\n" for row in rows)


class PathMetrics(unittest.TestCase):
    def test_adaptive_relay_sender_keeps_independent_direct_timing(self):
        row = active_sample()
        row.update(effective_path_policy="adaptive", selected="relay", direct_verified=True)
        direct = '{peer="peer-1",path="direct"}'
        relay = '{peer="peer-1",path="relay"}'
        text = path_metrics.render(BytesIO(encode(row)))
        self.assertIn('nagiori_path_effective_policy{peer="peer-1",policy="adaptive"} 1\n', text)
        self.assertIn('nagiori_path_direct_verified{peer="peer-1"} 1\n', text)
        self.assertIn(f"nagiori_path_selected{direct} 0\n", text)
        self.assertIn(f"nagiori_path_selected{relay} 1\n", text)
        for name, value in (("rtt_ms", 20.5), ("jitter_ms", 1.5), ("median_rtt_ms", 22.0)):
            self.assertIn(f"nagiori_path_{name}{direct} {value}\n", text)

        expired = dict(row, direct_verified=False)
        text = path_metrics.render(BytesIO(encode(row, expired)))
        self.assertIn('nagiori_path_direct_verified{peer="peer-1"} 0\n', text)
        for name in ("rtt_ms", "jitter_ms", "median_rtt_ms"):
            self.assertNotIn(f"nagiori_path_{name}{direct}", text)
            self.assertIn(f"nagiori_path_{name}{relay}", text)
        self.assertIn(f"nagiori_path_probe_sent_total{direct} 4\n", text)

        unavailable = dict(row, selected="unavailable")
        text = path_metrics.render(BytesIO(encode(row, unavailable)))
        self.assertIn('nagiori_path_direct_verified{peer="peer-1"} 0\n', text)
        for pair in (direct, relay):
            self.assertIn(f"nagiori_path_candidate{pair} 0\n", text)
            self.assertIn(f"nagiori_path_selected{pair} 0\n", text)
        for name in ("rtt_ms", "jitter_ms", "response_ratio"):
            self.assertNotIn(name, text)

    def test_policy_fields_are_optional_and_strictly_allowlisted(self):
        for policy in ("direct-only", "relay-allowed", "relay-only", "adaptive"):
            direct = policy == "direct-only"
            row = sample(effective_path_policy=policy, selected="direct" if direct else "relay",
                         direct_verified=direct)
            text = path_metrics.render(BytesIO(encode(row)))
            self.assertIn(f'nagiori_path_effective_policy{{peer="peer-1",policy="{policy}"}} 1\n', text)
        current = sample(effective_path_policy="relay-allowed", direct_verified=True)
        legacy = sample(selected="relay")
        text = path_metrics.render(BytesIO(encode(current, legacy)))
        for hidden in ("effective_policy", "direct_verified", "rtt_ms", "jitter_ms"):
            self.assertNotIn(hidden, text)
        for invalid in (None, 0, 1, "true", [], {}):
            with self.assertRaises(ValueError):
                path_metrics.render(BytesIO(encode(sample(direct_verified=invalid))))
        for invalid in (None, False, 'adaptive"\nlabel', "unknown", []):
            with self.assertRaises(ValueError):
                path_metrics.render(BytesIO(encode(sample(effective_path_policy=invalid))))

    def test_relay_probes_and_preference_are_separate_from_the_chosen_path(self):
        row = active_sample()
        text = path_metrics.render(BytesIO(encode(row)))
        direct = '{peer="peer-1",path="direct"}'
        relay = '{peer="peer-1",path="relay"}'
        for name, pair, value in (
                ("selected", direct, 1), ("selected", relay, 0),
                ("candidate", direct, 0), ("candidate", relay, 1),
                ("median_rtt_ms", direct, 22.0), ("median_rtt_ms", relay, 11.0),
                ("rtt_ms", relay, 10.25), ("jitter_ms", relay, 0.75),
                ("probe_response_ratio", relay, 0.8), ("probe_sent_total", relay, 4),
                ("probe_reply_total", relay, 2), ("probe_cancelled_total", relay, 1),
                ("probe_timeout_total", relay, 1)):
            self.assertIn(f"nagiori_path_{name}{pair} {value}\n", text)
        self.assertIn('nagiori_path_relay_control_send_errors_total{peer="peer-1"} 2\n', text)
        for hidden in ("latency", "4000", "777"):
            self.assertNotIn(hidden, text)
        row["selected"] = "relay"
        row["comparison"].update(candidate=None, direct_median_ms=None)
        text = path_metrics.render(BytesIO(encode(row)))
        self.assertIn(f"nagiori_path_rtt_ms{relay} 10.25\n", text)
        self.assertNotIn(f"nagiori_path_median_rtt_ms{direct}", text)
        for pair in (direct, relay):
            self.assertIn(f"nagiori_path_candidate{pair} 0\n", text)

    def test_passive_or_incomplete_measurements_do_not_keep_stale_relay_metrics(self):
        passive = sample(relay_probes=None, relay_probe_control=None, comparison=None)
        expected = path_metrics.render(BytesIO(encode(sample())))
        self.assertEqual(path_metrics.render(BytesIO(encode(active_sample(), passive))), expected)
        self.assertNotIn("path_candidate", expected)
        self.assertNotIn("path_relay_control", expected)
        row = active_sample()
        row["relay_probes"].update(rtt_ms=None, jitter_ms=None, response_ratio=None)
        row["comparison"].update(candidate=None, relay_median_ms=None)
        text = path_metrics.render(BytesIO(encode(active_sample(), row)))
        for name in ("rtt_ms", "jitter_ms", "median_rtt_ms", "probe_response_ratio"):
            self.assertNotIn(f'nagiori_path_{name}{{peer="peer-1",path="relay"}}', text)
        self.assertIn('nagiori_path_probe_sent_total{peer="peer-1",path="relay"} 4\n', text)

    def test_reject_invalid_comparison_and_relay_samples(self):
        for section, key, bad in (
                ("comparison", "candidate", 'direct"\nlabel'),
                ("comparison", "candidate", False),
                ("comparison", "relay_median_ms", float("inf")),
                ("comparison", "direct_median_ms", -1),
                ("relay_probes", "rtt_ms", True),
                ("relay_probes", "jitter_ms", float("nan")),
                ("relay_probes", "reply_total", 2.5),
                ("relay_probes", "response_ratio", 1.1),
                ("relay_probe_control", "send_errors_total", -1)):
            row = active_sample()
            row[section][key] = bad
            with self.assertRaises(ValueError):
                path_metrics.render(BytesIO(encode(row)))

    def test_latest_generation_and_latest_snapshot_per_peer(self):
        rows = [sample(generation=4, peer="gone"), sample(),
                sample(peer="peer-2"), sample(switch_total=6, selected="relay"),
                sample(generation=4, peer="late")]
        text = path_metrics.render(BytesIO(encode(*rows)))
        self.assertIn("nagiori_path_generation 5\n", text)
        self.assertEqual(text.count("# TYPE nagiori_path_switch_total counter\n"), 1)
        self.assertIn('nagiori_path_switch_total{peer="peer-1"} 6\n', text)
        self.assertIn('nagiori_path_selected{peer="peer-1",path="relay"} 1\n', text)
        self.assertIn('nagiori_path_selected{peer="peer-2",path="direct"} 1\n', text)
        self.assertNotIn("gone", text)
        self.assertNotIn("late", text)
        self.assertEqual(len(text.splitlines()), len(set(text.splitlines())))

    def test_only_allowlisted_samples_with_valid_labels(self):
        row = sample(secret="test-key", endpoint="192.0.2.50", nonce="test-nonce")
        row["relay"]["rtt_ms"] = 444
        data = b"diagnostic 192.0.2.60\n" + encode(row)
        text = path_metrics.render(BytesIO(data))
        self.assertIn('nagiori_path_rtt_ms{peer="peer-1",path="direct"} 20.5\n', text)
        self.assertIn('nagiori_path_probe_timeout_total{peer="peer-1",path="direct"} 1\n', text)
        self.assertIn('nagiori_relay_bytes_total{peer="peer-1"} 320\n', text)
        self.assertIn('nagiori_path_required_outer_mtu_bytes{peer="peer-1"} 1433\n', text)
        for hidden in ("diagnostic", "test-key", "192.0.2.", "test-nonce", "444", "nagiori_path_mtu_bytes"):
            self.assertNotIn(hidden, text)

    def test_size_bands_are_disjoint_and_separate_from_control_traffic(self):
        row = sample()
        row["direct"].update(tx_by_size=[1, 0, 1, 0], max_tx_outer_bytes=1300,
                             mtu_errors_total=1, min_rejected_outer_bytes=1433)
        row["relay"].update(verified_rx_by_size=[0, 1, 2, 3], max_verified_rx_outer_bytes=1420)
        text = path_metrics.render(BytesIO(encode(row)))
        self.assertIn('nagiori_path_direct_control_send_errors_total{peer="peer-1"} 3\n', text)
        self.assertIn('nagiori_path_min_rejected_outer_bytes{peer="peer-1",path="direct"} 1433\n', text)
        self.assertIn('nagiori_path_max_verified_rx_outer_bytes{peer="peer-1",path="relay"} 1420\n', text)
        self.assertEqual(text.count("nagiori_path_max_verified_rx_outer_bytes{"), 1)
        for direction, mode, counts in (("tx", "direct", [1, 0, 1, 0]), ("verified_rx", "relay", [0, 1, 2, 3])):
            metric = f"nagiori_path_{direction}_size_packets_total"
            self.assertEqual(text.count(metric + "{"), 8)
            for size, count in zip(("0-512", "513-1200", "1201-1400", "1401+"), counts):
                self.assertIn(f'{metric}{{peer="peer-1",path="{mode}",outer_bytes="{size}"}} {count}\n', text)
        for invalid in ([1, 2, 3], [True, 0, 0, 0], "1234", [0, 0, 0, -1]):
            row["direct"]["tx_by_size"] = invalid
            with self.assertRaises(ValueError):
                path_metrics.render(BytesIO(encode(row)))

    def test_active_log_truncated_tail_and_complete_record_without_newline(self):
        log = encode(sample(peer="1.2.3.4"))
        previous = path_metrics.render(BytesIO(log))
        self.assertIn('peer="1.2.3.4"', previous)
        self.assertEqual(path_metrics.render(BytesIO(log.strip())), previous)
        self.assertEqual(path_metrics.render(BytesIO(log + b'path-stats {"generation":6,')), previous)

    def test_missing_or_unavailable_samples_never_reuse_prior_timing(self):
        missing = sample()
        missing["probes"].update(rtt_ms=None, jitter_ms=None)
        del missing["probes"]["response_ratio"]
        for row in (missing, sample(selected="unavailable")):
            text = path_metrics.render(BytesIO(encode(sample(), row)))
            for name in ("rtt_ms", "jitter_ms", "response_ratio"):
                self.assertNotIn(name, text)
            self.assertIn("probe_sent_total", text)
        self.assertEqual(path_metrics.render(BytesIO(b"ordinary diagnostics only\n")), "")

    def test_invalid_data_fails_without_partial_output_or_input_leakage(self):
        for row in (sample(peer='bad"\nlabel'), sample(peer="_bad"), sample(peer="x" * 64), sample(schema=2),
                    sample(generation=False), sample(switch_total=-1), sample(selected="invalid")):
            with self.assertRaises((ValueError, TypeError)):
                path_metrics.render(BytesIO(encode(row)))
        bad = sample()
        bad["probes"]["response_ratio"] = float("nan")
        with self.assertRaises(ValueError):
            path_metrics.render(BytesIO(encode(bad)))
        result = subprocess.run([sys.executable, path_metrics.__file__],
                                input=encode(sample()) + b"path-stats {private-data\n",
                                capture_output=True, timeout=5)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")
        self.assertNotIn(b"private-data", result.stderr)


class MtuDiscovery(unittest.TestCase):
    direct = '{peer="peer-1",path="direct"}'
    relay = '{peer="peer-1",path="relay"}'

    def setUp(self):
        direct = dict(state="limited", confirmed_outer_bytes=1385, confirmed_inner_bytes=1232,
                      sent_total=15, ack_total=8, timeout_total=6, send_errors_total=2,
                      mtu_errors_total=1)
        relay = dict(direct, state="confirmed", confirmed_outer_bytes=1433, confirmed_inner_bytes=1280)
        self.row = sample(selected="relay", direct_verified=True, effective_path_policy="adaptive",
                          relay_contact_age_ms=750.25, path_mtu_bytes=1433,
                          mtu_discovery=dict(direct=direct, relay=relay))

    def render(self, **changes):
        return path_metrics.render(BytesIO(encode(self.row, dict(self.row, **changes))))

    def test_idle_and_selected_acknowledged_bounds_are_independent(self):
        text = self.render()
        for path, outer, inner in [(self.direct, 1385, 1232), (self.relay, 1433, 1280)]:
            self.assertIn(f"nagiori_path_mtu_bytes{path} {outer}\n", text)
            self.assertIn(f"nagiori_path_mtu_inner_bytes{path} {inner}\n", text)
            for key, value in [("sent", 15), ("ack", 8), ("timeout", 6), ("send_errors", 2), ("mtu_errors", 1)]:
                metric = f"nagiori_path_mtu_probe_{key}_total"
                self.assertIn(f"# TYPE {metric} counter\n", text)
                self.assertIn(f"{metric}{path} {value}\n", text)
        self.assertIn("# TYPE nagiori_path_mtu_bytes gauge\n", text)
        # The signed inner MTU can be smaller than the padded packet.
        self.row["mtu_discovery"]["relay"].update(confirmed_inner_bytes=1279)
        self.row["mtu_discovery"]["direct"].update(state="search")
        text = self.render(selected="direct")
        self.assertIn(f"nagiori_path_mtu_inner_bytes{self.relay} 1279\n", text)
        self.assertIn(f"nagiori_path_mtu_bytes{self.direct} 1385\n", text)

    def test_stale_or_unavailable_paths_keep_counters_without_gauges(self):
        for changes, omitted in [
                (dict(selected="unavailable"), [self.direct, self.relay]),
                (dict(direct_verified=False), [self.direct]),
                (dict(effective_path_policy="relay-only"), [self.direct]),
                (dict(relay_contact_age_ms=None), [self.relay]),
                (dict(relay_contact_age_ms=15000), [self.relay])]:
            text = self.render(**changes)
            for path in omitted:
                self.assertNotIn(f"nagiori_path_mtu_bytes{path}", text)
                self.assertNotIn(f"nagiori_path_mtu_inner_bytes{path}", text)
                self.assertIn(f"nagiori_path_mtu_probe_ack_total{path}", text)

    def test_missing_search_does_not_infer_size_from_other_fields(self):
        for row in [sample(path_mtu_bytes=1433), dict(self.row, mtu_discovery=None)]:
            text = path_metrics.render(BytesIO(encode(self.row, row)))
            self.assertNotIn("nagiori_path_mtu_bytes", text)
            self.assertNotIn("nagiori_path_mtu_probe_", text)
        for change in [dict(state="unavailable"), dict(state="base"), dict(ack_total=0),
                       dict(confirmed_outer_bytes=None, confirmed_inner_bytes=None)]:
            search = self.row["mtu_discovery"]
            updated = dict(search, direct=dict(search["direct"], **change))
            text = self.render(mtu_discovery=updated)
            self.assertNotIn(f"nagiori_path_mtu_bytes{self.direct}", text)
            self.assertIn(f"nagiori_path_mtu_bytes{self.relay}", text)

    def test_malformed_proofs_and_counters_are_rejected(self):
        for field, value in [("sent_total", -1), ("ack_total", True), ("timeout_total", 0.5),
                             ("confirmed_outer_bytes", None), ("confirmed_outer_bytes", 1386),
                             ("confirmed_inner_bytes", False), ("confirmed_inner_bytes", 1281)]:
            search = self.row["mtu_discovery"]
            updated = dict(search, direct=dict(search["direct"], **{field: value}))
            with self.assertRaises(ValueError):
                self.render(mtu_discovery=updated)
        with self.assertRaises(ValueError):
            self.render(required_outer_mtu=1401)


class AdaptiveFec(unittest.TestCase):
    def setUp(self):
        self.fec = dict(group_size=4, parity_sent_total=18, parity_received_total=20,
                        parity_bytes_total=7654, recovery_attempts_total=6, recovered_total=5,
                        rejected_total=1, skipped_total=3, send_errors_total=2)

    def test_peer_metrics_are_allowlisted_and_separate_from_data_totals(self):
        row = sample(fec=dict(self.fec, receiver_index=987654, secret="secret-data"))
        text = path_metrics.render(BytesIO(encode(row)))
        for field, value in self.fec.items():
            kind = "gauge" if field == "group_size" else "counter"
            self.assertIn(f"# TYPE nagiori_path_fec_{field} {kind}\n", text)
            self.assertIn(f'nagiori_path_fec_{field}{{peer="peer-1"}} {value}\n', text)
        self.assertNotIn("987654", text)
        self.assertNotIn("secret-data", text)
        data = "".join(line for line in text.splitlines(True) if "nagiori_path_fec_" not in line)
        self.assertEqual(data, path_metrics.render(BytesIO(encode(sample()))))

    def test_group_size_tracks_only_supported_paths_and_current_samples(self):
        previous = sample(fec=self.fec)
        for row, expected in [
                (sample(fec=dict(self.fec, group_size=0)), 0),
                (sample(fec=dict(self.fec, group_size=2), selected="relay"), 2),
                (sample(fec=self.fec, selected="unavailable"), 0),
                (sample(fec=self.fec, selected="peer-relay", peer_relay=previous["relay"]), 0)]:
            text = path_metrics.render(BytesIO(encode(previous, row)))
            self.assertIn(f'nagiori_path_fec_group_size{{peer="peer-1"}} {expected}\n', text)
            self.assertIn('nagiori_path_fec_recovered_total{peer="peer-1"} 5\n', text)
        for row in (sample(), sample(fec=None), sample(generation=6, peer="other")):
            self.assertNotIn("nagiori_path_fec_", path_metrics.render(BytesIO(encode(previous, row))))

    def test_invalid_group_sizes_and_counters_are_rejected(self):
        for field, bad in [("group_size", v) for v in (False, 1, 2.0, 3, 8, None)] + [
                ("parity_sent_total", -1), ("parity_bytes_total", 2**64),
                ("recovered_total", 1.5), ("rejected_total", True), ("skipped_total", "1")]:
            row = sample(fec=dict(self.fec, **{field: bad}))
            with self.assertRaises(ValueError):
                path_metrics.render(BytesIO(encode(row)))
        del self.fec["send_errors_total"]
        with self.assertRaises(KeyError):
            path_metrics.render(BytesIO(encode(sample(fec=self.fec))))


class SizeComparison(unittest.TestCase):
    def compare(self, received=0, sent=3, errors=0, mtu=0, tail=b"", **overrides):
        a = sample(local="client", peer="server", elapsed_ms=2000)
        b = sample(local="client", peer="server", elapsed_ms=6000)
        c = sample(local="server", peer="client", elapsed_ms=8000)
        d = sample(local="server", peer="client", elapsed_ms=12000)
        b["direct"].update(tx_by_size=[2, 0, 3, sent], send_errors_total=1 + errors,
                           mtu_errors_total=mtu)
        d["direct"].update(verified_rx_by_size=[0, 0, 3, received])
        d.update(overrides)
        return path_metrics.check_sizes(BytesIO(encode(a, b)), BytesIO(encode(c, d) + tail))["result"]

    def test_size_selective_loss_needs_small_success_and_repeated_large_sends(self):
        self.assertEqual(self.compare(), "possible_size_selective_loss")
        self.assertEqual(self.compare(received=3), "large_packets_observed")
        self.assertEqual(self.compare(sent=2), "inconclusive")
        self.assertEqual(self.compare(tail=b'path-stats {"local":'), "inconclusive")
        self.assertEqual(self.compare(received=1), "inconclusive")
        self.assertEqual(self.compare(errors=1), "local_send_error")
        self.assertEqual(self.compare(errors=1, mtu=1), "local_mtu_error")

    def test_mismatched_windows_are_inconclusive(self):
        for change in (dict(local="other"), dict(generation=6), dict(switch_total=4),
                       dict(selected="relay"), dict(peer="other"), dict(elapsed_ms=300)):
            self.assertEqual(self.compare(**change), "inconclusive")
        self.assertEqual(path_metrics.check_sizes(BytesIO(), BytesIO())["result"], "inconclusive")


class PeerRelay(unittest.TestCase):
    pair = '{peer="peer-1",path="peer-relay"}'

    def setUp(self):
        self.row = active_sample()
        self.row.update(selected="peer-relay", peer_relay_verified=True, direct_verified=False,
                        effective_path_policy="adaptive", peer_relay_probes=dict(self.row["probes"], rtt_ms=32.0),
                        peer_relay=dict(self.row["direct"], tx_bytes_total=912))
        self.host = dict(limit_bytes_per_second=1048576, forwarded_packets_total=3,
                         forwarded_bytes_total=600, quota_drops_total=2, send_errors_total=1)

    def test_third_path_does_not_reuse_operator_relay_measurements(self):
        probe = dict(sent_total=10, ack_total=5, timeout_total=3, send_errors_total=1,
                     mtu_errors_total=0, state="confirmed", confirmed_outer_bytes=1433,
                     confirmed_inner_bytes=1280)
        self.row.update(mtu_discovery=dict(direct=probe, relay=probe))
        text = path_metrics.render(BytesIO(encode(self.row)))
        self.assertIn('nagiori_path_peer_relay_verified{peer="peer-1"} 1\n', text)
        for field, value in [("selected", 1), ("tx_bytes_total", 912), ("rtt_ms", 32.0),
                             ("probe_timeout_total", 1), ("active_seconds", 12.3)]:
            self.assertIn(f"nagiori_path_{field}{self.pair} {value}\n", text)
        self.assertIn('nagiori_path_selected{peer="peer-1",path="relay"} 0\n', text)
        self.assertIn('nagiori_relay_bytes_total{peer="peer-1"} 320\n', text)
        for field in ("mtu_bytes", "mtu_probe_sent_total", "candidate", "median_rtt_ms"):
            self.assertNotIn(f"nagiori_path_{field}{self.pair}", text)

    def test_expired_or_disabled_peer_relay_never_leaves_stale_gauges(self):
        for change in [dict(peer_relay_verified=False, selected="direct"), dict(selected="unavailable")]:
            text = path_metrics.render(BytesIO(encode(self.row, dict(self.row, **change))))
            self.assertNotIn(f"nagiori_path_rtt_ms{self.pair}", text)
            self.assertIn('nagiori_path_peer_relay_verified{peer="peer-1"} 0\n', text)
            self.assertIn(f"nagiori_path_probe_sent_total{self.pair} 4\n", text)
        passive = sample(peer_relay=None, peer_relay_verified=False, peer_relay_probes=None,
                         peer_relay_host=None)
        self.assertEqual(path_metrics.render(BytesIO(encode(self.row, passive))),
                         path_metrics.render(BytesIO(encode(sample()))))

    def test_host_counters_export_once_per_node_and_reset_on_generation_change(self):
        a = sample(peer_relay_host=dict(self.host, forwarded_bytes_total=5))
        b = sample(peer_relay_host=self.host, peer="peer-2")
        text = path_metrics.render(BytesIO(encode(a, b, dict(b, generation=4))))
        for key, value in self.host.items():
            metric = f"nagiori_peer_relay_host_{key}"
            kind = "gauge" if key == "limit_bytes_per_second" else "counter"
            self.assertIn(f"# TYPE {metric} {kind}\n", text)
            self.assertEqual([line for line in text.splitlines() if line.startswith(metric)],
                             [f"{metric} {value}"])
        reset = path_metrics.render(BytesIO(encode(a, b, sample(generation=6))))
        self.assertNotIn("nagiori_peer_relay_host_", reset)

    def test_bad_host_quota_or_peer_counters_are_rejected(self):
        for change in [dict(peer_relay_host=dict(self.host, limit_bytes_per_second=8191)),
                       dict(peer_relay_host=dict(self.host, limit_bytes_per_second=16777217)),
                       dict(peer_relay_host=dict(self.host, quota_drops_total=True)),
                       dict(peer_relay_verified=1), dict(peer_relay=None),
                       dict(peer_relay=dict(self.row["peer_relay"], tx_packets_total=-1)),
                       dict(peer_relay_probes=dict(self.row["peer_relay_probes"], rtt_ms=-0.1))]:
            with self.assertRaises(ValueError):
                path_metrics.render(BytesIO(encode(dict(self.row, **change))))

    def test_size_comparison_uses_stable_peer_relay_evidence(self):
        def capture(local, peer, direction, verified=True):
            start = dict(self.row, local=local, peer=peer, elapsed_ms=2000)
            traffic = dict(start["peer_relay"], **{direction + "_by_size": [2, 0, 3, 3]})
            end = dict(start, elapsed_ms=6000, peer_relay=traffic, peer_relay_verified=verified)
            return BytesIO(encode(start, end))

        for verified, expected in [(True, "large_packets_observed"), (False, "inconclusive")]:
            result = path_metrics.check_sizes(capture("laptop", "server", "tx"),
                                              capture("server", "laptop", "verified_rx", verified))
            self.assertEqual(result["result"], expected)
            if verified:
                self.assertEqual(result["path"], "peer-relay")
