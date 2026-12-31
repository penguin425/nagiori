//! Bounded MSP1 observations. Only the signed adaptive mode can use the
//! comparison to choose between independently authorized transmit paths.
use super::{PathPolicy, Paths, DIRECT_LIFE, ENVELOPE, PROBE_INTERVAL};
use serde::Serialize;
use serde_json::{json, Value};
use std::{
    collections::VecDeque,
    io::{self, Write},
    sync::mpsc::{self, SyncSender},
    time::Duration,
};

const COMPARISON_WINDOW: usize = 8;
const OUTER_HEADERS: usize = 20 + 8; // IPv4 without options plus UDP

fn bucket(outer: usize) -> usize {
    match outer {
        ..=512 => 0,
        513..=1200 => 1,
        1201..=1400 => 2,
        _ => 3,
    }
}

// std::io does not expose a portable ErrorKind for EMSGSIZE.
#[cfg(unix)]
pub(super) const MESSAGE_TOO_LONG: i32 = rustix::io::Errno::MSGSIZE.raw_os_error();
#[cfg(target_os = "windows")]
pub(super) const MESSAGE_TOO_LONG: i32 = 10040;

#[derive(Clone, Default, Serialize)]
pub(super) struct Traffic {
    tx_packets_total: u64,
    tx_bytes_total: u64,
    send_errors_total: u64,
    mtu_errors_total: u64,
    max_tx_outer_bytes: Option<usize>,
    min_rejected_outer_bytes: Option<usize>,
    tx_by_size: [u64; 4],
    verified_rx_by_size: [u64; 4],
    max_verified_rx_outer_bytes: Option<usize>,
    active_seconds: f64,
}

impl Traffic {
    pub(super) fn sent(&mut self, len: usize, result: io::Result<usize>) -> bool {
        let outer = len + OUTER_HEADERS;
        if matches!(result, Ok(n) if n == len) {
            self.tx_packets_total = self.tx_packets_total.saturating_add(1);
            self.tx_bytes_total = self.tx_bytes_total.saturating_add(len as u64);
            self.max_tx_outer_bytes = self.max_tx_outer_bytes.max(Some(outer));
            let count = &mut self.tx_by_size[bucket(outer)];
            *count = count.saturating_add(1);
            true
        } else {
            self.send_errors_total = self.send_errors_total.saturating_add(1);
            if matches!(result, Err(e) if e.raw_os_error() == Some(MESSAGE_TOO_LONG)) {
                self.mtu_errors_total = self.mtu_errors_total.saturating_add(1);
                self.min_rejected_outer_bytes =
                    Some(self.min_rejected_outer_bytes.unwrap_or(outer).min(outer));
            }
            false
        }
    }

    pub(super) fn verified_rx(&mut self, len: usize) {
        let outer = len + OUTER_HEADERS;
        let count = &mut self.verified_rx_by_size[bucket(outer)];
        *count = count.saturating_add(1);
        self.max_verified_rx_outer_bytes = self.max_verified_rx_outer_bytes.max(Some(outer));
    }
}

#[derive(Clone, Default)]
pub(super) struct Probes {
    sent: u64,
    replies: u64,
    timeouts: u64,
    cancelled: u64,
    last: Option<(Duration, f64)>,
    jitter: Option<f64>,
    // One bit per resolved probe, newest in the low bit.
    recent: u16,
    samples: u32,
    // Small, time-bounded comparison window. A missing RTT is a timeout.
    history: VecDeque<(Duration, Option<f64>)>,
}

impl Probes {
    pub(super) fn sent(&mut self) {
        self.sent = self.sent.saturating_add(1);
    }

    fn resolved(&mut self, sent: Duration, rtt: Option<f64>) {
        if self.history.len() == COMPARISON_WINDOW {
            self.history.pop_front();
        }
        self.history.push_back((sent, rtt));
        self.recent = self.recent << 1 | u16::from(rtt.is_some());
        self.samples = (self.samples + 1).min(u16::BITS);
    }

    pub(super) fn timeout(&mut self, sent: Duration) {
        self.timeouts = self.timeouts.saturating_add(1);
        self.resolved(sent, None);
    }

    pub(super) fn reply(&mut self, sent: Duration, now: Duration) {
        self.replies = self.replies.saturating_add(1);
        let rtt = now.saturating_sub(sent).as_secs_f64() * 1000.0;
        self.resolved(sent, Some(rtt));
        self.jitter = self
            .last
            .filter(|(t, _)| now.saturating_sub(*t) < DIRECT_LIFE)
            .map(|(_, prev)| {
                let delta = (rtt - prev).abs();
                self.jitter.map_or(delta, |j| j + (delta - j) / 16.0)
            });
        self.last = Some((now, rtt));
    }

    pub(super) fn reset(&mut self, pending: bool) {
        if pending {
            self.cancelled = self.cancelled.saturating_add(1);
        }
        self.last = None;
        self.jitter = None;
        self.samples = 0;
        self.recent = 0;
        self.history.clear();
    }

    pub(super) fn snapshot(&self, now: Duration) -> Value {
        let rtt = self
            .last
            .filter(|(t, _)| now.saturating_sub(*t) < DIRECT_LIFE)
            .map(|(_, rtt)| rtt);
        let ratio =
            (self.samples != 0).then(|| self.recent.count_ones() as f64 / self.samples as f64);
        json!({
            "sent_total": self.sent, "reply_total": self.replies, "timeout_total": self.timeouts,
            "cancelled_total": self.cancelled, "response_ratio": ratio, "window_samples": self.samples,
            "rtt_ms": rtt, "jitter_ms": rtt.and(self.jitter),
        })
    }
}

#[derive(Default, Clone, Copy, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Mode {
    Direct,
    #[serde(rename = "peer-relay")]
    PeerRelay,
    Relay,
    #[default]
    Unavailable,
}

#[derive(Clone, Default)]
pub(super) struct Stats {
    pub(super) peer_relay: Option<Traffic>,
    pub(super) peer_relay_probes: Option<Probes>,
    pub(super) peer_relay_verified: bool,
    pub(super) direct: Traffic,
    pub(super) relay: Traffic,
    pub(super) control: Traffic,
    pub(super) probes: Probes,
    pub(super) comparing: bool,
    pub(super) mtu_discovery: Option<super::mtu::Report>,
    pub(super) fec: Option<super::fec::Report>,
    pub(super) relay_probes: Probes,
    pub(super) relay_probe_control: Traffic,
    pub(super) selected: Mode,
    pub(super) direct_verified: bool,
    since: Duration,
    until: Duration,
    switches: u64,
}

impl Stats {
    // Settle elapsed time only up to the last confirmed validity deadline,
    // even if the packet loop was suspended.
    fn settle(&mut self, now: Duration) {
        let elapsed = now.min(self.until).saturating_sub(self.since).as_secs_f64();
        match self.selected {
            Mode::Direct => self.direct.active_seconds += elapsed,
            Mode::Relay => self.relay.active_seconds += elapsed,
            Mode::PeerRelay => {
                if let Some(stats) = &mut self.peer_relay {
                    stats.active_seconds += elapsed;
                }
            }
            Mode::Unavailable => {}
        }
        self.since = now;
    }

    pub(super) fn select(&mut self, mode: Mode, now: Duration, until: Duration) -> bool {
        let previous = self.selected;
        // Most calls are ticks between changes. Settle once per transition.
        if mode == previous && (mode == Mode::Unavailable || now < self.until) {
            self.until = until;
            return false;
        }
        self.settle(now);
        self.until = until;
        self.selected = mode;
        if mode == previous || mode == Mode::Unavailable {
            return false;
        }
        if previous != Mode::Unavailable {
            self.switches = self.switches.saturating_add(1);
        }
        true
    }
}

// The reporter and live adaptive selector use the same bounded comparison.
// It has no access to keys, addresses, packet contents or ACLs.
#[derive(Default)]
struct Quality {
    count: usize,
    replies: usize,
    median: Option<f64>,
}

impl Probes {
    fn quality(&self, now: Duration) -> Quality {
        let mut q = Quality::default();
        let mut values = [0.0; COMPARISON_WINDOW];
        for &(sent, rtt) in &self.history {
            if now.saturating_sub(sent) < Duration::from_secs(18) {
                q.count += 1;
                if let Some(value) = rtt {
                    values[q.replies] = value;
                    q.replies += 1;
                }
            }
        }
        if self
            .last
            .is_some_and(|(t, _)| now.saturating_sub(t) < DIRECT_LIFE)
            && q.count >= 5
            && q.replies >= 3
        {
            values[..q.replies].sort_unstable_by(f64::total_cmp);
            q.median = Some((values[(q.replies - 1) / 2] + values[q.replies / 2]) / 2.0);
        }
        q
    }
}

impl Quality {
    fn compare(&self, r: &Self) -> (Option<Mode>, &'static str) {
        let d = self;
        if let (Some(direct), Some(relay)) = (d.median, r.median) {
            // Compare fractions as integers to preserve exact threshold ties.
            let dr = d.replies * r.count;
            let rr = r.replies * d.count;
            if dr.abs_diff(rr) * 5 >= d.count * r.count {
                if dr > rr && direct <= relay + 10.0 {
                    (Some(Mode::Direct), "response_rate")
                } else if rr > dr && relay <= direct + 10.0 {
                    (Some(Mode::Relay), "response_rate")
                } else {
                    (None, "conflicting")
                }
            } else if dr >= rr && relay - direct >= 15.0 && direct <= 0.8 * relay {
                (Some(Mode::Direct), "latency")
            } else if rr >= dr && direct - relay >= 15.0 && relay <= 0.8 * direct {
                (Some(Mode::Relay), "latency")
            } else {
                (None, "similar")
            }
        } else {
            (None, "insufficient_samples")
        }
    }
}

// Kept in the live route only under signed, locally permitted adaptation.
// A new key or candidate starts from direct-first, without carrying votes.
#[derive(Default)]
pub(super) struct Adaptive {
    evaluated: Option<(Duration, Duration)>,
    consecutive: u8,
    via_relay: bool,
    relay_proof_until: Duration,
    hold_until: Duration,
}

impl Adaptive {
    pub(super) fn preferred_until(&self, now: Duration) -> Option<Duration> {
        (self.via_relay && now < self.relay_proof_until).then_some(self.relay_proof_until)
    }

    pub(super) fn update(
        &mut self,
        stats: &Stats,
        now: Duration,
        both_available: bool,
        size: Option<Mode>,
    ) {
        let relay_until = stats
            .relay_probes
            .last
            .map_or(Duration::ZERO, |(t, _)| t.saturating_add(DIRECT_LIFE));
        if !both_available || now >= relay_until {
            *self = Self::default();
            return;
        }
        // A fresh echo arriving just after a suspend must not revive
        // the votes collected before the previous proof expired.
        if now >= self.relay_proof_until {
            *self = Self::default();
        }
        self.relay_proof_until = relay_until;
        let (Some(&(direct, _)), Some(&(relay, _))) = (
            stats.probes.history.back(),
            stats.relay_probes.history.back(),
        ) else {
            return;
        };
        // Thousands of ticks, one-sided replies and repeat snapshots cannot
        // vote twice. Require a new resolved probe from each path.
        if self
            .evaluated
            .is_some_and(|(d, r)| direct <= d || relay <= r)
        {
            return;
        }
        self.evaluated = Some((direct, relay));
        let d = stats.probes.quality(now);
        let r = stats.relay_probes.quality(now);
        if d.median.is_none() || r.median.is_none() {
            self.consecutive = 0;
            return;
        }
        // Ties return to the signed direct-first baseline after recovery.
        // A freshly proven full-size path takes precedence over small-packet
        // RTT when the other path repeatedly fails larger probes.
        let prefer_relay = size.or_else(|| d.compare(&r).0) == Some(Mode::Relay);
        if prefer_relay == self.via_relay {
            self.consecutive = 0;
            return;
        }
        self.consecutive = self.consecutive.saturating_add(1);
        if self.consecutive >= 2 && now >= self.hold_until {
            self.via_relay = prefer_relay;
            self.hold_until = now.saturating_add(Duration::from_secs(8));
            self.consecutive = 0;
        }
    }
}

impl Stats {
    fn compare(&self, now: Duration, only: bool, registered: bool) -> Value {
        let d = self.probes.quality(now);
        let r = self.relay_probes.quality(now);
        let (candidate, reason) = if only {
            (None, "relay_only")
        } else if !registered || !self.direct_verified {
            (None, "unavailable")
        } else {
            d.compare(&r)
        };
        json!({
            "candidate": candidate, "reason": reason,
            "direct_median_ms": d.median, "relay_median_ms": r.median,
            "direct_samples": d.count, "direct_replies": d.replies,
            "relay_samples": r.count, "relay_replies": r.replies,
        })
    }
}

// Copy only public labels and counters into the worker thread. Never pass a
// route, key, endpoint, packet or nonce to the diagnostics sink.
struct Batch {
    local: String,
    policy: PathPolicy,
    now: Duration,
    elapsed: Duration,
    generation: u64,
    required: u32,
    relay_age: Option<Duration>,
    relay_errors: u64,
    peer_relay_host: Option<super::peer::Totals>,
    peers: Vec<(String, Stats)>,
}

impl Batch {
    fn capture(paths: &Paths, generation: u64, now: Duration, elapsed: Duration) -> Self {
        Self {
            local: paths.local_id.clone(),
            policy: paths.policy,
            now,
            elapsed,
            generation,
            required: nagiori_packet::mtu::required_outer(paths.mtu, ENVELOPE),
            // PONG has no per-PING identifier. ACK and PONG establish only
            // local relay contact, never an end-to-end RTT.
            relay_age: paths.session.as_ref().map(|s| now.saturating_sub(s.alive)),
            relay_errors: paths.relay_control.send_errors_total,
            peer_relay_host: match &paths.peer_role {
                super::peer::Role::Host(host) => Some(host.totals),
                _ => None,
            },
            peers: paths
                .peers
                .values()
                .map(|p| (p.id.clone(), p.stats.clone()))
                .collect(),
        }
    }

    fn write(self, mut sink: impl Write) -> io::Result<()> {
        for (id, mut s) in self.peers {
            s.settle(self.now);
            let row = json!({
                "schema": 1, "generation": self.generation, "elapsed_ms": self.elapsed.as_millis(),
                "local": self.local, "peer": id, "selected": s.selected, "switch_total": s.switches,
                "effective_path_policy": self.policy, "direct_verified": s.direct_verified,
                "peer_relay": s.peer_relay,
                "peer_relay_verified": s.peer_relay_verified,
                "peer_relay_probes": s.peer_relay_probes.as_ref().map(|p| p.snapshot(self.now)),
                "peer_relay_host": self.peer_relay_host,
                "direct": s.direct, "relay": s.relay, "direct_control": s.control,
                "probes": s.probes.snapshot(self.now),
                "relay_probes": s.comparing.then(|| s.relay_probes.snapshot(self.now)),
                "relay_probe_control": s.comparing.then_some(&s.relay_probe_control),
                "comparison": s.comparing.then(|| s.compare(self.now, self.policy == PathPolicy::RelayOnly, self.relay_age.is_some())),
                "required_outer_mtu": self.required,
                "path_mtu_bytes": s.mtu_discovery.as_ref().and_then(|m| m.selected(s.selected)),
                "mtu_discovery": s.mtu_discovery,
                "fec": s.fec,
                "relay_contact_age_ms": self.relay_age.map(|age| age.as_secs_f64() * 1000.0),
                "relay_control_errors_total": self.relay_errors,
            });
            writeln!(sink, "path-stats {row}")?;
        }
        Ok(())
    }
}

/// Keep serialization and slow diagnostics sinks out of the forwarding loop.
/// One pending batch at most. The next batch includes cumulative counts.
pub(crate) struct Reporter {
    tx: SyncSender<Batch>,
    start: Option<Duration>,
    next: Duration,
}

impl Reporter {
    pub(crate) fn new() -> io::Result<Self> {
        let (tx, rx) = mpsc::sync_channel::<Batch>(1);
        std::thread::Builder::new()
            .name("path-stats".into())
            .spawn(move || {
                let mut buf = Vec::new();
                while let Ok(batch) = rx.recv() {
                    buf.clear();
                    if batch.write(&mut buf).is_err() || io::stderr().write_all(&buf).is_err() {
                        break;
                    }
                }
            })?;
        Ok(Self {
            tx,
            start: None,
            next: Duration::ZERO,
        })
    }

    pub(crate) fn sample(&mut self, paths: &Paths, generation: u64, now: Duration) {
        if now < self.next {
            return;
        }
        self.next = now.saturating_add(PROBE_INTERVAL);
        let elapsed = now.saturating_sub(*self.start.get_or_insert(now));
        let _ = self
            .tx
            .try_send(Batch::capture(paths, generation, now, elapsed));
    }
}

#[cfg(test)]
pub(super) fn test_row(paths: &Paths, now: Duration) -> Value {
    let mut buf = Vec::new();
    Batch::capture(paths, 1, now, Duration::ZERO)
        .write(&mut buf)
        .unwrap();
    serde_json::from_slice(buf.strip_prefix(b"path-stats ").unwrap()).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use Duration as D;

    fn comparison_fixture(direct: &[u64], relay: &[u64]) -> (Stats, D) {
        assert_eq!(direct.len(), relay.len());
        let mut s = Stats {
            direct_verified: true,
            ..Stats::default()
        };
        let now = PROBE_INTERVAL * direct.len() as u32;
        s.select(Mode::Direct, D::ZERO, now + DIRECT_LIFE);
        for (p, samples) in [(&mut s.probes, direct), (&mut s.relay_probes, relay)] {
            for (i, &rtt) in samples.iter().enumerate() {
                let sent = PROBE_INTERVAL * i as u32;
                p.sent();
                if rtt == 0 {
                    p.timeout(sent);
                } else {
                    p.reply(sent, sent + D::from_millis(rtt));
                }
            }
        }
        (s, now)
    }

    #[test]
    fn mtu_preference_obeys_hold_and_paired_sample_rules() {
        let mut a = Adaptive::default();
        // Small requests favor direct. Reliable size evidence favors relay.
        for n in 5..=10 {
            let (s, now) = comparison_fixture(&vec![20; n], &vec![55; n]);
            let preferred = if n <= 6 { Mode::Relay } else { Mode::Direct };
            a.update(&s, now, true, Some(preferred));
            a.update(&s, now, true, Some(preferred));
            assert_eq!(a.preferred_until(now).is_some(), (6..10).contains(&n));
        }
    }

    #[test]
    fn adaptive_requires_two_paired_rounds_and_live_relay_proof() {
        let (mut s, now) = comparison_fixture(&[180; 5], &[50; 5]);
        let mut a = Adaptive::default();
        a.update(&s, now, true, None);
        a.update(&s, now, true, None);
        s.relay_probes.sent();
        let echo = now + D::from_millis(50);
        s.relay_probes.reply(now, echo);
        a.update(&s, echo, true, None);
        assert!(a.preferred_until(echo).is_none());
        s.probes.sent();
        let t = now + D::from_millis(180);
        s.probes.reply(now, t);
        a.update(&s, t, true, None);
        assert_eq!(a.preferred_until(t), Some(echo + DIRECT_LIFE));
        assert!(a.preferred_until(echo + DIRECT_LIFE).is_none());

        // A new echo after a pause cannot prolong the old preference.
        let (s, now) = comparison_fixture(&[180; 9], &[50; 9]);
        a.update(&s, now, true, None);
        assert!(a.preferred_until(now).is_none());
        let (s, now) = comparison_fixture(&[180; 10], &[50; 10]);
        a.update(&s, now, true, None);
        assert!(a.preferred_until(now).is_some());
        a.update(&s, now, false, None);
        assert!(a.preferred_until(now).is_none());
    }

    #[test]
    fn adaptive_holds_then_returns_to_direct_when_similar() {
        let mut a = Adaptive::default();
        for n in 5..=10 {
            let (mut s, now) = if n <= 6 {
                comparison_fixture(&vec![180; n], &vec![50; n])
            } else {
                comparison_fixture(&vec![50; n], &vec![50; n])
            };
            if n > 6 {
                s.selected = Mode::Relay;
                assert_eq!(s.compare(now, false, true)["reason"], "similar");
            }
            a.update(&s, now, true, None);
            assert_eq!(a.preferred_until(now).is_some(), (6..10).contains(&n));
        }
    }

    #[test]
    fn comparison_is_advisory_and_resists_rtt_outliers() {
        let (s, now) = comparison_fixture(&[180; 5], &[50, 50, 50, 50, 1500]);
        let result = s.compare(now, false, true);
        assert_eq!(result["candidate"], "relay");
        assert_eq!(result["reason"], "latency");
        assert_eq!(result["relay_median_ms"], 50.0);
        assert_eq!(s.selected, Mode::Direct);
        assert_eq!(s.switches, 0);
        for row in [
            s.compare(now, true, true),
            s.compare(now, false, false),
            s.compare(now + DIRECT_LIFE, false, true),
        ] {
            assert!(row["candidate"].is_null());
        }
        let (s, now) = comparison_fixture(&[40, 40, 50, 50, 60, 60], &[80; 6]);
        let result = s.compare(now, false, true);
        assert_eq!(result["candidate"], "direct");
        assert_eq!(result["direct_median_ms"], 50.0);
        let (s, now) = comparison_fixture(&[130; 5], &[110; 5]);
        assert!(s.compare(now, false, true)["candidate"].is_null());
    }

    #[test]
    fn comparison_needs_recent_successes_on_both_paths() {
        for (d, r) in [
            (&[45; 4][..], &[90; 4][..]),
            (&[0; 8], &[15; 8]),
            (&[0, 0, 0, 40, 40], &[40; 5]),
        ] {
            let (s, now) = comparison_fixture(d, r);
            assert!(s.compare(now, false, true)["candidate"].is_null());
        }
        let (mut s, now) = comparison_fixture(&[0, 30, 30, 30, 30], &[40; 5]);
        assert_eq!(s.compare(now, false, true)["reason"], "response_rate");
        assert_eq!(s.compare(now, false, true)["candidate"], "relay");
        s.relay_probes.reset(false);
        assert!(s.compare(now, false, true)["candidate"].is_null());
        let (s, now) = comparison_fixture(&[0, 30, 30, 30, 30], &[70; 5]);
        assert_eq!(s.compare(now, false, true)["reason"], "conflicting");
        let (s, now) = comparison_fixture(&[0, 0, 35, 35, 35, 35, 35, 35, 35, 35], &[35; 10]);
        assert_eq!(s.compare(now, false, true)["reason"], "similar");
        assert_eq!(s.compare(now, false, true)["direct_samples"], 8);
    }

    #[test]
    fn delivery_and_local_rejection_are_independent() {
        let mut traffic = Traffic::default();
        for outer in [512, 513, 1200, 1201, 1400, 1401, 1433] {
            let n = outer - OUTER_HEADERS;
            assert!(traffic.sent(n, Ok(n)));
        }
        assert!(!traffic.sent(10, Err(io::ErrorKind::WouldBlock.into())));
        assert!(!traffic.sent(10, Ok(9)));
        for len in [1405, 1400, 1405] {
            assert!(!traffic.sent(len, Err(io::Error::from_raw_os_error(MESSAGE_TOO_LONG))));
        }
        assert_eq!(traffic.send_errors_total, 5);
        assert_eq!(traffic.mtu_errors_total, 3);
        assert_eq!(traffic.min_rejected_outer_bytes, Some(1428));
        assert_eq!(traffic.tx_by_size, [1, 2, 2, 2]);
        assert_eq!(traffic.tx_packets_total, 7);
        assert_eq!(traffic.max_tx_outer_bytes, Some(1433));
        assert_eq!(traffic.max_verified_rx_outer_bytes, None);
        traffic.verified_rx(1385 - OUTER_HEADERS);
        assert_eq!(traffic.verified_rx_by_size, [0, 0, 1, 0]);
        assert_eq!(traffic.max_verified_rx_outer_bytes, Some(1385));
    }

    #[test]
    fn direct_window_ages_and_resets_without_losing_totals() {
        let mut p = Probes::default();
        assert!(p.snapshot(D::ZERO)["response_ratio"].is_null());
        for (i, ms) in [10, 30, 34].into_iter().enumerate() {
            let sent = PROBE_INTERVAL * i as u32;
            let now = sent + D::from_millis(ms);
            p.sent();
            p.reply(sent, now);
            assert_eq!(p.snapshot(now)["rtt_ms"], ms as f64);
            assert_eq!(p.jitter, [None, Some(20.0), Some(19.0)][i]);
        }
        p.sent();
        p.timeout(D::ZERO);
        let expired = p.snapshot(D::from_millis(4034) + DIRECT_LIFE);
        assert!(expired["rtt_ms"].is_null() && expired["jitter_ms"].is_null());
        assert_eq!(expired["response_ratio"], 0.75);
        for _ in 0..15 {
            p.sent();
            p.timeout(D::ZERO);
        }
        assert_eq!(p.samples, 16);
        assert_eq!(p.snapshot(D::from_secs(40))["response_ratio"], 0.0);
        p.sent();
        p.reset(true);
        let fresh = p.snapshot(D::from_secs(45));
        assert_eq!(fresh["window_samples"], 0);
        assert!(fresh["response_ratio"].is_null());
        assert_eq!((p.sent, p.replies, p.timeouts, p.cancelled), (20, 3, 16, 1));
    }

    #[test]
    fn duration_excludes_downtime_and_is_capped_after_suspend() {
        let mut s = Stats::default();
        let t = D::from_secs;
        assert!(s.select(Mode::Relay, t(10), t(25)));
        assert!(s.select(Mode::Direct, t(12), t(18)));
        assert!(!s.select(Mode::Direct, t(14), t(20)));
        assert!(s.select(Mode::Relay, t(23), t(25)));
        assert!(!s.select(Mode::Unavailable, t(30), t(30)));
        assert!(s.select(Mode::Direct, t(50), t(56)));
        s.settle(t(51));
        assert_eq!(s.relay.active_seconds, 4.0);
        assert_eq!(s.direct.active_seconds, 9.0);
        assert_eq!(s.switches, 2);
    }
}
