//! Opt-in, single-loss protection outside WireGuard. The operator can
//! forward these frames but cannot authorize parity or sign feedback.
mod codec;
#[cfg(test)]
mod wire_tests;

use super::{
    valid, Addr, Frame, Id, Inbound, Limit, Mode, Peer, Secret, Session, ENVELOPE, FORWARD,
    MAX_BODY, ZERO,
};
use nagiori_packet::mtu::required_outer;
use serde::Serialize;
use std::{net::UdpSocket, time::Duration};

const PARITY: u8 = 26;
const VIA_PARITY: u8 = 27;
const REPORT: u8 = 28;
const VIA_REPORT: u8 = 29;
const INTERVAL: Duration = Duration::from_secs(1);
const FRESH: Duration = Duration::from_secs(3);
const MAX_PARITY: u32 = 128;
const MAX_BYTES: usize = 64 * 1024;

pub(super) fn is_relay(packet: &[u8]) -> bool {
    matches!(packet.get(4), Some(&VIA_PARITY | &VIA_REPORT))
}

pub(super) fn is_direct(kind: u8) -> bool {
    matches!(kind, PARITY | REPORT)
}

#[derive(Clone, Default, Serialize)]
pub(super) struct Report {
    pub(super) group_size: u8,
    parity_sent_total: u64,
    parity_received_total: u64,
    parity_bytes_total: u64,
    recovery_attempts_total: u64,
    recovered_total: u64,
    rejected_total: u64,
    skipped_total: u64,
    send_errors_total: u64,
}

impl Report {
    pub(super) fn result(&mut self, accepted: bool) {
        self.recovery_attempts_total = self.recovery_attempts_total.saturating_add(1);
        if accepted {
            self.recovered_total = self.recovered_total.saturating_add(1);
        } else {
            self.rejected_total = self.rejected_total.saturating_add(1);
        }
    }
}

#[derive(Default)]
struct Quota {
    packets: Limit,
    bytes: usize,
}

impl Quota {
    fn allows(&mut self, now: Duration, size: usize) -> bool {
        if self.packets.second != now.as_secs() {
            self.bytes = 0;
        }
        if size > MAX_BYTES - self.bytes || !self.packets.allows(now, MAX_PARITY) {
            return false;
        }
        self.bytes += size;
        true
    }
}

// Survive candidate changes, re-registration and key rotation.
#[derive(Default)]
pub(super) struct Budget {
    next_report: Duration,
    reports: Limit,
    outgoing: Quota,
    incoming: Quota,
}

// One bitmap per inbound stream. Only originals that passed WireGuard and
// the ACL enter it. Late arrivals can fill holes before the next report.
#[derive(Default)]
struct Receiver {
    mode: Mode,
    index: u32,
    high: u64,
    seen: u64,
    span: u8,
    last: Duration,
    dirty: bool,
    requested: bool,
    decoder: codec::Decoder,
}

impl Receiver {
    fn observe(&mut self, mode: Mode, wg: &[u8], now: Duration) -> Option<Vec<u8>> {
        let (index, counter) = codec::transport(wg)?;
        if self.mode != mode
            || self.index != index
            || now.saturating_sub(self.last) >= FRESH
            || counter.saturating_sub(self.high) >= 64
        {
            *self = Self {
                mode,
                index,
                high: counter,
                ..Self::default()
            };
        }
        if counter > self.high {
            let advance = counter - self.high;
            self.seen <<= advance;
            self.span = (self.span + advance as u8).min(64);
            self.high = counter;
        }
        let age = self.high - counter;
        if age >= 64 {
            return None;
        }
        self.seen |= 1 << age;
        self.span = self.span.max(age as u8 + 1);
        self.last = now;
        self.dirty = true;
        self.decoder.data(wg, now)
    }

    fn feedback(&mut self, now: Duration) -> Option<[u8; 14]> {
        if !self.dirty || self.span < 16 || now.saturating_sub(self.last) >= FRESH {
            return None;
        }
        self.dirty = false;
        let lost = self.span - self.seen.count_ones() as u8;
        let request = protection(self.span, lost) != 0;
        // On clean paths send only a cancellation after a previous request.
        if !request && !self.requested {
            return None;
        }
        self.requested = request;
        let mut bytes = [0; 14];
        bytes[..4].copy_from_slice(&self.index.to_le_bytes());
        bytes[4..12].copy_from_slice(&self.high.to_le_bytes());
        bytes[12] = self.span;
        bytes[13] = lost;
        Some(bytes)
    }
}

fn protection(span: u8, lost: u8) -> u8 {
    let (span, lost) = (u16::from(span), u16::from(lost));
    if lost * 100 >= span * 10 {
        2
    } else if lost * 100 >= span * 3 {
        4
    } else {
        0
    }
}

#[derive(Default)]
struct Sender {
    mode: Mode,
    index: u32,
    first: u64,
    high: u64,
    last: Duration,
    // First successful counter and time in each of the last four seconds.
    // A busy sender must not perpetually refresh delayed reports.
    recent: [Option<(Duration, u64)>; 4],
    report_seq: u64,
    group: u8,
    until: Duration,
    encoder: codec::Encoder,
}

impl Sender {
    fn feedback(&mut self, mode: Mode, frame: &Frame<'_>, now: Duration) {
        let bytes = frame.body;
        if bytes.len() != 14
            || mode != self.mode
            || self.index.to_le_bytes() != bytes[..4]
            || frame.seq <= self.report_seq
            || now.saturating_sub(self.last) >= FRESH
        {
            return;
        }
        let mut counter = [0; 8];
        counter.copy_from_slice(&bytes[4..12]);
        let high = u64::from_le_bytes(counter);
        let span = bytes[12];
        let lost = bytes[13];
        if !(16..=64).contains(&span)
            || lost >= span
            || high > self.high
            || !self
                .recent
                .iter()
                .flatten()
                .any(|&(at, first)| high >= first && now.saturating_sub(at) < FRESH)
            || high
                .checked_sub(u64::from(span - 1))
                .is_none_or(|low| low < self.first)
        {
            return;
        }
        self.report_seq = frame.seq;
        let group = protection(span, lost);
        if group != self.group || now >= self.until {
            self.encoder = Default::default();
        }
        self.group = group;
        self.until = now.saturating_add(FRESH);
    }

    fn active(&self, now: Duration) -> u8 {
        if now < self.until && now.saturating_sub(self.last) < FRESH {
            self.group
        } else {
            0
        }
    }

    fn sent(&mut self, mode: Mode, wg: &[u8], now: Duration) -> Option<Vec<u8>> {
        let (index, counter) = codec::transport(wg)?;
        if self.mode != mode || self.index != index || now.saturating_sub(self.last) >= FRESH {
            *self = Self {
                mode,
                index,
                first: counter,
                ..Self::default()
            };
        }
        let bucket = now.as_secs() as usize % self.recent.len();
        if self.recent[bucket].is_none_or(|(at, _)| at.as_secs() != now.as_secs()) {
            self.recent[bucket] = Some((now, counter));
        }
        self.high = self.high.max(counter);
        self.last = now;
        self.encoder.push(wg, self.active(now), now)
    }
}

pub(super) struct Channel {
    key: Secret,
    sequence: Session,
    tx: Sender,
    rx: Receiver,
    cap: usize,
}

impl Channel {
    pub(super) fn new(key: Secret, mtu: u16) -> Self {
        Self {
            key,
            sequence: Session::new(ZERO, Duration::ZERO),
            tx: Sender::default(),
            rx: Receiver::default(),
            cap: required_outer(mtu, ENVELOPE) as usize,
        }
    }

    // Never reopen the pair's authenticated replay window on a path change.
    pub(super) fn invalidate(&mut self, mode: Mode) {
        if self.rx.mode == mode {
            self.rx = Default::default();
        }
        if self.tx.mode == mode {
            self.tx = Default::default();
        }
    }

    pub(super) fn select(&mut self, mode: Mode, now: Duration) -> u8 {
        if self.tx.mode != mode {
            self.tx = Default::default();
        }
        self.tx.active(now)
    }

    pub(super) fn original(&mut self, mode: Mode, wg: &[u8], now: Duration) -> Option<Vec<u8>> {
        if mode == Mode::PeerRelay {
            self.rx = Default::default();
            return None;
        }
        self.rx.observe(mode, wg, now)
    }
}

// A caller supplies only a verified direct socket or the signed relay
// with its live session. Nothing on the wire can name a third destination.
pub(super) struct Link<'a> {
    pub socket: &'a UdpSocket,
    pub to: Addr,
    pub me: Id,
    pub peer: Id,
    pub relay: Option<(&'a mut Session, &'a Secret)>,
}

impl Link<'_> {
    fn mode(&self) -> Mode {
        if self.relay.is_some() {
            Mode::Relay
        } else {
            Mode::Direct
        }
    }

    fn size(&self, body: &[u8]) -> usize {
        body.len() + usize::from(ENVELOPE) * if self.relay.is_some() { 2 } else { 1 }
    }

    fn send(self, channel: &mut Channel, report: &mut Report, body: &[u8], parity: bool) {
        let kind = match (self.relay.is_some(), parity) {
            (false, false) => REPORT,
            (true, false) => VIA_REPORT,
            (false, true) => PARITY,
            (true, true) => VIA_PARITY,
        };
        let size = self.size(body);
        let frame = channel.sequence.frame(kind, self.me, self.peer, body);
        let result = if let Some((session, ticket)) = self.relay {
            frame
                .encode(&mut [0; MAX_BODY], &channel.key)
                .and_then(|inner| {
                    session.frame(FORWARD, self.me, self.peer, inner).send(
                        self.socket,
                        self.to,
                        ticket,
                    )
                })
        } else {
            frame.send(self.socket, self.to, &channel.key)
        };
        if !matches!(result, Ok(n) if n == size) {
            report.send_errors_total = report.send_errors_total.saturating_add(1);
        } else if parity {
            report.parity_sent_total = report.parity_sent_total.saturating_add(1);
            report.parity_bytes_total = report.parity_bytes_total.saturating_add(size as u64);
        }
    }
}

impl Peer {
    pub(super) fn fec_sent(&mut self, link: Link<'_>, wg: &[u8], now: Duration) {
        let (Some(c), Some(stats)) = (
            self.route.as_mut().and_then(|r| r.fec.as_mut()),
            &mut self.stats.fec,
        ) else {
            return;
        };
        let mode = link.mode();
        let Some(body) = c.tx.sent(mode, wg, now) else {
            return;
        };
        let size = link.size(&body);
        let cap = self
            .stats
            .mtu_discovery
            .as_ref()
            .and_then(|m| m.selected(mode))
            .map_or(c.cap, |outer| usize::from(outer).min(c.cap));
        if size + 28 > cap || !self.fec_budget.outgoing.allows(now, size) {
            stats.skipped_total = stats.skipped_total.saturating_add(1);
            return;
        }
        link.send(c, stats, &body, true);
    }

    pub(super) fn fec_tick(&mut self, mut link: Link<'_>, now: Duration) {
        let Some(route) = self.route.as_mut() else {
            return;
        };
        let direct = route.direct(now);
        let (Some(c), Some(stats)) = (&mut route.fec, &mut self.stats.fec) else {
            return;
        };
        c.rx.decoder.expire(now);
        if now < self.fec_budget.next_report {
            return;
        }
        match (c.rx.mode, direct) {
            (Mode::Direct, Some(remote)) => {
                link.to = remote;
                link.relay = None;
            }
            (Mode::Relay, _) if link.relay.is_some() => {}
            _ => return,
        }
        if let Some(body) = c.rx.feedback(now) {
            self.fec_budget.next_report = now.saturating_add(INTERVAL);
            link.send(c, stats, &body, false);
        }
    }

    // Called after validating the transport address, path and key lifetime.
    pub(super) fn receive_fec(
        &mut self,
        mode: Mode,
        me: Id,
        src: Id,
        packet: &[u8],
        now: Duration,
    ) -> Option<Inbound> {
        let c = self.route.as_mut()?.fec.as_mut()?;
        let stats = self.stats.fec.as_mut()?;
        let f = Frame::parse(packet)?;
        let parity = match (mode, f.kind) {
            (Mode::Direct, PARITY) | (Mode::Relay, VIA_PARITY) => true,
            (Mode::Direct, REPORT) | (Mode::Relay, VIA_REPORT) => false,
            _ => return None,
        };
        if f.src != src
            || f.dst != me
            || f.nonce != ZERO
            || !valid(packet, &c.key)
            || !c.sequence.rx.accept(f.seq)
        {
            return None;
        }
        if !parity {
            if self.fec_budget.reports.allows(now, 2) {
                c.tx.feedback(mode, &f, now);
            }
            return None;
        }
        let size = packet.len()
            + if mode == Mode::Relay {
                usize::from(ENVELOPE)
            } else {
                0
            };
        if c.rx.mode != mode || size + 28 > c.cap || !self.fec_budget.incoming.allows(now, size) {
            return None;
        }
        stats.parity_received_total = stats.parity_received_total.saturating_add(1);
        let wg = c.rx.decoder.parity(f.body, now)?;
        Some(Inbound::Recovery(self.endpoint, wg))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay::path::{identity, PathKeys, PathPolicy, Paths};
    use zeroize::Zeroizing;

    const NOW: Duration = Duration::from_secs(10);

    fn data(counter: u64) -> [u8; 96] {
        let mut wg = [0; 96];
        wg[0] = 4;
        wg[4] = 1;
        wg[8..16].copy_from_slice(&counter.to_le_bytes());
        wg
    }

    fn frame(kind: u8, seq: u64, body: &[u8]) -> Frame<'_> {
        Frame {
            kind,
            src: identity("server"),
            dst: identity("admin"),
            seq,
            nonce: ZERO,
            body,
        }
    }

    #[test]
    fn reordered_originals_close_holes_and_clean_paths_go_quiet() {
        let mut rx = Receiver::default();
        for i in (0..16).filter(|&i| i != 5) {
            rx.observe(Mode::Direct, &data(i), NOW);
        }
        rx.observe(Mode::Direct, &data(5), NOW);
        assert!(rx.feedback(NOW).is_none());
        for i in 17..64 {
            rx.observe(Mode::Direct, &data(i), NOW);
        }
        assert!(rx.feedback(NOW).is_none()); // 1/64
        rx.observe(Mode::Direct, &data(65), NOW);
        let report = rx.feedback(NOW).unwrap();
        assert_eq!(&report[12..], &[64, 2]);
        assert_eq!(protection(64, 2), 4);
        assert!(rx.feedback(NOW).is_none());
        rx.observe(Mode::Direct, &data(72), NOW);
        assert_eq!(rx.feedback(NOW).unwrap()[13], 8);
        assert_eq!(protection(64, 8), 2);
        for i in 73..137 {
            rx.observe(Mode::Direct, &data(i), NOW);
        }
        assert_eq!(rx.feedback(NOW).unwrap()[13], 0);
        rx.observe(Mode::Direct, &data(137), NOW);
        assert!(rx.feedback(NOW).is_none());
        rx.observe(Mode::Relay, &data(150), NOW);
        assert_eq!(rx.span, 1);
        rx.observe(Mode::Relay, &data(u64::MAX), NOW);
        assert_eq!(rx.span, 1);
    }

    #[test]
    fn delayed_reports_cannot_turn_parity_back_on() {
        let mut tx = Sender::default();
        let mut rx = Receiver::default();
        for i in 0..20 {
            assert!(tx.sent(Mode::Relay, &data(i), NOW).is_none());
            if i != 8 && i != 10 {
                rx.observe(Mode::Relay, &data(i), NOW);
            }
        }
        let report = rx.feedback(NOW).unwrap();
        for invalid in [&report[..12], &[255; 14], &[0; 14]] {
            tx.feedback(Mode::Relay, &frame(VIA_REPORT, 1, invalid), NOW);
        }
        let request = frame(VIA_REPORT, 2, &report);
        tx.feedback(Mode::Direct, &request, NOW);
        assert_eq!(tx.active(NOW), 0);
        tx.feedback(Mode::Relay, &request, NOW);
        assert_eq!(tx.active(NOW), 2);
        let mut clean = report;
        clean[13] = 0;
        tx.feedback(Mode::Relay, &frame(VIA_REPORT, 1, &clean), NOW);
        assert_eq!(tx.active(NOW), 2);
        assert!(tx.sent(Mode::Relay, &data(20), NOW).is_none());
        assert!(tx.sent(Mode::Relay, &data(21), NOW).is_some());
        tx.sent(Mode::Relay, &data(22), NOW + INTERVAL);
        let later = NOW + FRESH;
        tx.feedback(Mode::Relay, &frame(VIA_REPORT, 3, &report), later);
        assert_eq!(tx.active(later), 0);
        assert!(tx.sent(Mode::Relay, &data(23), later).is_none());
    }

    #[test]
    fn outgoing_switch_does_not_revoke_the_inbound_direction() {
        let mut c = Channel::new(Zeroizing::new([9; 32]), 1280);
        c.original(Mode::Direct, &data(5), NOW);
        c.tx.sent(Mode::Direct, &data(2), NOW);
        c.tx.group = 4;
        c.tx.until = NOW + FRESH;
        assert_eq!(c.select(Mode::Direct, NOW), 4);
        assert_eq!(c.select(Mode::PeerRelay, NOW), 0);
        assert_eq!(c.rx.mode, Mode::Direct);
        assert_eq!(c.select(Mode::Direct, NOW), 0);
        c.original(Mode::PeerRelay, &data(6), NOW);
        assert_eq!(c.rx.mode, Mode::Unavailable);
    }

    #[test]
    fn quotas_bound_both_large_and_small_packets() {
        let mut q = Quota::default();
        for _ in 0..MAX_PARITY {
            assert!(q.allows(NOW, 128));
        }
        assert!(!q.allows(NOW, 128));
        for _ in 0..64 {
            assert!(q.allows(NOW + INTERVAL, 1024));
        }
        assert!(!q.allows(NOW + INTERVAL, 1));
        assert!(!q.allows(NOW + 2 * INTERVAL, usize::MAX));
        assert!(q.allows(NOW + 2 * INTERVAL, 128));
    }

    fn keys(probe: u8, fec: u8) -> PathKeys {
        PathKeys {
            probe: Zeroizing::new([probe; 32]),
            fec: Some(Zeroizing::new([fec; 32])),
            peer_key: None,
            relay_probe: None,
            mtu_probe: None,
        }
    }

    #[test]
    fn parity_requires_pair_authentication_path_binding_and_fresh_sequence() -> anyhow::Result<()> {
        let mut net: nagiori_policy::Network =
            serde_json::from_str(include_str!("../../../crates/policy/examples/network.json"))?;
        net.mtu = 1280;
        let mut paths = Paths::new(
            "192.0.2.1:5555".parse()?,
            "admin",
            [1; 32],
            &net,
            PathPolicy::RelayAllowed,
        )?;
        let me = paths.me;
        let src = identity("server");
        assert!(paths
            .install_keys("server", keys(3, 1), NOW + FRESH)
            .is_err());
        assert!(paths
            .install_keys("server", keys(3, 3), NOW + FRESH)
            .is_err());
        paths.install_keys("server", keys(3, 9), NOW + FRESH)?;
        let mut encoder = codec::Encoder::default();
        encoder.push(&data(1), 2, NOW);
        let body = encoder.push(&data(2), 2, NOW).unwrap();
        let mut buf = [0; super::super::MAX_PACKET];
        let bytes = frame(VIA_PARITY, 1, &body).encode(&mut buf, &Zeroizing::new([9; 32]))?;
        let mut bad = bytes.to_vec();
        bad[62] ^= 1;
        let peer = paths.peers.get_mut(&src).unwrap();
        let route = peer.route.as_mut().unwrap();
        route
            .fec
            .as_mut()
            .unwrap()
            .original(Mode::Relay, &data(2), NOW);
        assert!(peer.receive_fec(Mode::Relay, me, src, &bad, NOW).is_none());
        assert!(peer
            .receive_fec(Mode::Relay, me, identity("laptop"), bytes, NOW)
            .is_none());
        assert!(peer
            .receive_fec(Mode::Direct, me, src, bytes, NOW)
            .is_none());
        assert_eq!(
            peer.receive_fec(Mode::Relay, me, src, bytes, NOW),
            Some(Inbound::Recovery(peer.endpoint, data(1).to_vec()))
        );
        assert!(peer.receive_fec(Mode::Relay, me, src, bytes, NOW).is_none());
        peer.cancel_measurement();
        paths.install_keys("server", keys(3, 9), NOW + FRESH)?;
        let peer = paths.peers.get_mut(&src).unwrap();
        let c = peer.route.as_mut().unwrap().fec.as_mut().unwrap();
        c.original(Mode::Relay, &data(2), NOW);
        assert!(peer.receive_fec(Mode::Relay, me, src, bytes, NOW).is_none());
        paths.install_keys("server", keys(4, 8), NOW + FRESH)?;
        let peer = paths.peers.get_mut(&src).unwrap();
        let c = peer.route.as_mut().unwrap().fec.as_mut().unwrap();
        assert_eq!(c.rx.span, 0);
        c.original(Mode::Relay, &data(2), NOW);
        assert!(peer.receive_fec(Mode::Relay, me, src, bytes, NOW).is_none());
        assert_eq!(peer.stats.fec.as_ref().unwrap().parity_received_total, 1);
        assert_eq!(peer.fec_budget.incoming.packets.count, 1);
        Ok(())
    }
}
