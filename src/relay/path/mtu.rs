//! Authenticated, directional IPv4 size probes for established MSP1 paths.
//! The peer acknowledges the received size in a short reply. The reverse
//! path does not need to carry the large datagram. Never inject into TUN.
use super::{
    discovery::Search, random, valid, Addr, Frame, Id, Mode, Secret, Session, ViaRelay, ENVELOPE,
    FORWARD, MAX_BODY, ZERO,
};
use nagiori_packet::mtu::{max_inner, required_outer};
use serde::Serialize;
use std::{io, net::UdpSocket, time::Duration};

const PROBE: u8 = 16;
const ACK: u8 = 17;
const VIA_PROBE: u8 = 18;
const VIA_ACK: u8 = 19;
// Separate outer kinds ensure old relays cannot silently forward a size
// probe without requesting DF on the second leg.
pub(super) const FORWARD_DF: u8 = 20;
pub(super) const DELIVERY_DF: u8 = 21;
const INTERVAL: Duration = Duration::from_secs(1);
const HEADERS: u16 = 20 + 8;
const MIN_OUTER: u16 = 729;
const MAX_OUTER: u16 = 1433;

pub(super) fn is_direct(kind: u8) -> bool {
    matches!(kind, PROBE | ACK)
}

fn grid(outer: u16, cap: u16) -> bool {
    (MIN_OUTER..=cap).contains(&outer) && (outer - MIN_OUTER).is_multiple_of(16)
}

// The relay cannot authenticate the inner probe. Check the cheap shape
// constraints and budget before spending an extra DF send on this path.
pub(super) fn forwardable(outer: &Frame<'_>) -> bool {
    Frame::parse(outer.body).is_some_and(|inner| {
        inner.kind == VIA_PROBE
            && inner.src == outer.src
            && inner.dst == outer.dst
            && inner.nonce != ZERO
            && probe_size(&inner, true, MAX_OUTER).is_some()
    })
}

fn probe_size(frame: &Frame<'_>, relayed: bool, cap: u16) -> Option<u16> {
    let size = u16::from_be_bytes(frame.body.get(..2)?.try_into().ok()?);
    let headers = HEADERS + if relayed { 2 * ENVELOPE } else { ENVELOPE };
    (grid(size, cap)
        && frame.body.len() + usize::from(headers) == usize::from(size)
        && frame.body[2..].iter().all(|&b| b == 0))
    .then_some(size)
}

// A local rejection is an observation. Failure to restore the shared
// socket's mode is fatal and propagates separately to the UDP loop.
pub(super) enum Outcome {
    Sent,
    TooLarge,
    Failed,
}

impl Frame<'_> {
    fn send_outcome(&self, socket: &UdpSocket, to: Addr, key: &Secret) -> Outcome {
        match self.send(socket, to, key) {
            Ok(n) if n == usize::from(ENVELOPE) + self.body.len() => Outcome::Sent,
            Err(e) if e.raw_os_error() == Some(super::stats::MESSAGE_TOO_LONG) => Outcome::TooLarge,
            _ => Outcome::Failed,
        }
    }

    // The UDP loop is the only sender on its socket. Restore the original
    // mode even if send_to fails. PROBE sets DF and ignores stale PMTU cache.
    #[cfg(target_os = "linux")]
    pub(super) fn send_df(
        &self,
        socket: &UdpSocket,
        to: Addr,
        key: &Secret,
    ) -> io::Result<Outcome> {
        use rustix::net::sockopt::{ip_mtu_discover, set_ip_mtu_discover, Ipv4PathMtuDiscovery};
        let Ok(saved) = ip_mtu_discover(socket) else {
            return Ok(Outcome::Failed);
        };
        if set_ip_mtu_discover(socket, Ipv4PathMtuDiscovery::PROBE).is_err() {
            return Ok(Outcome::Failed);
        }
        let outcome = self.send_outcome(socket, to, key);
        rustix::io::retry_on_intr(|| set_ip_mtu_discover(socket, saved))?;
        Ok(outcome)
    }

    #[cfg(not(target_os = "linux"))]
    pub(super) fn send_df(&self, _: &UdpSocket, _: Addr, _: &Secret) -> io::Result<Outcome> {
        Ok(Outcome::Failed)
    }
}

#[derive(Default, Clone, Serialize)]
pub(super) struct Report {
    direct: Observation,
    relay: Observation,
}

#[derive(Default, Clone, Serialize)]
struct Observation {
    state: &'static str,
    confirmed_outer_bytes: Option<u16>,
    confirmed_inner_bytes: Option<u16>,
    sent_total: u64,
    ack_total: u64,
    timeout_total: u64,
    send_errors_total: u64,
    mtu_errors_total: u64,
}

impl Observation {
    fn update(&mut self, search: Option<&Search>, inner: u16, now: Duration) {
        self.state = search.map_or("unavailable", |s| s.state(now));
        self.confirmed_outer_bytes = search.and_then(|s| s.confirmed(now));
        self.confirmed_inner_bytes = self
            .confirmed_outer_bytes
            .and_then(|n| max_inner(u32::from(n), ENVELOPE, inner));
    }
}

impl Report {
    pub(super) fn selected(&self, mode: Mode) -> Option<u16> {
        match mode {
            Mode::Direct => self.direct.confirmed_outer_bytes,
            Mode::Relay => self.relay.confirmed_outer_bytes,
            Mode::PeerRelay | Mode::Unavailable => None,
        }
    }

    pub(super) fn refresh(
        &mut self,
        channel: Option<&Channel>,
        now: Duration,
        direct: bool,
        registered: bool,
    ) {
        let inner = channel.map_or(0, |c| c.inner);
        self.direct.update(
            channel.filter(|_| direct).map(|c| &c.direct.search),
            inner,
            now,
        );
        self.relay.update(
            channel.filter(|_| registered).map(|c| &c.relay.search),
            inner,
            now,
        );
    }
}

// Per-peer pacing survives rekeying, changes of candidate and registration.
#[derive(Default)]
pub(super) struct Budget {
    direct: Pacing,
    relay: Pacing,
}

#[derive(Default)]
struct Pacing {
    next: Duration,
    next_ack: Duration,
}

struct Direction {
    search: Search,
    pending: Option<(Id, u16)>,
}

impl Direction {
    fn new(inner: u16) -> Self {
        Self {
            search: Search::new(inner),
            pending: None,
        }
    }

    fn reset(&mut self) {
        self.pending = None;
        self.search.reset();
    }
}

pub(super) struct Channel {
    key: Secret,
    sequence: Session,
    direct: Direction,
    relay: Direction,
    inner: u16,
    cap: u16,
}

pub(super) enum Hop<'a> {
    Direct(&'a UdpSocket, Addr),
    Relay(ViaRelay<'a>),
}

impl Hop<'_> {
    fn send(&mut self, frame: Frame<'_>, key: &Secret) -> io::Result<Outcome> {
        match self {
            Self::Direct(socket, to) if frame.kind == PROBE => frame.send_df(socket, *to, key),
            Self::Direct(socket, to) => Ok(frame.send_outcome(socket, *to, key)),
            Self::Relay(via) => {
                let mut bytes = [0; MAX_BODY];
                let body = frame.encode(&mut bytes, key)?;
                let probe = frame.kind == VIA_PROBE;
                let kind = if probe { FORWARD_DF } else { FORWARD };
                let packet = via.session.frame(kind, via.local, frame.dst, body);
                if probe {
                    packet.send_df(via.socket, via.server, via.ticket)
                } else {
                    Ok(packet.send_outcome(via.socket, via.server, via.ticket))
                }
            }
        }
    }
}

impl Channel {
    pub(super) fn new(key: Secret, inner: u16) -> Self {
        Self {
            key,
            sequence: Session::new(ZERO, Duration::ZERO),
            direct: Direction::new(inner),
            relay: Direction::new(inner),
            inner,
            cap: required_outer(inner, ENVELOPE) as u16,
        }
    }

    pub(super) fn reset_direct(&mut self) {
        self.direct.reset();
    }

    pub(super) fn reset_relay(&mut self) {
        self.relay.reset();
    }

    pub(super) fn revalidate(&mut self, mode: Mode, now: Duration) {
        match mode {
            Mode::Direct => self.direct.search.revalidate(now),
            Mode::Relay => self.relay.search.revalidate(now),
            Mode::PeerRelay | Mode::Unavailable => (),
        }
    }

    pub(super) fn preference(&self, now: Duration) -> Option<Mode> {
        let d = &self.direct.search;
        let r = &self.relay.search;
        if d.limited(now) && r.confirmed(now) == Some(self.cap) {
            Some(Mode::Relay)
        } else if r.limited(now) && d.confirmed(now) == Some(self.cap) {
            Some(Mode::Direct)
        } else {
            None
        }
    }

    pub(super) fn tick(
        &mut self,
        ctx: Context<'_>,
        mut hop: Hop<'_>,
        target: Id,
    ) -> io::Result<()> {
        let relayed = matches!(hop, Hop::Relay(_));
        let Context {
            local,
            now,
            budget,
            report,
        } = ctx;
        let (path, pace, counts, kind, overhead) = if relayed {
            (
                &mut self.relay,
                &mut budget.relay,
                &mut report.relay,
                VIA_PROBE,
                HEADERS + 2 * ENVELOPE,
            )
        } else {
            (
                &mut self.direct,
                &mut budget.direct,
                &mut report.direct,
                PROBE,
                HEADERS + ENVELOPE,
            )
        };
        if now < pace.next {
            return Ok(());
        }
        if let Some((_, outer)) = path.pending.take() {
            counts.timeout_total = counts.timeout_total.saturating_add(1);
            path.search.timeout(outer, now);
        }
        let Some(outer) = path.search.target(now) else {
            return Ok(());
        };
        pace.next = now.saturating_add(INTERVAL);
        let Ok(nonce) = random() else { return Ok(()) };
        let mut padding = [0; MAX_BODY];
        padding[..2].copy_from_slice(&outer.to_be_bytes());
        let mut request = self.sequence.frame(
            kind,
            local,
            target,
            &padding[..usize::from(outer - overhead)],
        );
        request.nonce = nonce;
        let outcome = hop.send(request, &self.key)?;
        if matches!(outcome, Outcome::Sent) {
            counts.sent_total = counts.sent_total.saturating_add(1);
            path.pending = Some((nonce, outer));
        } else {
            counts.send_errors_total = counts.send_errors_total.saturating_add(1);
            if matches!(outcome, Outcome::TooLarge) {
                counts.mtu_errors_total = counts.mtu_errors_total.saturating_add(1);
                path.search.too_large(outer, now);
            }
        }
        Ok(())
    }

    // Caller verifies the exact source, destination, live path and enclosing
    // registration. No reply may cross between direct and relayed channels.
    pub(super) fn receive(&mut self, ctx: Context<'_>, mut hop: Hop<'_>, packet: &[u8], kind: u8) {
        let Some(frame) = Frame::parse(packet) else {
            return;
        };
        if frame.kind != kind
            || frame.dst != ctx.local
            || frame.nonce == ZERO
            || !valid(packet, &self.key)
        {
            return;
        }
        let relayed = matches!(hop, Hop::Relay(_));
        let Context {
            local,
            now,
            budget,
            report,
        } = ctx;
        let (path, pace, counts, probe, ack) = if relayed {
            (
                &mut self.relay,
                &mut budget.relay,
                &mut report.relay,
                VIA_PROBE,
                VIA_ACK,
            )
        } else {
            (
                &mut self.direct,
                &mut budget.direct,
                &mut report.direct,
                PROBE,
                ACK,
            )
        };
        if frame.kind == probe {
            let Some(outer) = probe_size(&frame, relayed, self.cap) else {
                return;
            };
            if !self.sequence.rx.accept(frame.seq) || now < pace.next_ack {
                return;
            }
            pace.next_ack = now.saturating_add(INTERVAL / 2);
            let bytes = outer.to_be_bytes();
            let mut reply = self.sequence.frame(ack, local, frame.src, &bytes);
            reply.nonce = frame.nonce;
            let _ = hop.send(reply, &self.key);
        } else if frame.kind == ack {
            let Some((nonce, outer)) = path.pending else {
                return;
            };
            if frame.nonce == nonce
                && frame.body == outer.to_be_bytes()
                && now < pace.next
                && self.sequence.rx.accept(frame.seq)
            {
                path.pending = None;
                counts.ack_total = counts.ack_total.saturating_add(1);
                path.search.success(outer, now);
            }
        }
    }
}

pub(super) struct Context<'a> {
    pub local: Id,
    pub now: Duration,
    pub budget: &'a mut Budget,
    pub report: &'a mut Report,
}

pub(super) fn relay_kind(outer: &Frame<'_>) -> Option<u8> {
    if !matches!(outer.kind, DELIVERY_DF | super::DELIVERY) || !outer.body.starts_with(super::MAGIC)
    {
        return None;
    }
    let inner = Frame::parse(outer.body)?;
    if inner.src != outer.src || inner.dst != outer.dst {
        return None;
    }
    match (outer.kind, inner.kind) {
        (DELIVERY_DF, VIA_PROBE) => Some(VIA_PROBE),
        (super::DELIVERY, VIA_ACK) => Some(VIA_ACK),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeroize::Zeroizing;

    #[test]
    fn probes_match_the_padded_budget_and_relay_requires_exact_shape() {
        let key = Zeroizing::new([9; 32]);
        for inner in 576..=1280 {
            let outer = required_outer(inner, ENVELOPE) as u16;
            assert!(grid(outer, MAX_OUTER));
            assert!(!grid(outer - 1, MAX_OUTER));
            assert!(!grid(outer, outer - 1));
            let mut padding = vec![0; usize::from(outer - HEADERS - 2 * ENVELOPE)];
            padding[..2].copy_from_slice(&outer.to_be_bytes());
            let request = Frame {
                kind: VIA_PROBE,
                src: [1; 16],
                dst: [2; 16],
                nonce: [3; 16],
                seq: 1,
                body: &padding,
            };
            assert_eq!(probe_size(&request, true, outer), Some(outer));
            assert!(probe_size(&request, false, outer).is_none());
            assert!(probe_size(&request, true, outer - 1).is_none());
            let mut bytes = [0; MAX_BODY];
            let encoded = request.encode(&mut bytes, &key).unwrap();
            let mut envelope = Frame {
                kind: DELIVERY_DF,
                src: request.src,
                dst: request.dst,
                body: encoded,
                seq: 1,
                nonce: [4; 16],
            };
            assert!(forwardable(&envelope));
            assert_eq!(relay_kind(&envelope), Some(VIA_PROBE));
            envelope.kind = super::super::DELIVERY;
            assert_eq!(relay_kind(&envelope), None);
            envelope.src = ZERO;
            assert!(!forwardable(&envelope));
            padding[2] = 1;
            let bad = Frame {
                body: &padding,
                kind: VIA_PROBE,
                src: [1; 16],
                dst: [2; 16],
                nonce: [3; 16],
                seq: 1,
            };
            assert!(probe_size(&bad, true, MAX_OUTER).is_none());
        }
    }

    #[test]
    fn size_preference_requires_a_fresh_full_alternate_and_a_proven_smaller_size() {
        let now = INTERVAL;
        let mut c = Channel::new(Zeroizing::new([7; 32]), 1280);
        c.direct.search.success(MIN_OUTER, now);
        c.relay.search.success(MIN_OUTER, now);
        c.relay.search.success(MAX_OUTER, now);
        assert_eq!(c.preference(now), None);
        for _ in 0..2 {
            c.direct.search.timeout(MAX_OUTER, now);
            assert_eq!(c.preference(now), None);
        }
        c.direct.search.timeout(MAX_OUTER, now);
        assert_eq!(c.preference(now), Some(Mode::Relay));
        std::mem::swap(&mut c.direct, &mut c.relay);
        assert_eq!(c.preference(now), Some(Mode::Direct));
        assert_eq!(c.preference(now + Duration::from_secs(30)), None);
        c.reset_direct();
        assert_eq!(c.preference(now), None);
    }
}
