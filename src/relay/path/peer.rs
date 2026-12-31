//! One signed, opt-in forwarding peer. Both hops are already verified direct
//! paths. Only the two endpoints can answer the inner reachability challenge
//! or decrypt a WireGuard datagram. No addresses are carried on the wire.
use super::{
    identity, random, stats::Probes, valid, Addr, Frame, Id, PathPolicy, Paths, Secret, Session,
    Traffic, DIRECT_LIFE, ENVELOPE, MAX_BODY, PROBE_INTERVAL, ZERO,
};
use crate::auto::{PeerRelay, PEER_RELAY_RATE};
use anyhow::{ensure, Result};
use serde::Serialize;
use std::{collections::BTreeMap, net::UdpSocket, time::Duration};

pub(super) const FORWARD: u8 = 22;
pub(super) const DELIVERY: u8 = 23;
const PROBE: u8 = 24;
const ECHO: u8 = 25;
const CHECK_BYTES: usize = ENVELOPE as usize;

#[derive(Default, Clone, Copy)]
pub(crate) struct PeerOptions {
    pub host_limit: Option<u32>,
    pub disabled: bool,
}

#[derive(Default)]
pub(super) enum Role {
    #[default]
    Off,
    Client(Id),
    Host(Host),
}

#[derive(Default, Clone, Copy, Serialize)]
pub(super) struct Totals {
    limit_bytes_per_second: u32,
    forwarded_packets_total: u64,
    forwarded_bytes_total: u64,
    quota_drops_total: u64,
    send_errors_total: u64,
}

pub(super) struct Host {
    pub(super) totals: Totals,
    window: u64,
    spent: u32,
}

impl Host {
    fn new(limit: u32) -> Self {
        Self {
            totals: Totals {
                limit_bytes_per_second: limit,
                ..Totals::default()
            },
            window: 0,
            spent: 0,
        }
    }

    // Charge the complete IPv4 packet, even for control or a local send
    // error. All pairs share this budget. Key rotation cannot refill it.
    fn reserve(&mut self, now: Duration, bytes: u32) -> bool {
        if self.window < now.as_secs() {
            self.window = now.as_secs();
            self.spent = 0;
        }
        if bytes
            > self
                .totals
                .limit_bytes_per_second
                .saturating_sub(self.spent)
        {
            self.totals.quota_drops_total = self.totals.quota_drops_total.saturating_add(1);
            return false;
        }
        self.spent += bytes;
        true
    }
}

// Hop frames and end-to-end checks have distinct message types. A pair
// participates in only one of these roles in any signed generation.
pub(super) struct Channel {
    key: Secret,
    sequence: Session,
    pending: Option<(Id, Duration)>,
    proof: Duration,
    host_until: Duration,
    // At the forwarding host, destinations recently requested by this
    // authenticated source. Keys can only be existing signed members.
    requests: BTreeMap<Id, Duration>,
}

impl Channel {
    pub(super) fn new(key: Secret) -> Self {
        Self {
            key,
            sequence: Session::new(ZERO, Duration::ZERO),
            pending: None,
            proof: Duration::ZERO,
            host_until: Duration::ZERO,
            requests: BTreeMap::new(),
        }
    }

    pub(super) fn until(&self, now: Duration) -> Option<Duration> {
        let until = self.proof.min(self.host_until);
        (now < until).then_some(until)
    }

    pub(super) fn reset(&mut self, stats: &mut Probes) {
        if self.host_until != Duration::ZERO || self.pending.is_some() {
            stats.reset(self.pending.take().is_some());
        }
        self.host_until = Duration::ZERO;
        self.proof = Duration::ZERO;
        // Preserve the replay window until a new key is installed.
    }

    // Dropping a verified hop ends that endpoint's previous opt-ins.
    // The replay window still belongs to the same authenticated key.
    pub(super) fn reset_requests(&mut self) {
        self.requests.clear();
    }

    fn accept(&mut self, packet: &[u8], f: &Frame<'_>) -> bool {
        valid(packet, &self.key) && self.sequence.rx.accept(f.seq)
    }

    fn check(&mut self, kind: u8, src: Id, dst: Id, challenge: Id) -> Option<[u8; CHECK_BYTES]> {
        // Outer forwarding frames have a reserved zero field. Inner probes
        // and echoes always carry a nonzero endpoint challenge.
        if challenge == ZERO {
            return None;
        }
        let mut frame = self.sequence.frame(kind, src, dst, &[]);
        frame.nonce = challenge;
        let mut buf = [0; CHECK_BYTES];
        frame.encode(&mut buf, &self.key).ok()?;
        Some(buf)
    }
}

// Packet shape is a resource filter. Only WireGuard can authenticate data.
fn wireguard(body: &[u8]) -> bool {
    match body.get(..4) {
        Some([1, 0, 0, 0]) => body.len() == 148,
        Some([2, 0, 0, 0]) => body.len() == 92,
        Some([3, 0, 0, 0]) => body.len() == 64,
        Some([4, 0, 0, 0]) => (32..=MAX_BODY).contains(&body.len()),
        _ => false,
    }
}

fn check_frame<'a>(outer: &Frame<'a>) -> Option<Frame<'a>> {
    let inner = Frame::parse(outer.body)?;
    (matches!(inner.kind, PROBE | ECHO)
        && inner.src == outer.src
        && inner.dst == outer.dst
        && inner.body.is_empty()
        && inner.nonce != ZERO
        && inner.seq != 0)
        .then_some(inner)
}

impl Paths {
    pub(crate) fn configure_peer_relay(
        &mut self,
        config: Option<&PeerRelay>,
        options: PeerOptions,
    ) -> Result<()> {
        let Some(config) = config else { return Ok(()) };
        if options.disabled || self.policy == PathPolicy::RelayOnly {
            return Ok(());
        }
        let host = identity(&config.node);
        ensure!(
            matches!(self.policy, PathPolicy::RelayAllowed | PathPolicy::Adaptive)
                && self.peers.len() >= 2
                && PEER_RELAY_RATE.contains(&i64::from(config.bytes_per_second)),
            "invalid peer relay policy"
        );
        if host == self.me {
            ensure!(config.node == self.local_id, "peer relay identity mismatch");
            if let Some(limit) = options.host_limit {
                ensure!(
                    PEER_RELAY_RATE.contains(&i64::from(limit)),
                    "invalid local relay limit"
                );
                let limit = limit.min(config.bytes_per_second);
                self.peer_role = Role::Host(Host::new(limit));
                eprintln!("peer-relay hosting limit_bytes_per_second={limit}");
            }
        } else {
            ensure!(
                self.peers.get(&host).is_some_and(|p| p.id == config.node),
                "missing signed peer relay"
            );
            self.peer_role = Role::Client(host);
            for (&id, peer) in &mut self.peers {
                if id != host {
                    peer.stats.peer_relay = Some(Traffic::default());
                    peer.stats.peer_relay_probes = Some(Probes::default());
                }
            }
        }
        Ok(())
    }

    pub(crate) fn peer_relay_enabled(&self) -> bool {
        !matches!(self.peer_role, Role::Off)
    }

    pub(super) fn reset_host_link(&mut self, changed: Id) {
        if matches!(self.peer_role, Role::Client(host) if host == changed) {
            for peer in self.peers.values_mut() {
                if let (Some(channel), Some(stats)) = (
                    peer.route.as_mut().and_then(|r| r.peer_channel.as_mut()),
                    &mut peer.stats.peer_relay_probes,
                ) {
                    channel.reset(stats);
                }
            }
        }
    }

    fn uplink(&self, id: Id, now: Duration) -> Option<Duration> {
        let route = self.peers.get(&id)?.route.as_ref()?;
        route.direct(now)?;
        route.peer_channel.as_ref()?;
        Some(route.direct_until.min(route.expires))
    }

    // Keep a bounded, independently proven standby path. Never use the
    // ordinary selector for a relay hop, even if it chooses another relay.
    pub(super) fn tick_peer_relay(&mut self, socket: &UdpSocket, now: Duration) {
        let Role::Client(host) = self.peer_role else {
            return;
        };
        let until = self.uplink(host, now);
        let mut checks = Vec::new();
        for (&id, peer) in &mut self.peers {
            let Some(stats) = &mut peer.stats.peer_relay_probes else {
                continue;
            };
            let Some(route) = peer.route.as_mut().filter(|r| now < r.expires) else {
                continue;
            };
            let Some(channel) = &mut route.peer_channel else {
                continue;
            };
            let Some(until) = until else {
                channel.reset(stats);
                continue;
            };
            if now >= channel.host_until {
                channel.reset(stats);
            }
            channel.host_until = until;
            if now < peer.next_peer_probe {
                continue;
            }
            if let Some((_, sent)) = channel.pending.take() {
                stats.timeout(sent);
            }
            peer.next_peer_probe = now.saturating_add(PROBE_INTERVAL);
            let Ok(nonce) = random() else { continue };
            if let Some(bytes) = channel.check(PROBE, self.me, id, nonce) {
                checks.push((id, nonce, bytes));
            }
        }
        for (id, nonce, body) in checks {
            if self.send_via_peer(socket, id, &body, now, true) {
                if let Some(peer) = self.peers.get_mut(&id) {
                    if let (Some(channel), Some(stats)) = (
                        peer.route.as_mut().and_then(|r| r.peer_channel.as_mut()),
                        &mut peer.stats.peer_relay_probes,
                    ) {
                        channel.pending = Some((nonce, now));
                        stats.sent();
                    }
                }
            }
        }
    }

    pub(super) fn send_via_peer(
        &mut self,
        socket: &UdpSocket,
        dst: Id,
        body: &[u8],
        now: Duration,
        control: bool,
    ) -> bool {
        let Role::Client(host) = self.peer_role else {
            return false;
        };
        if host == dst || (!control && !wireguard(body)) {
            return false;
        }
        let Some(route) = self.peers.get_mut(&host).and_then(|p| p.route.as_mut()) else {
            return false;
        };
        let Some(to) = route.direct(now) else {
            return false;
        };
        let Some(channel) = &mut route.peer_channel else {
            return false;
        };
        let packet = channel.sequence.frame(FORWARD, self.me, dst, body);
        let result = packet.send(socket, to, &channel.key);
        let len = CHECK_BYTES + body.len();
        if control {
            return matches!(result, Ok(n) if n == len);
        }
        self.peers
            .get_mut(&dst)
            .and_then(|peer| peer.stats.peer_relay.as_mut())
            .is_some_and(|stats| stats.sent(len, result))
    }

    pub(super) fn receive_peer_relay(
        &mut self,
        socket: &UdpSocket,
        source: Addr,
        packet: &[u8],
        frame: &Frame<'_>,
        now: Duration,
    ) -> Option<(Addr, Vec<u8>)> {
        if self.policy == PathPolicy::RelayOnly
            || source == self.server
            || frame.src == frame.dst
            || frame.src == self.me
            || frame.nonce != ZERO
        {
            return None;
        }
        match self.peer_role {
            Role::Host(_) if frame.kind == FORWARD && frame.dst != self.me => {
                self.forward_peer(socket, source, packet, frame, now);
                None
            }
            Role::Client(host)
                if frame.kind == DELIVERY && frame.dst == self.me && frame.src != host =>
            {
                let uplink = self.peers.get_mut(&host)?.route.as_mut()?;
                if uplink.direct(now)? != source
                    || !uplink.peer_channel.as_mut()?.accept(packet, frame)
                {
                    return None;
                }
                let peer = self.peers.get_mut(&frame.src)?;
                let route = peer.route.as_mut().filter(|r| now < r.expires)?;
                let channel = route.peer_channel.as_mut()?;
                if wireguard(frame.body) {
                    // An asymmetric receive still goes through the original
                    // pair's pinned WireGuard endpoint and inbound ACL.
                    return Some((peer.endpoint, frame.body.to_vec()));
                }
                let inner = check_frame(frame)?;
                if !channel.accept(frame.body, &inner) {
                    return None;
                }
                if inner.kind == PROBE && peer.peer_echo_limit.allows(now, 2) {
                    let ack = channel.check(ECHO, self.me, frame.src, inner.nonce)?;
                    self.send_via_peer(socket, frame.src, &ack, now, true);
                } else if inner.kind == ECHO && now < peer.next_peer_probe {
                    if let Some((_, sent)) = channel.pending.filter(|(n, _)| *n == inner.nonce) {
                        channel.pending = None;
                        channel.proof = now.saturating_add(DIRECT_LIFE);
                        peer.stats.peer_relay_probes.as_mut()?.reply(sent, now);
                    }
                }
                None
            }
            _ => None,
        }
    }

    fn forward_peer(
        &mut self,
        socket: &UdpSocket,
        source: Addr,
        packet: &[u8],
        f: &Frame<'_>,
        now: Duration,
    ) -> Option<()> {
        let Role::Host(host) = &mut self.peer_role else {
            return None;
        };
        let data = wireguard(f.body);
        let request = !data && check_frame(f)?.kind == PROBE;
        // Only signed members can occupy the per-session interest map.
        if !self.peers.contains_key(&f.dst) {
            return None;
        }
        let sender = self.peers.get_mut(&f.src)?;
        let route = sender.route.as_mut()?;
        if route.direct(now)? != source {
            return None;
        }
        let channel = route.peer_channel.as_mut()?;
        if !channel.accept(packet, f) || !sender.forward_limit.allows(now, 8192) {
            return None;
        }
        // Do not forward even the first packet until both clients have
        // independently requested this pair on verified direct links.
        if request {
            channel
                .requests
                .insert(f.dst, now.saturating_add(DIRECT_LIFE));
        }
        if now >= *channel.requests.get(&f.dst)? {
            return None;
        }
        let target = self.peers.get_mut(&f.dst)?.route.as_mut()?;
        let to = target.direct(now)?;
        let downlink = target.peer_channel.as_mut()?;
        if now >= *downlink.requests.get(&f.src)? {
            return None;
        }
        let bytes = packet.len() as u32 + 28;
        if !host.reserve(now, bytes) {
            return None;
        }
        let delivery = downlink.sequence.frame(DELIVERY, f.src, f.dst, f.body);
        if matches!(delivery.send(socket, to, &downlink.key), Ok(n) if n == packet.len()) {
            host.totals.forwarded_packets_total =
                host.totals.forwarded_packets_total.saturating_add(1);
            host.totals.forwarded_bytes_total = host
                .totals
                .forwarded_bytes_total
                .saturating_add(u64::from(bytes));
        } else {
            host.totals.send_errors_total = host.totals.send_errors_total.saturating_add(1);
        }
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay::path::{Mode, MAX_PACKET};
    use nagiori_policy::Network;
    use zeroize::Zeroizing;

    const START: Duration = Duration::from_secs(100);

    fn lab(local: &str, policy: PathPolicy, options: PeerOptions) -> Result<Paths> {
        let mut net: Network =
            serde_json::from_str(include_str!("../../../crates/policy/examples/network.json"))?;
        net.mtu = 1280;
        let mut paths = Paths::new("127.0.0.1:52200".parse()?, local, [1; 32], &net, policy)?;
        paths.configure_peer_relay(
            Some(&PeerRelay {
                node: "admin".into(),
                bytes_per_second: 65_536,
            }),
            options,
        )?;
        Ok(paths)
    }

    fn participant(local: &str) -> Result<Paths> {
        let mut paths = lab(
            local,
            PathPolicy::RelayAllowed,
            PeerOptions {
                host_limit: (local == "admin").then_some(8192),
                disabled: false,
            },
        )?;
        for (name, key) in [("admin", 7), ("laptop", 8), ("server", 9)] {
            if name == local {
                continue;
            }
            paths.set_key(
                name,
                Zeroizing::new([key + 10; 32]),
                None,
                None,
                Some(Zeroizing::new([key; 32])),
                START + Duration::from_secs(30),
            )?;
            let peer = paths.peers.get_mut(&identity(name)).unwrap();
            let route = peer.route.as_mut().unwrap();
            route.set_candidate(Some(peer.endpoint), START, &mut peer.stats.probes);
            route.direct_until = START + Duration::from_secs(20);
        }
        Ok(paths)
    }

    #[test]
    fn host_and_limits_are_opt_in_and_local_options_only_restrict() -> Result<()> {
        for (name, policy, local) in [
            ("admin", PathPolicy::RelayAllowed, PeerOptions::default()),
            ("laptop", PathPolicy::RelayOnly, PeerOptions::default()),
            (
                "laptop",
                PathPolicy::Adaptive,
                PeerOptions {
                    disabled: true,
                    host_limit: None,
                },
            ),
        ] {
            let paths = lab(name, policy, local)?;
            assert!(!paths.peer_relay_enabled());
        }
        for (limit, expected) in [(8192, 8192), (131072, 65536)] {
            let paths = lab(
                "admin",
                PathPolicy::Adaptive,
                PeerOptions {
                    host_limit: Some(limit),
                    disabled: false,
                },
            )?;
            let Role::Host(mut host) = paths.peer_role else {
                panic!("missing consent")
            };
            assert_eq!(host.totals.limit_bytes_per_second, expected);
            assert!(host.reserve(START, expected - 214));
            assert!(host.reserve(START, 214));
            assert!(!host.reserve(START, 1));
            assert_eq!(host.totals.quota_drops_total, 1);
            assert!(host.reserve(START + Duration::from_secs(1), expected));
        }
        Ok(())
    }

    #[test]
    fn losing_a_host_link_or_rekeying_it_cancels_peer_proofs() -> Result<()> {
        let mut p = participant("laptop")?;
        let host = identity("admin");
        let dst = identity("server");
        let route = p.peers.get_mut(&dst).unwrap().route.as_mut().unwrap();
        let channel = route.peer_channel.as_mut().unwrap();
        channel.proof = START + DIRECT_LIFE;
        channel.host_until = START + Duration::from_secs(2);
        assert!(matches!(
            route.destination(START, None),
            Some((super::super::Destination::Direct(_), _))
        ));
        route.direct_until = START;
        assert!(matches!(
            route.destination(START, None),
            Some((super::super::Destination::PeerRelay, _))
        ));
        assert!(route
            .destination(START + Duration::from_secs(2), None)
            .is_none());
        p.set_key(
            "admin",
            Zeroizing::new([25; 32]),
            None,
            None,
            Some(Zeroizing::new([26; 32])),
            START + DIRECT_LIFE,
        )?;
        assert!(p.uplink(host, START).is_none());
        assert!(p.peers[&dst]
            .route
            .as_ref()
            .unwrap()
            .destination(START, None)
            .is_none());
        Ok(())
    }

    fn wrap(kind: u8, src: Id, dst: Id, seq: u64, body: &[u8], key: u8) -> Vec<u8> {
        Frame {
            kind,
            src,
            dst,
            seq,
            nonce: ZERO,
            body,
        }
        .encode(&mut [0; MAX_PACKET], &Zeroizing::new([key; 32]))
        .unwrap()
        .to_vec()
    }

    #[test]
    fn reserved_field_cannot_be_sent_as_a_peer_challenge() {
        let mut channel = Channel::new(Zeroizing::new([9; 32]));
        let (a, b) = (identity("laptop"), identity("server"));
        for kind in [PROBE, ECHO] {
            assert!(channel.check(kind, a, b, ZERO).is_none());
        }
        assert_eq!(channel.sequence.tx, 0);
    }

    #[test]
    #[ignore = "requires loopback UDP sockets"]
    fn host_forwards_only_reciprocal_live_authenticated_one_hop_traffic() -> Result<()> {
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        let receiver = UdpSocket::bind("127.0.0.1:0")?;
        receiver.set_read_timeout(Some(Duration::from_secs(1)))?;
        let std::net::SocketAddr::V4(to) = receiver.local_addr()? else {
            unreachable!()
        };
        let mut p = participant("admin")?;
        let (a, b) = (identity("laptop"), identity("server"));
        let transmitter = UdpSocket::bind("127.0.0.1:0")?;
        let std::net::SocketAddr::V4(from) = transmitter.local_addr()? else {
            unreachable!()
        };
        p.peers
            .get_mut(&a)
            .unwrap()
            .route
            .as_mut()
            .unwrap()
            .candidate = Some(from);
        p.peers
            .get_mut(&b)
            .unwrap()
            .route
            .as_mut()
            .unwrap()
            .candidate = Some(to);
        let mut end = Channel::new(Zeroizing::new([99; 32]));
        let first = end.check(PROBE, a, b, random()?).unwrap();
        let reciprocal = end.check(PROBE, b, a, random()?).unwrap();
        let mut wg = [0u8; 32];
        wg[0] = 4;
        let inject = |p: &mut Paths, src, bytes: &[u8], t| -> Result<()> {
            assert!(p.inbound(&socket, src, bytes, t)?.is_none());
            Ok(())
        };
        let total = |p: &Paths| match &p.peer_role {
            Role::Host(h) => h.totals.forwarded_packets_total,
            _ => unreachable!(),
        };
        let request = wrap(FORWARD, a, b, 1, &first, 8);
        inject(&mut p, from, &request, START)?;
        inject(&mut p, from, &wrap(FORWARD, a, b, 2, &wg, 8), START)?;
        inject(&mut p, to, &wrap(FORWARD, b, a, 1, &reciprocal, 8), START)?;
        assert_eq!(total(&p), 0);
        inject(&mut p, to, &wrap(FORWARD, b, a, 1, &reciprocal, 9), START)?;
        assert_eq!(total(&p), 1);
        let payload = wrap(FORWARD, a, b, 3, &wg, 8);
        inject(&mut p, from, &request, START)?;
        inject(&mut p, to, &payload, START)?;
        inject(&mut p, from, &wrap(DELIVERY, a, b, 3, &wg, 8), START)?;
        inject(&mut p, from, &wrap(FORWARD, a, b, 3, &wg, 9), START)?;
        assert_eq!(total(&p), 1);
        inject(&mut p, from, &payload, START)?;
        let mut out = [0; MAX_PACKET];
        let n = receiver.recv(&mut out)?;
        assert_eq!(n, payload.len());
        let received = Frame::parse(&out[..n]).unwrap();
        assert_eq!(
            (received.kind, received.src, received.dst, received.body),
            (DELIVERY, a, b, wg.as_slice())
        );
        assert!(valid(&out[..n], &Zeroizing::new([9; 32])));
        inject(&mut p, from, &payload, START)?; // replay
        inject(&mut p, from, &wrap(FORWARD, a, b, 4, &payload, 8), START)?; // nesting
        inject(&mut p, from, &wrap(FORWARD, a, b, 5, &[0; 32], 8), START)?;
        inject(
            &mut p,
            from,
            &wrap(FORWARD, a, b, 6, &wg, 8),
            START + DIRECT_LIFE,
        )?;
        assert_eq!(total(&p), 2);
        Ok(())
    }

    #[test]
    #[ignore = "requires loopback UDP sockets"]
    fn a_valid_host_mac_cannot_create_a_peer_path_proof() -> Result<()> {
        let s = UdpSocket::bind("127.0.0.1:0")?;
        let mut p = participant("laptop")?;
        let via = p.peers[&identity("admin")].endpoint;
        let remote = identity("server");
        let local = p.me;
        let peer = p.peers.get_mut(&remote).unwrap();
        peer.next_peer_probe = START + PROBE_INTERVAL;
        let channel = peer.route.as_mut().unwrap().peer_channel.as_mut().unwrap();
        channel.host_until = START + DIRECT_LIFE;
        let challenge = random()?;
        let unrelated = random()?;
        assert_ne!(challenge, unrelated);
        channel.pending = Some((challenge, START));
        peer.stats.peer_relay_probes.as_mut().unwrap().sent();
        let mut remote_key = Channel::new(Zeroizing::new([9; 32]));
        let ack = remote_key.check(ECHO, remote, local, challenge).unwrap();
        let wrong_nonce = remote_key.check(ECHO, remote, local, unrelated).unwrap();
        let mut wrong_key = Channel::new(Zeroizing::new([7; 32]));
        let forged = wrong_key.check(ECHO, remote, local, challenge).unwrap();
        for (seq, inner) in [(1, forged), (2, wrong_nonce), (3, ack), (4, ack)] {
            let delivery = wrap(DELIVERY, remote, local, seq, &inner, 7);
            assert!(p.inbound(&s, via, &delivery, START)?.is_none());
            let peer = p.peers.get_mut(&remote).unwrap();
            peer.report(START, None);
            assert_eq!(peer.stats.peer_relay_verified, seq >= 3);
            assert_eq!(peer.stats.selected, Mode::Direct);
            let stats = peer
                .stats
                .peer_relay_probes
                .as_ref()
                .unwrap()
                .snapshot(START);
            assert_eq!(stats["reply_total"], u64::from(seq >= 3));
        }
        Ok(())
    }
}
