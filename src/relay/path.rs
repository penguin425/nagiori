//! UDP rendezvous, authenticated direct-path checks and opaque WireGuard relay.
//! This layer never changes the engine's signed peer-to-endpoint bindings.
mod discovery;
mod fec;
mod measure;
mod mtu;
mod peer;
pub(crate) use peer::PeerOptions;
mod stats;
use crate::{auto::PathPolicy, runtime::boot};
use anyhow::{ensure, Context, Result};
use hmac::{Hmac, Mac};
use measure::ViaRelay;
use nagiori_policy::Network;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
pub(crate) use stats::Reporter;
use stats::{Mode, Stats, Traffic};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::ErrorKind,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket},
    time::Duration,
};
use zeroize::Zeroizing;

type Id = [u8; 16];
type Secret = Zeroizing<[u8; 32]>;
type Addr = SocketAddrV4;
const ZERO: Id = [0; 16];
const MAGIC: &[u8; 4] = b"MSP1";
const HEADER: usize = 61;
pub(crate) const ENVELOPE: u16 = (HEADER + TAG) as u16;
const TAG: usize = 32;
const MAX_BODY: usize = 1280 + 32 + 15;
const MAX_PACKET: usize = HEADER + MAX_BODY + TAG;
const REGISTER: u8 = 1;
const CHALLENGE: u8 = 2;
const CONFIRM: u8 = 3;
const ACK: u8 = 4;
const PING: u8 = 5;
const PONG: u8 = 6;
const QUERY: u8 = 7;
const CANDIDATE: u8 = 8;
const FORWARD: u8 = 9;
const DELIVERY: u8 = 10;
const PROBE: u8 = 11;
const ECHO: u8 = 12;
const DIRECT: u8 = 13;
const RETRY: Duration = Duration::from_secs(1);
const CHALLENGE_LIFE: Duration = Duration::from_secs(4);
const PULSE: Duration = Duration::from_secs(4);
const CLIENT_LIFE: Duration = Duration::from_secs(15);
const BIND_LIFE: Duration = Duration::from_secs(30);
const PROBE_INTERVAL: Duration = Duration::from_secs(2);
const DIRECT_LIFE: Duration = Duration::from_secs(6);
const PEER_LIMIT: usize = 16;

fn identity(id: &str) -> Id {
    let hash = Sha256::new()
        .chain_update(b"mesh-vpn/path/id/v1\0")
        .chain_update(id)
        .finalize();
    let mut out = ZERO;
    out.copy_from_slice(&hash[..16]);
    out
}

fn random() -> Result<Id> {
    // ZERO is reserved on the wire. Only return a fully populated OS
    // challenge, and fail the operation if the entropy source fails.
    let mut bytes = Id::default();
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| anyhow::anyhow!("UDP challenge entropy unavailable"))?;
    ensure!(bytes != ZERO, "invalid UDP challenge");
    Ok(bytes)
}

fn addr_bytes(addr: Addr) -> [u8; 6] {
    let [a, b, c, d] = addr.ip().octets();
    let [e, f] = addr.port().to_be_bytes();
    [a, b, c, d, e, f]
}

fn address(body: &[u8]) -> Option<Addr> {
    let [a, b, c, d, e, f] = *<&[u8; 6]>::try_from(body).ok()?;
    Some(Addr::new(
        Ipv4Addr::new(a, b, c, d),
        u16::from_be_bytes([e, f]),
    ))
}

// Never use an observed mapping to reach a broader local scope. TEST-NETs
// are a single isolated test scope. Link-local and multicast are never valid.
pub(super) fn scope(ip: Ipv4Addr) -> Option<u8> {
    match ip.octets() {
        [0 | 224..=255, ..]
        | [169, 254, ..]
        | [192, 0, 0, _]
        | [192, 88, 99, _]
        | [198, 18..=19, ..]
        | [_, _, _, 255] => None,
        [127, ..] => Some(1),
        [10, ..] => Some(2),
        [172, 16..=31, ..] => Some(3),
        [192, 168, ..] => Some(4),
        [100, 64..=127, ..] => Some(5),
        _ if ip.is_documentation() => Some(6),
        _ => Some(0),
    }
}

struct Frame<'a> {
    kind: u8,
    src: Id,
    dst: Id,
    nonce: Id,
    seq: u64,
    body: &'a [u8],
}

impl<'a> Frame<'a> {
    fn parse(packet: &'a [u8]) -> Option<Self> {
        if !(HEADER + TAG..=MAX_PACKET).contains(&packet.len()) || &packet[..4] != MAGIC {
            return None;
        }
        Some(Self {
            kind: packet[4],
            src: packet[5..21].try_into().ok()?,
            dst: packet[21..37].try_into().ok()?,
            nonce: packet[37..53].try_into().ok()?,
            seq: u64::from_be_bytes(packet[53..61].try_into().ok()?),
            body: &packet[HEADER..packet.len() - TAG],
        })
    }

    fn encode<'b>(&self, buf: &'b mut [u8], key: &Secret) -> std::io::Result<&'b [u8]> {
        if self.body.len() > MAX_BODY || buf.len() < HEADER + self.body.len() + TAG {
            return Err(ErrorKind::InvalidInput.into());
        }
        buf[..4].copy_from_slice(MAGIC);
        buf[4] = self.kind;
        buf[5..21].copy_from_slice(&self.src);
        buf[21..37].copy_from_slice(&self.dst);
        buf[37..53].copy_from_slice(&self.nonce);
        buf[53..61].copy_from_slice(&self.seq.to_be_bytes());
        let end = HEADER + self.body.len();
        buf[HEADER..end].copy_from_slice(self.body);
        let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(&**key) else {
            return Err(ErrorKind::InvalidInput.into());
        };
        mac.update(&buf[..end]);
        buf[end..end + TAG].copy_from_slice(&mac.finalize().into_bytes());
        Ok(&buf[..end + TAG])
    }

    fn send(&self, socket: &UdpSocket, to: Addr, key: &Secret) -> std::io::Result<usize> {
        socket.send_to(self.encode(&mut [0; MAX_PACKET], key)?, to)
    }

    // Admission to the local socket is observable. Delivery is not.
    fn transmit(&self, socket: &UdpSocket, to: Addr, key: &Secret, counts: &mut Traffic) -> bool {
        counts.sent(HEADER + self.body.len() + TAG, self.send(socket, to, key))
    }
}

// Only called after Frame::parse. Authenticate the original bytes.
fn valid(packet: &[u8], key: &Secret) -> bool {
    let Some(end) = packet.len().checked_sub(TAG) else {
        return false;
    };
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(&**key) else {
        return false;
    };
    mac.update(&packet[..end]);
    mac.verify_slice(&packet[end..]).is_ok()
}

#[derive(Default)]
struct Window {
    high: u64,
    seen: u128,
}

impl Window {
    fn accept(&mut self, seq: u64) -> bool {
        if seq == 0 {
            return false;
        }
        if seq > self.high {
            let shift = seq - self.high;
            self.seen = if shift >= 128 { 0 } else { self.seen << shift };
            self.high = seq;
        }
        let diff = self.high - seq;
        if diff >= 128 || self.seen & (1u128 << diff) != 0 {
            return false;
        }
        self.seen |= 1u128 << diff;
        true
    }
}

struct Session {
    token: Id,
    rx: Window,
    tx: u64,
    alive: Duration,
}

impl Session {
    fn new(token: Id, now: Duration) -> Self {
        Self {
            token,
            rx: Window::default(),
            tx: 0,
            alive: now,
        }
    }

    fn frame<'a>(&mut self, kind: u8, src: Id, dst: Id, body: &'a [u8]) -> Frame<'a> {
        // Saturation cannot produce a newly acceptable sequence number.
        self.tx = self.tx.saturating_add(1);
        Frame {
            kind,
            src,
            dst,
            nonce: self.token,
            seq: self.tx,
            body,
        }
    }
}

#[derive(Default)]
struct Limit {
    second: u64,
    count: u32,
}

impl Limit {
    fn allows(&mut self, now: Duration, maximum: u32) -> bool {
        if now.as_secs() != self.second {
            self.second = now.as_secs();
            self.count = 0;
        }
        if self.count >= maximum {
            return false;
        }
        self.count += 1;
        true
    }
}

// Registration has equal-sized request, challenge and confirmation, each
// carrying one mode byte, a random challenge and the observed socket address.
struct Pending {
    hello: Id,
    source: Addr,
    body: [u8; 23],
    deadline: Duration,
}

struct Binding {
    source: Addr,
    session: Session,
    private: bool,
}

struct Member {
    ticket: Secret,
    pending: Option<Pending>,
    binding: Option<Binding>,
    registration: Limit,
    traffic: Limit,
    egress: Limit,
    df_budget: Limit,
}

impl Member {
    fn register(&mut self, socket: &UdpSocket, source: Addr, f: &Frame<'_>, now: Duration) {
        if f.dst != ZERO
            || f.nonce == ZERO
            || f.seq != 0
            || f.body.len() != 23
            || f.body[0] > 1
            || !self.registration.allows(now, 8)
        {
            return;
        }
        if f.kind == REGISTER {
            let Ok(challenge) = random() else {
                return;
            };
            let mut body = [0; 23];
            body[0] = f.body[0];
            body[1..17].copy_from_slice(&challenge);
            body[17..].copy_from_slice(&addr_bytes(source));
            self.pending = Some(Pending {
                hello: f.nonce,
                source,
                body,
                deadline: now.saturating_add(CHALLENGE_LIFE),
            });
            let _ = Frame {
                kind: CHALLENGE,
                src: ZERO,
                dst: f.src,
                nonce: f.nonce,
                seq: 0,
                body: &body,
            }
            .send(socket, source, &self.ticket);
            return;
        }
        let Some(pending) = &self.pending else {
            return;
        };
        if now >= pending.deadline
            || source != pending.source
            || pending.hello != f.nonce
            || pending.body != f.body
        {
            return;
        }
        let mut token = ZERO;
        token.copy_from_slice(&pending.body[1..17]);
        self.pending = None;
        self.binding = Some(Binding {
            source,
            session: Session::new(token, now),
            private: f.body[0] != 0,
        });
        let _ = Frame {
            kind: ACK,
            src: ZERO,
            dst: f.src,
            nonce: token,
            seq: 0,
            body: &[],
        }
        .send(socket, source, &self.ticket);
    }

    fn current(&mut self, now: Duration) -> Option<&mut Binding> {
        self.binding
            .as_mut()
            .filter(|b| now.saturating_sub(b.session.alive) < BIND_LIFE)
    }
}

struct Directory {
    members: BTreeMap<Id, Member>,
    total: Limit,
}

impl Directory {
    fn new(tickets: BTreeMap<String, [u8; 32]>) -> Result<Self> {
        ensure!(
            (2..=PEER_LIMIT).contains(&tickets.len()),
            "relay requires 2..=16 tickets"
        );
        let mut members = BTreeMap::new();
        let mut distinct = BTreeSet::new();
        for (id, ticket) in tickets {
            ensure!(
                (1..=63).contains(&id.len())
                    && id.as_bytes()[0].is_ascii_alphanumeric()
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
                "invalid relay identity"
            );
            ensure!(
                ticket != [0; 32] && distinct.insert(Sha256::digest(ticket)),
                "invalid or repeated relay ticket"
            );
            let code = identity(&id);
            ensure!(
                code != ZERO && !members.contains_key(&code),
                "relay identity collision"
            );
            members.insert(
                code,
                Member {
                    ticket: Zeroizing::new(ticket),
                    binding: None,
                    pending: None,
                    registration: Limit::default(),
                    traffic: Limit::default(),
                    egress: Limit::default(),
                    df_budget: Limit::default(),
                },
            );
        }
        Ok(Self {
            members,
            total: Limit::default(),
        })
    }

    fn receive(
        &mut self,
        socket: &UdpSocket,
        source: Addr,
        packet: &[u8],
        now: Duration,
    ) -> std::io::Result<()> {
        let Some(f) = Frame::parse(packet) else {
            return Ok(());
        };
        if source.port() < 1024 || scope(*source.ip()).is_none() || !self.total.allows(now, 65_536)
        {
            return Ok(());
        }
        let Some(sender) = self.members.get_mut(&f.src) else {
            return Ok(());
        };
        if !valid(packet, &sender.ticket) {
            return Ok(());
        }
        if matches!(f.kind, REGISTER | CONFIRM) {
            sender.register(socket, source, &f, now);
            return Ok(());
        }
        if !sender.traffic.allows(now, 8192) {
            return Ok(());
        }
        let Some(bound) = sender.current(now) else {
            return Ok(());
        };
        if source != bound.source
            || f.nonce != bound.session.token
            || !bound.session.rx.accept(f.seq)
        {
            return Ok(());
        }
        bound.session.alive = now;
        match f.kind {
            PING if f.dst == ZERO && f.body.is_empty() => {
                let response = bound.session.frame(PONG, ZERO, f.src, &[]);
                let _ = response.send(socket, source, &sender.ticket);
            }
            QUERY if !bound.private && f.dst != f.src && f.body.len() == 6 => {
                let Some(other) = self.members.get_mut(&f.dst).and_then(|p| p.current(now)) else {
                    return Ok(());
                };
                if other.private {
                    return Ok(());
                }
                let addr = addr_bytes(other.source);
                let Some(sender) = self.members.get_mut(&f.src) else {
                    return Ok(());
                };
                if let Some(bound) = &mut sender.binding {
                    let _ = bound.session.frame(CANDIDATE, f.dst, f.src, &addr).send(
                        socket,
                        source,
                        &sender.ticket,
                    );
                }
            }
            FORWARD | mtu::FORWARD_DF if f.dst != f.src && f.body.len() >= 32 => {
                let df = f.kind == mtu::FORWARD_DF;
                if df
                    && (!sender.df_budget.allows(now, 2 * PEER_LIMIT as u32)
                        || !mtu::forwardable(&f))
                {
                    return Ok(());
                }
                let Some(other) = self.members.get_mut(&f.dst) else {
                    return Ok(());
                };
                if !other.egress.allows(now, 8192) {
                    return Ok(());
                }
                let Some(target) = other.current(now) else {
                    return Ok(());
                };
                let to = target.source;
                let kind = if df { mtu::DELIVERY_DF } else { DELIVERY };
                let packet = target.session.frame(kind, f.src, f.dst, f.body);
                if df {
                    packet.send_df(socket, to, &other.ticket)?;
                } else {
                    let _ = packet.send(socket, to, &other.ticket);
                }
            }
            _ => (),
        }
        Ok(())
    }
}

pub fn serve(socket: UdpSocket, tickets: BTreeMap<String, [u8; 32]>) -> Result<()> {
    let mut directory = Directory::new(tickets)?;
    socket.set_nonblocking(false)?;
    // Receive the entire UDP datagram, even on Windows where an oversized
    // datagram would otherwise cause WSAEMSGSIZE. Frame::parse caps its size.
    let mut buf = [0; 65_536];
    loop {
        match socket.recv_from(&mut buf) {
            Ok((n, SocketAddr::V4(source))) => {
                directory.receive(&socket, source, &buf[..n], boot())?
            }
            Ok(_) => (),
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::Interrupted
                        | ErrorKind::WouldBlock
                        | ErrorKind::TimedOut
                        | ErrorKind::ConnectionReset
                        | ErrorKind::ConnectionRefused
                        | ErrorKind::NetworkUnreachable
                        | ErrorKind::HostUnreachable
                ) => {}
            Err(e) => return Err(e.into()),
        }
    }
}

struct Attempt {
    hello: Id,
    cookie: Option<(Id, Addr)>,
    deadline: Duration,
}

struct Route {
    key: Secret,
    measurement: Option<measure::Channel>,
    discovery: Option<mtu::Channel>,
    peer_channel: Option<peer::Channel>,
    fec: Option<fec::Channel>,
    adaptive: Option<stats::Adaptive>,
    expires: Duration,
    candidate: Option<Addr>,
    candidate_until: Duration,
    direct_until: Duration,
    challenge: Option<(Id, Duration)>,
    next_query: Duration,
    awaiting_candidate: bool,
    control: Session,
    data: Session,
}

impl Route {
    fn accept_announcement(&mut self, now: Duration) -> bool {
        std::mem::take(&mut self.awaiting_candidate) && now < self.next_query
    }

    fn direct(&self, now: Duration) -> Option<Addr> {
        self.candidate
            .filter(|_| now < self.direct_until && now < self.expires)
    }

    fn set_candidate(&mut self, remote: Option<Addr>, now: Duration, probes: &mut stats::Probes) {
        if self.candidate != remote {
            if let Some(state) = &mut self.adaptive {
                *state = stats::Adaptive::default();
            }
            if let Some(channel) = &mut self.discovery {
                channel.reset_direct();
            }
            if let Some(channel) = &mut self.fec {
                channel.invalidate(Mode::Direct);
            }
            if let Some(channel) = &mut self.peer_channel {
                channel.reset_requests();
            }
            probes.reset(self.challenge.take().is_some());
            self.candidate = remote;
            self.direct_until = Duration::ZERO;
        }
        self.candidate_until = now.saturating_add(CLIENT_LIFE);
    }

    fn probe(
        &mut self,
        socket: &UdpSocket,
        me: Id,
        target: Id,
        now: Duration,
        next_probe: &mut Duration,
        stats: &mut Stats,
    ) -> Result<()> {
        let Some(remote) = self.candidate else {
            return Ok(());
        };
        if now >= *next_probe {
            if let Some((_, sent)) = self.challenge.take() {
                stats.probes.timeout(sent);
            }
        }
        // An established peer can continue proving reachability even during
        // a directory outage. Stale, unverified candidates are discarded.
        if now >= self.candidate_until && self.direct(now).is_none() {
            self.set_candidate(None, now, &mut stats.probes);
            return Ok(());
        }
        if now >= *next_probe {
            let challenge = random()?;
            let mut frame = self.control.frame(PROBE, me, target, &[]);
            frame.nonce = challenge;
            if frame.transmit(socket, remote, &self.key, &mut stats.control) {
                self.challenge = Some((challenge, now));
                stats.probes.sent();
            }
            // Local errors consume probe budget but cannot time out later.
            *next_probe = now.saturating_add(PROBE_INTERVAL);
        }
        Ok(())
    }
}

struct Peer {
    id: String,
    endpoint: Addr,
    route: Option<Route>,
    stats: Stats,
    // A changed candidate or a fresh key must not reset the traffic budget.
    next_probe: Duration,
    echo_limit: Limit,
    measure_budget: measure::Budget,
    mtu_budget: mtu::Budget,
    fec_budget: fec::Budget,
    next_peer_probe: Duration,
    peer_echo_limit: Limit,
    forward_limit: Limit,
}

// Only the transmit decision consults a preference. It never authorizes
// a source or alters the independent direct reachability proof.
enum Destination {
    Direct(Addr),
    PeerRelay,
    Relay,
}

impl Route {
    fn destination(
        &self,
        now: Duration,
        relay: Option<&Session>,
    ) -> Option<(Destination, Duration)> {
        if now >= self.expires {
            return None;
        }
        let registration = relay
            .map(|s| s.alive.saturating_add(CLIENT_LIFE).min(self.expires))
            .filter(|&until| now < until);
        if let Some(remote) = self.direct(now) {
            if let (Some(until), Some(proof)) = (
                registration,
                self.adaptive
                    .as_ref()
                    .and_then(|state| state.preferred_until(now)),
            ) {
                return Some((Destination::Relay, until.min(proof)));
            }
            return Some((
                Destination::Direct(remote),
                self.direct_until.min(self.expires),
            ));
        }
        if let Some(until) = self.peer_channel.as_ref().and_then(|c| c.until(now)) {
            return Some((Destination::PeerRelay, until.min(self.expires)));
        }
        registration.map(|until| (Destination::Relay, until))
    }
}

impl Peer {
    fn report(&mut self, now: Duration, relay: Option<&Session>) {
        self.stats.direct_verified = self
            .route
            .as_ref()
            .is_some_and(|route| route.direct(now).is_some());
        self.stats.peer_relay_verified = self.route.as_ref().is_some_and(|r| {
            now < r.expires && r.peer_channel.as_ref().and_then(|c| c.until(now)).is_some()
        });
        let (mode, until) = match self.route.as_ref().and_then(|r| r.destination(now, relay)) {
            Some((Destination::Direct(_), end)) => (Mode::Direct, end),
            Some((Destination::Relay, end)) => (Mode::Relay, end),
            Some((Destination::PeerRelay, end)) => (Mode::PeerRelay, end),
            None => (Mode::Unavailable, now),
        };
        if let Some(report) = &mut self.stats.mtu_discovery {
            report.refresh(
                self.route.as_ref().and_then(|r| r.discovery.as_ref()),
                now,
                self.stats.direct_verified,
                relay.is_some_and(|s| now.saturating_sub(s.alive) < CLIENT_LIFE),
            );
        }
        if let Some(report) = &mut self.stats.fec {
            report.group_size = self
                .route
                .as_mut()
                .and_then(|r| r.fec.as_mut())
                .map_or(0, |c| c.select(mode, now));
        }
        let previous = self.stats.selected;
        if self.stats.select(mode, now, until) {
            let mut size_decision = false;
            if let Some(channel) = self.route.as_mut().and_then(|r| r.discovery.as_mut()) {
                channel.revalidate(mode, now);
                size_decision = channel.preference(now) == Some(mode);
            }
            let (name, reason) = match mode {
                Mode::Relay if self.stats.direct_verified && size_decision => ("relay", "mtu"),
                Mode::Direct => ("direct", "verified"),
                Mode::PeerRelay => ("peer-relay", "verified"),
                Mode::Relay if self.stats.direct_verified => ("relay", "quality"),
                _ => ("relay", "registration"),
            };
            eprintln!("path peer={} mode={name} reason={reason}", self.id);
        } else if previous != mode {
            eprintln!(
                "path peer={} mode=unavailable reason=no-valid-path-or-key",
                self.id
            );
        }
    }

    fn reset_probes(&mut self) {
        self.cancel_measurement();
        if let Some(stats) = &mut self.stats.peer_relay_probes {
            if let Some(c) = self.route.as_mut().and_then(|r| r.peer_channel.as_mut()) {
                c.reset(stats);
            }
        }
        let pending = self.route.as_ref().is_some_and(|r| r.challenge.is_some());
        self.stats.probes.reset(pending);
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Inbound {
    Data(Addr, Vec<u8>),
    Recovery(Addr, Vec<u8>),
}

pub(crate) struct PathKeys {
    pub probe: Secret,
    pub relay_probe: Option<Secret>,
    pub mtu_probe: Option<Secret>,
    pub peer_key: Option<Secret>,
    pub fec: Option<Secret>,
}

pub struct Paths {
    local_id: String,
    mtu: u16,
    relay_control: Traffic,
    server: Addr,
    local: Addr,
    observed: Option<Addr>,
    me: Id,
    ticket: Secret,
    policy: PathPolicy,
    peer_role: peer::Role,
    overlay: (u32, u32),
    peers: BTreeMap<Id, Peer>,
    registration: Option<Attempt>,
    session: Option<Session>,
    next_hello: Duration,
    next_ping: Duration,
}

impl Paths {
    pub fn new(
        server: Addr,
        id: &str,
        ticket: [u8; 32],
        net: &Network,
        policy: PathPolicy,
    ) -> Result<Self> {
        policy.check_relay(Some(server))?;
        ensure!(
            server.port() > 0 && scope(*server.ip()).is_some() && !net.cidr.contains(server.ip()),
            "invalid UDP relay address"
        );
        ensure!(ticket != [0; 32], "invalid relay ticket");
        ensure!(
            (2..=PEER_LIMIT).contains(&net.nodes.len()) && net.mtu <= 1280,
            "UDP relay requires 2..=16 peers and MTU <=1280"
        );
        let me = identity(id);
        let local = net.node(id)?.endpoint.context("missing local endpoint")?;
        let mut peers = BTreeMap::new();
        let mut endpoints = BTreeSet::new();
        for node in &net.nodes {
            let endpoint = node
                .endpoint
                .context("relay requires signed logical endpoints")?;
            ensure!(
                endpoints.insert(endpoint)
                    && endpoint != server
                    && !net.cidr.contains(endpoint.ip()),
                "invalid logical endpoint"
            );
            if node.id == id {
                continue;
            }
            let tag = identity(&node.id);
            ensure!(
                tag != ZERO && tag != me && !peers.contains_key(&tag),
                "relay identity collision"
            );
            peers.insert(
                tag,
                Peer {
                    id: node.id.clone(),
                    endpoint,
                    route: None,
                    stats: Stats::default(),
                    next_probe: Duration::ZERO,
                    echo_limit: Limit::default(),
                    measure_budget: measure::Budget::default(),
                    mtu_budget: mtu::Budget::default(),
                    fec_budget: fec::Budget::default(),
                    next_peer_probe: Duration::ZERO,
                    peer_echo_limit: Limit::default(),
                    forward_limit: Limit::default(),
                },
            );
        }
        Ok(Self {
            local_id: id.to_owned(),
            mtu: net.mtu,
            relay_control: Traffic::default(),
            server,
            local,
            observed: None,
            me,
            ticket: Zeroizing::new(ticket),
            policy,
            peer_role: peer::Role::Off,
            overlay: (
                u32::from(net.cidr.network()),
                u32::from(net.cidr.broadcast()),
            ),
            peers,
            registration: None,
            session: None,
            next_hello: Duration::ZERO,
            next_ping: Duration::ZERO,
        })
    }

    #[cfg(test)]
    fn set_key(
        &mut self,
        id: &str,
        probe: Secret,
        relay_probe: Option<Secret>,
        mtu_probe: Option<Secret>,
        peer_key: Option<Secret>,
        expires: Duration,
    ) -> Result<()> {
        self.install_keys(
            id,
            PathKeys {
                probe,
                relay_probe,
                mtu_probe,
                peer_key,
                fec: None,
            },
            expires,
        )
    }

    pub(crate) fn install_keys(
        &mut self,
        id: &str,
        keys: PathKeys,
        expires: Duration,
    ) -> Result<()> {
        let PathKeys {
            probe,
            relay_probe,
            mtu_probe,
            peer_key,
            fec,
        } = keys;
        let all = [
            Some(&probe),
            relay_probe.as_ref(),
            mtu_probe.as_ref(),
            peer_key.as_ref(),
            fec.as_ref(),
        ];
        ensure!(
            peer_key.is_some() == self.peer_relay_enabled()
                && all
                    .iter()
                    .enumerate()
                    .all(|(i, key)| key.is_none_or(|k| **k != [0; 32]
                        && k != &self.ticket
                        && !all[..i].contains(&Some(k)))),
            "invalid independent path key"
        );
        let peer = self
            .peers
            .get_mut(&identity(id))
            .context("path peer not configured")?;
        ensure!(peer.id == id, "path identity collision");
        if let Some(route) = &mut peer.route {
            if route.key == probe {
                // Never reset replay windows or extend a key on duplicate install.
                route.expires = route.expires.min(expires);
                return Ok(());
            }
        }
        peer.reset_probes();
        peer.stats.comparing = relay_probe.is_some();
        if mtu_probe.is_some() {
            peer.stats
                .mtu_discovery
                .get_or_insert_with(Default::default);
        } else {
            peer.stats.mtu_discovery = None;
        }
        if fec.is_some() {
            peer.stats
                .fec
                .get_or_insert_with(Default::default)
                .group_size = 0;
        } else {
            peer.stats.fec = None;
        }
        peer.route = Some(Route {
            key: probe,
            measurement: relay_probe.map(measure::Channel::new),
            discovery: mtu_probe.map(|key| mtu::Channel::new(key, self.mtu)),
            peer_channel: peer_key.map(peer::Channel::new),
            fec: fec.map(|key| fec::Channel::new(key, self.mtu)),
            adaptive: (self.policy == PathPolicy::Adaptive).then(stats::Adaptive::default),
            expires,
            candidate: None,
            candidate_until: Duration::ZERO,
            direct_until: Duration::ZERO,
            challenge: None,
            next_query: Duration::ZERO,
            awaiting_candidate: false,
            control: Session::new(ZERO, Duration::ZERO),
            data: Session::new(ZERO, Duration::ZERO),
        });
        self.reset_host_link(identity(id));
        Ok(())
    }

    pub fn tick(&mut self, socket: &UdpSocket, now: Duration) -> Result<()> {
        if self
            .session
            .as_ref()
            .is_some_and(|s| now.saturating_sub(s.alive) >= CLIENT_LIFE)
        {
            self.session = None;
            for peer in self.peers.values_mut() {
                peer.cancel_measurement();
            }
            self.next_hello = Duration::ZERO;
        }
        if let Some(session) = &mut self.session {
            if now >= self.next_ping {
                session.frame(PING, self.me, ZERO, &[]).transmit(
                    socket,
                    self.server,
                    &self.ticket,
                    &mut self.relay_control,
                );
                self.next_ping = now.saturating_add(PULSE);
            }
        } else if now >= self.next_hello {
            let hello = random()?;
            self.registration = Some(Attempt {
                hello,
                cookie: None,
                deadline: now.saturating_add(CHALLENGE_LIFE),
            });
            let mut body = [0; 23];
            body[0] = u8::from(self.policy == PathPolicy::RelayOnly);
            Frame {
                kind: REGISTER,
                src: self.me,
                dst: ZERO,
                nonce: hello,
                seq: 0,
                body: &body,
            }
            .transmit(socket, self.server, &self.ticket, &mut self.relay_control);
            self.next_hello = now.saturating_add(RETRY);
        }
        self.tick_peer_relay(socket, now);
        for (&tag, peer) in &mut self.peers {
            if peer.route.as_ref().is_some_and(|r| now >= r.expires) {
                peer.reset_probes();
                peer.route = None;
                peer.report(now, self.session.as_ref());
            }
            let Some(route) = &mut peer.route else {
                continue;
            };
            if self.policy != PathPolicy::RelayOnly {
                if let Some(session) = &mut self.session {
                    if now >= route.next_query {
                        route.awaiting_candidate = session
                            .frame(QUERY, self.me, tag, &[0; 6])
                            .transmit(socket, self.server, &self.ticket, &mut self.relay_control);
                        route.next_query = now.saturating_add(if route.candidate.is_some() {
                            PULSE
                        } else {
                            RETRY
                        });
                    }
                }
                route.probe(
                    socket,
                    self.me,
                    tag,
                    now,
                    &mut peer.next_probe,
                    &mut peer.stats,
                )?;
            }
            if let Some(session) = &mut self.session {
                peer.measure(
                    tag,
                    ViaRelay {
                        socket,
                        server: self.server,
                        ticket: &self.ticket,
                        session,
                        local: self.me,
                        now,
                    },
                );
            }
            if let Some(route) = &mut peer.route {
                let direct = route.direct(now);
                if let (Some(channel), Some(report)) =
                    (&mut route.discovery, &mut peer.stats.mtu_discovery)
                {
                    if let Some(remote) = direct {
                        channel.tick(
                            mtu::Context {
                                local: self.me,
                                now,
                                budget: &mut peer.mtu_budget,
                                report,
                            },
                            mtu::Hop::Direct(socket, remote),
                            tag,
                        )?;
                    } else {
                        channel.reset_direct();
                    }
                    if let Some(session) = &mut self.session {
                        channel.tick(
                            mtu::Context {
                                local: self.me,
                                now,
                                budget: &mut peer.mtu_budget,
                                report,
                            },
                            mtu::Hop::Relay(ViaRelay {
                                socket,
                                server: self.server,
                                ticket: &self.ticket,
                                session,
                                local: self.me,
                                now,
                            }),
                            tag,
                        )?;
                    }
                }
                if let Some(state) = &mut route.adaptive {
                    let both = self.session.is_some() && direct.is_some();
                    let size = route.discovery.as_ref().and_then(|c| c.preference(now));
                    state.update(&peer.stats, now, both, size);
                }
            }
            peer.report(now, self.session.as_ref());
            if peer.stats.fec.is_some() {
                peer.fec_tick(
                    fec::Link {
                        socket,
                        to: self.server,
                        me: self.me,
                        peer: tag,
                        relay: self.session.as_mut().map(|s| (s, &self.ticket)),
                    },
                    now,
                );
            }
        }
        Ok(())
    }

    fn registration_reply(&mut self, socket: &UdpSocket, f: &Frame<'_>, now: Duration) {
        let Some(attempt) = &mut self.registration else {
            return;
        };
        if now >= attempt.deadline || f.src != ZERO || f.seq != 0 {
            return;
        }
        match f.kind {
            CHALLENGE
                if f.nonce == attempt.hello
                    && f.body.len() == 23
                    && f.body[0] == u8::from(self.policy == PathPolicy::RelayOnly) =>
            {
                let mut token = ZERO;
                token.copy_from_slice(&f.body[1..17]);
                if token == ZERO {
                    return;
                }
                let Some(observed) = address(&f.body[17..]) else {
                    return;
                };
                attempt.cookie = Some((token, observed));
                Frame {
                    kind: CONFIRM,
                    src: self.me,
                    dst: ZERO,
                    nonce: attempt.hello,
                    seq: 0,
                    body: f.body,
                }
                .transmit(
                    socket,
                    self.server,
                    &self.ticket,
                    &mut self.relay_control,
                );
            }
            ACK if f.body.is_empty() => {
                let Some((_, observed)) = attempt.cookie.filter(|(token, _)| *token == f.nonce)
                else {
                    return;
                };
                let changed = self.observed.replace(observed) != Some(observed);
                self.session = Some(Session::new(f.nonce, now));
                self.registration = None;
                self.next_ping = now.saturating_add(PULSE);
                for peer in self.peers.values_mut() {
                    peer.cancel_measurement();
                    if let Some(route) = &mut peer.route {
                        if changed {
                            route.set_candidate(None, now, &mut peer.stats.probes);
                        }
                        route.awaiting_candidate = false;
                        route.next_query = Duration::ZERO;
                    }
                    peer.report(now, self.session.as_ref());
                }
            }
            _ => (),
        }
    }

    fn safe(&self, addr: Addr, signed_peer: Addr, bound: Addr) -> bool {
        let ip = *addr.ip();
        if addr.port() < 1024
            || addr == self.server
            || addr == self.local
            || addr == bound
            || Some(addr) == self.observed
            || (self.overlay.0..=self.overlay.1).contains(&u32::from(ip))
        {
            return false;
        }
        let Some(class) = scope(ip) else {
            return false;
        };
        if scope(*self.server.ip()) != Some(class) {
            return false;
        }
        // A loopback lab must explicitly bind its own signed loopback socket.
        if ip.is_loopback() {
            return bound.ip().is_loopback() && bound == self.local && addr == signed_peer;
        }
        if ip == *bound.ip() || ip == *self.local.ip() || ip == *self.server.ip() {
            return false;
        }
        // The isolated NAT lab spans multiple TEST-NET subnets. A relay
        // address alone cannot authorize a whole private or shared range.
        class == 0 || ip.is_documentation() || addr == signed_peer
    }

    fn receive_relay(
        &mut self,
        socket: &UdpSocket,
        f: &Frame<'_>,
        now: Duration,
    ) -> Option<Inbound> {
        if matches!(f.kind, CHALLENGE | ACK) {
            self.registration_reply(socket, f, now);
            return None;
        }
        let session = self.session.as_mut()?;
        if now.saturating_sub(session.alive) >= CLIENT_LIFE
            || f.nonce != session.token
            || !session.rx.accept(f.seq)
        {
            return None;
        }
        if f.kind == PONG && f.src == ZERO && f.body.is_empty() {
            session.alive = now;
            return None;
        }
        let candidate = if f.kind == CANDIDATE && self.policy != PathPolicy::RelayOnly {
            let peer = self.peers.get_mut(&f.src)?;
            let route = peer.route.as_mut()?;
            if !route.accept_announcement(now) {
                return None;
            }
            let signed_peer = peer.endpoint;
            let SocketAddr::V4(bound) = socket.local_addr().ok()? else {
                return None;
            };
            address(f.body).filter(|&a| self.safe(a, signed_peer, bound))
        } else {
            None
        };
        let peer = self.peers.get_mut(&f.src)?;
        let route = peer.route.as_mut()?;
        if now >= route.expires {
            return None;
        }
        if let Some(remote) = candidate {
            route.set_candidate(Some(remote), now, &mut peer.stats.probes);
        }
        // MSP1 cannot be a WireGuard message type. Consume the entire
        // namespace here, including disabled, malformed and unknown probes.
        if let Some(kind) = mtu::relay_kind(f) {
            let channel = route.discovery.as_mut()?;
            channel.receive(
                mtu::Context {
                    local: self.me,
                    now,
                    budget: &mut peer.mtu_budget,
                    report: peer.stats.mtu_discovery.as_mut()?,
                },
                mtu::Hop::Relay(ViaRelay {
                    socket,
                    server: self.server,
                    ticket: &self.ticket,
                    session: self.session.as_mut()?,
                    local: self.me,
                    now,
                }),
                f.body,
                kind,
            );
            return None;
        }
        if f.kind == DELIVERY && f.body.starts_with(MAGIC) {
            if fec::is_relay(f.body) {
                return peer.receive_fec(Mode::Relay, self.me, f.src, f.body, now);
            }
            peer.receive_measurement(
                f,
                ViaRelay {
                    socket,
                    server: self.server,
                    ticket: &self.ticket,
                    session: self.session.as_mut()?,
                    local: self.me,
                    now,
                },
            );
            return None;
        }
        (f.kind == DELIVERY && f.body.len() >= 32)
            .then(|| Inbound::Data(peer.endpoint, f.body.to_vec()))
    }

    pub fn inbound(
        &mut self,
        socket: &UdpSocket,
        source: Addr,
        packet: &[u8],
        now: Duration,
    ) -> Result<Option<Inbound>> {
        let Some(f) = Frame::parse(packet) else {
            return Ok(None);
        };
        if matches!(f.kind, peer::FORWARD | peer::DELIVERY) {
            return Ok(self
                .receive_peer_relay(socket, source, packet, &f, now)
                .map(|(from, data)| Inbound::Data(from, data)));
        }
        if f.dst != self.me {
            return Ok(None);
        }
        if source == self.server {
            if !valid(packet, &self.ticket) {
                return Ok(None);
            }
            return Ok(self.receive_relay(socket, &f, now));
        }
        // The sender must match the exact candidate admitted by safe().
        if self.policy == PathPolicy::RelayOnly {
            return Ok(None);
        }
        let Some(peer) = self.peers.get_mut(&f.src) else {
            return Ok(None);
        };
        let Some(route) = &mut peer.route else {
            return Ok(None);
        };
        if now >= route.expires
            || route.candidate != Some(source)
            || (now >= route.candidate_until && route.direct(now).is_none())
        {
            return Ok(None);
        }
        if fec::is_direct(f.kind) {
            if route.direct(now) == Some(source) {
                return Ok(peer.receive_fec(Mode::Direct, self.me, f.src, packet, now));
            }
            return Ok(None);
        }
        if mtu::is_direct(f.kind) {
            if let (Some(channel), Some(report), Some(remote)) = (
                &mut route.discovery,
                &mut peer.stats.mtu_discovery,
                (now < route.direct_until).then_some(source),
            ) {
                channel.receive(
                    mtu::Context {
                        local: self.me,
                        now,
                        budget: &mut peer.mtu_budget,
                        report,
                    },
                    mtu::Hop::Direct(socket, remote),
                    packet,
                    f.kind,
                );
            }
            return Ok(None);
        }
        if !valid(packet, &route.key) {
            return Ok(None);
        }
        match f.kind {
            PROBE
                if f.body.is_empty()
                    && f.nonce != ZERO
                    && route.control.rx.accept(f.seq)
                    && peer.echo_limit.allows(now, 4) =>
            {
                let mut response = route.control.frame(ECHO, self.me, f.src, &[]);
                response.nonce = f.nonce;
                response.transmit(socket, source, &route.key, &mut peer.stats.control);
            }
            ECHO if f.body.is_empty()
                && route.challenge.is_some_and(|(nonce, _)| nonce == f.nonce)
                && now < peer.next_probe
                && route.control.rx.accept(f.seq) =>
            {
                let Some((_, sent)) = route.challenge.take() else {
                    return Ok(None);
                };
                peer.stats.probes.reply(sent, now);
                if now >= route.direct_until {
                    if let Some(channel) = &mut route.peer_channel {
                        channel.reset_requests();
                    }
                    if let Some(state) = &mut route.adaptive {
                        *state = stats::Adaptive::default();
                    }
                    if let Some(channel) = &mut route.discovery {
                        channel.reset_direct();
                    }
                    if let Some(channel) = &mut route.fec {
                        channel.invalidate(Mode::Direct);
                    }
                }
                route.direct_until = now.saturating_add(DIRECT_LIFE);
                peer.report(now, self.session.as_ref());
            }
            DIRECT
                if f.body.len() >= 32
                    && f.nonce == ZERO
                    && route.direct(now) == Some(source)
                    && route.data.rx.accept(f.seq) =>
            {
                return Ok(Some(Inbound::Data(peer.endpoint, f.body.to_vec())));
            }
            _ => (),
        }
        Ok(None)
    }

    pub fn send(&mut self, socket: &UdpSocket, dst: Addr, packet: &[u8]) -> Result<()> {
        self.send_at(socket, dst, packet, boot())
    }

    fn send_at(
        &mut self,
        socket: &UdpSocket,
        dst: Addr,
        packet: &[u8],
        now: Duration,
    ) -> Result<()> {
        if !(32..=MAX_BODY).contains(&packet.len()) {
            return Ok(());
        }
        let Some((&tag, peer)) = self.peers.iter_mut().find(|(_, p)| p.endpoint == dst) else {
            return Ok(());
        };
        let Some(route) = &mut peer.route else {
            return Ok(());
        };
        match route.destination(now, self.session.as_ref()) {
            Some((Destination::Direct(remote), _)) => {
                if route.data.frame(DIRECT, self.me, tag, packet).transmit(
                    socket,
                    remote,
                    &route.key,
                    &mut peer.stats.direct,
                ) && route.fec.is_some()
                {
                    peer.fec_sent(
                        fec::Link {
                            socket,
                            to: remote,
                            me: self.me,
                            peer: tag,
                            relay: None,
                        },
                        packet,
                        now,
                    );
                }
            }
            Some((Destination::PeerRelay, _)) => {
                self.send_via_peer(socket, tag, packet, now, false);
            }
            Some((Destination::Relay, _)) => {
                if let Some(session) = &mut self.session {
                    if session.frame(FORWARD, self.me, tag, packet).transmit(
                        socket,
                        self.server,
                        &self.ticket,
                        &mut peer.stats.relay,
                    ) && route.fec.is_some()
                    {
                        peer.fec_sent(
                            fec::Link {
                                socket,
                                to: self.server,
                                me: self.me,
                                peer: tag,
                                relay: Some((session, &self.ticket)),
                            },
                            packet,
                            now,
                        );
                    }
                }
            }
            None => {}
        }
        Ok(())
    }

    // Called only after the inner WireGuard and ACL checks produced a TUN packet.
    pub(crate) fn verified_rx(
        &mut self,
        from: Addr,
        source: Addr,
        packet: &[u8],
        now: Duration,
    ) -> Option<Vec<u8>> {
        let peer = self.peers.values_mut().find(|p| p.endpoint == from)?;
        let mode = if source == self.server {
            peer.stats.relay.verified_rx(packet.len());
            Mode::Relay
        } else if packet.get(4) == Some(&peer::DELIVERY) {
            if let Some(stats) = &mut peer.stats.peer_relay {
                stats.verified_rx(packet.len());
            }
            Mode::PeerRelay
        } else {
            peer.stats.direct.verified_rx(packet.len());
            Mode::Direct
        };
        let channel = peer.route.as_mut()?.fec.as_mut()?;
        channel.original(mode, Frame::parse(packet)?.body, now)
    }

    pub(crate) fn recovery_result(&mut self, from: Addr, accepted: bool) {
        if let Some(report) = self
            .peers
            .values_mut()
            .find(|p| p.endpoint == from)
            .and_then(|p| p.stats.fec.as_mut())
        {
            report.result(accepted);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "admin";
    const B: &str = "server";
    const PROOF: [u8; 32] = [9; 32];
    const START: Duration = Duration::from_secs(100);

    fn socket() -> Result<UdpSocket> {
        let s = UdpSocket::bind(("127.0.0.1", 0))?;
        s.set_read_timeout(Some(Duration::from_secs(1)))?;
        Ok(s)
    }

    fn addr(s: &UdpSocket) -> Result<Addr> {
        match s.local_addr()? {
            SocketAddr::V4(a) => Ok(a),
            _ => anyhow::bail!("expected IPv4"),
        }
    }

    fn read(s: &UdpSocket) -> Result<(Addr, Vec<u8>)> {
        let mut buf = [0; MAX_PACKET + 1];
        let (n, SocketAddr::V4(source)) = s.recv_from(&mut buf)? else {
            anyhow::bail!("expected IPv4");
        };
        Ok((source, buf[..n].to_vec()))
    }

    fn network() -> Result<Network> {
        let mut net: Network =
            serde_json::from_str(include_str!("../../crates/policy/examples/network.json"))?;
        net.nodes.retain(|n| n.id == A || n.id == B);
        net.mtu = 1280;
        Ok(net)
    }

    fn directory() -> Result<Directory> {
        Directory::new(BTreeMap::from([(A.into(), [1; 32]), (B.into(), [2; 32])]))
    }

    fn dispatch(d: &mut Directory, s: &UdpSocket, now: Duration) -> Result<()> {
        let (src, packet) = read(s)?;
        d.receive(s, src, &packet, now)?;
        Ok(())
    }

    fn control(paths: &mut Paths, s: &UdpSocket, now: Duration) -> Result<()> {
        let (src, packet) = read(s)?;
        assert_eq!(paths.inbound(s, src, &packet, now)?, None);
        Ok(())
    }

    fn register(d: &mut Directory, relay: &UdpSocket, p: &mut Paths, s: &UdpSocket) -> Result<()> {
        p.tick(s, START)?;
        for _ in 0..2 {
            dispatch(d, relay, START)?;
            control(p, s, START)?;
        }
        assert!(p.session.is_some());
        Ok(())
    }

    #[test]
    #[ignore = "requires loopback UDP sockets"]
    fn challenge_is_bound_to_the_observed_socket_and_single_use() -> Result<()> {
        let (s, r, other) = (socket()?, socket()?, socket()?);
        let mut d = directory()?;
        let mut a = Paths::new(addr(&r)?, A, [1; 32], &network()?, PathPolicy::RelayAllowed)?;
        a.tick(&s, START)?;
        dispatch(&mut d, &r, START)?;
        control(&mut a, &s, START)?;
        let (from, reply) = read(&r)?;
        d.receive(&r, addr(&other)?, &reply, START)?;
        assert!(d.members[&a.me].binding.is_none());
        let mut corrupt = reply.clone();
        corrupt[HEADER + 1] ^= 1;
        d.receive(&r, from, &corrupt, START)?;
        assert!(d.members[&a.me].binding.is_none());
        d.receive(&r, from, &reply, START)?;
        control(&mut a, &s, START)?;
        assert!(d.members[&a.me].binding.is_some());
        d.receive(&r, from, &reply, START + BIND_LIFE)?;
        assert!(d
            .members
            .get_mut(&a.me)
            .context("member")?
            .current(START + BIND_LIFE)
            .is_none());
        Ok(())
    }

    #[test]
    #[ignore = "requires loopback UDP sockets"]
    fn relay_rejects_replay_forgery_and_spoofed_addresses() -> Result<()> {
        let (sa, sb, r) = (socket()?, socket()?, socket()?);
        let net = network()?;
        let mut d = directory()?;
        let mut a = Paths::new(addr(&r)?, A, [1; 32], &net, PathPolicy::RelayOnly)?;
        let mut b = Paths::new(addr(&r)?, B, [2; 32], &net, PathPolicy::RelayAllowed)?;
        register(&mut d, &r, &mut a, &sa)?;
        register(&mut d, &r, &mut b, &sb)?;
        a.set_key(
            B,
            Zeroizing::new(PROOF),
            None,
            None,
            None,
            START + BIND_LIFE,
        )?;
        b.set_key(
            A,
            Zeroizing::new(PROOF),
            None,
            None,
            None,
            START + BIND_LIFE,
        )?;
        a.tick(&sa, START)?;
        a.send_at(&sa, a.peers[&b.me].endpoint, &[4; MAX_BODY], START)?;
        let (from, request) = read(&r)?;
        assert_eq!(request.len(), MAX_PACKET);
        d.receive(&r, addr(&sb)?, &request, START)?;
        d.receive(&r, from, &request, START)?;
        d.receive(&r, from, &request, START)?;
        let (src, delivered) = read(&sb)?;
        assert_eq!(src, addr(&r)?);
        assert_eq!(d.members[&b.me].egress.count, 1);
        assert!(b.inbound(&sb, from, &delivered, START)?.is_none());
        let mut forged = delivered.clone();
        forged[HEADER] ^= 1;
        assert!(b.inbound(&sb, src, &forged, START)?.is_none());
        assert_eq!(
            b.inbound(&sb, src, &delivered, START)?,
            Some(Inbound::Data(b.peers[&a.me].endpoint, vec![4; MAX_BODY]))
        );
        assert!(b.inbound(&sb, src, &delivered, START)?.is_none());
        assert!(
            d.members[&a.me]
                .binding
                .as_ref()
                .context("registered")?
                .private
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires loopback UDP sockets"]
    fn direct_requires_proof_and_falls_back_then_recovers() -> Result<()> {
        let (sa, sb, r) = (socket()?, socket()?, socket()?);
        let mut net = network()?;
        for node in &mut net.nodes {
            node.endpoint = Some(addr(if node.id == A { &sa } else { &sb })?);
        }
        let mut d = directory()?;
        let mut a = Paths::new(addr(&r)?, A, [1; 32], &net, PathPolicy::RelayAllowed)?;
        let mut b = Paths::new(addr(&r)?, B, [2; 32], &net, PathPolicy::RelayAllowed)?;
        register(&mut d, &r, &mut a, &sa)?;
        register(&mut d, &r, &mut b, &sb)?;
        a.set_key(
            B,
            Zeroizing::new(PROOF),
            None,
            None,
            None,
            START + BIND_LIFE,
        )?;
        b.set_key(
            A,
            Zeroizing::new(PROOF),
            None,
            None,
            None,
            START + BIND_LIFE,
        )?;
        let dst = a.peers[&b.me].endpoint;
        a.tick(&sa, START)?;
        b.tick(&sb, START)?;
        dispatch(&mut d, &r, START)?;
        dispatch(&mut d, &r, START)?;
        control(&mut a, &sa, START)?;
        control(&mut b, &sb, START)?;
        assert_eq!(dst, addr(&sb)?);
        // Merely announcing an address never activates a direct route.
        a.tick(&sa, START)?;
        b.tick(&sb, START)?;
        control(&mut a, &sa, START)?;
        control(&mut b, &sb, START)?;
        let (src, echo) = read(&sa)?;
        let mut corrupt = echo.clone();
        corrupt[HEADER] ^= 1;
        a.inbound(&sa, src, &corrupt, START)?;
        a.inbound(&sa, addr(&sa)?, &echo, START)?;
        assert_eq!(a.peers[&b.me].stats.selected, Mode::Relay);
        assert!(a.peers[&b.me].stats.probes.snapshot(START)["rtt_ms"].is_null());
        a.inbound(&sa, src, &echo, START)?;
        a.inbound(&sa, src, &echo, START)?;
        assert_eq!(
            a.peers[&b.me].stats.probes.snapshot(START)["reply_total"],
            1
        );
        control(&mut b, &sb, START)?;
        assert_eq!(a.peers[&b.me].stats.selected, Mode::Direct);
        assert_eq!(b.peers[&a.me].stats.selected, Mode::Direct);
        a.send_at(&sa, dst, &[4; 64], START)?;
        let (from, data) = read(&sb)?;
        assert_eq!(from, addr(&sa)?);
        let mut forged = data.clone();
        forged[HEADER] ^= 1;
        assert!(b.inbound(&sb, from, &forged, START)?.is_none());
        assert_eq!(
            b.inbound(&sb, from, &data, START)?,
            Some(Inbound::Data(b.peers[&a.me].endpoint, vec![4; 64]))
        );
        b.set_key(
            A,
            Zeroizing::new(PROOF),
            None,
            None,
            None,
            START + 2 * BIND_LIFE,
        )?;
        assert!(b.inbound(&sb, from, &data, START)?.is_none());

        let later = START + DIRECT_LIFE;
        a.tick(&sa, later)?;
        assert_eq!(a.peers[&b.me].stats.selected, Mode::Relay);
        a.inbound(&sa, src, &echo, later)?;
        let sample = a.peers[&b.me].stats.probes.snapshot(later);
        assert!(sample["rtt_ms"].is_null());
        assert_eq!(sample["reply_total"], 1);
        assert_eq!(a.peers[&b.me].stats.selected, Mode::Relay);
        a.send_at(&sa, dst, &[4; 64], later)?;
        // Relay receives ping, lookup, then WG forwarding. Discard the first
        // two control requests to simulate packet loss.
        for _ in 0..2 {
            let _ = read(&r)?;
        }
        dispatch(&mut d, &r, later)?;
        control(&mut b, &sb, later)?; // peer probe, arriving before the relay data
        let (source, relayed) = read(&sb)?;
        assert_eq!(source, addr(&r)?);
        assert!(b.inbound(&sb, source, &relayed, later)?.is_some());
        control(&mut a, &sa, later)?;
        assert_eq!(a.peers[&b.me].stats.selected, Mode::Direct);
        let row = stats::test_row(&a, later);
        assert_eq!(row["switch_total"], 3);
        assert_eq!(row["direct"]["tx_bytes_total"], 157);
        assert_eq!(row["relay"]["tx_bytes_total"], 157);
        assert_eq!(row["probes"]["reply_total"], 2);
        assert_eq!(row["relay_contact_age_ms"], 6000.0);
        b.tick(&sb, START + BIND_LIFE)?;
        assert!(b.peers[&a.me].route.is_none());
        Ok(())
    }

    #[test]
    #[ignore = "requires loopback UDP sockets"]
    fn probes_timeout_once_and_rekey_cancels_pending_probe() -> Result<()> {
        let (sa, sb, relay) = (socket()?, socket()?, socket()?);
        let mut p = Paths::new(
            addr(&relay)?,
            A,
            [1; 32],
            &network()?,
            PathPolicy::RelayAllowed,
        )?;
        p.set_key(
            B,
            Zeroizing::new(PROOF),
            None,
            None,
            None,
            START + BIND_LIFE,
        )?;
        let peer = p.peers.get_mut(&identity(B)).unwrap();
        let route = peer.route.as_mut().unwrap();
        route.set_candidate(Some(addr(&sb)?), START, &mut peer.stats.probes);
        p.tick(&sa, START)?;
        let (_, probe) = read(&sb)?;
        let mut echo = Frame::parse(&probe).unwrap();
        echo.kind = ECHO;
        std::mem::swap(&mut echo.src, &mut echo.dst);
        echo.send(&sb, addr(&sa)?, &Zeroizing::new(PROOF))?;
        let end = START + PROBE_INTERVAL;
        control(&mut p, &sa, end)?; // Correct response, missed the deadline.
        p.tick(&sa, end)?;
        p.tick(&sa, end)?;
        let row = stats::test_row(&p, end);
        assert_eq!(row["probes"]["sent_total"], 2);
        assert_eq!(row["probes"]["timeout_total"], 1);
        assert_eq!(row["probes"]["response_ratio"], 0.0);
        assert!(row["probes"]["rtt_ms"].is_null());
        p.set_key(
            B,
            Zeroizing::new([8; 32]),
            None,
            None,
            None,
            START + BIND_LIFE,
        )?;
        let row = stats::test_row(&p, end);
        assert_eq!(row["probes"]["cancelled_total"], 1);
        assert_eq!(row["probes"]["timeout_total"], 1);
        assert!(row["probes"]["response_ratio"].is_null());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires loopback UDP sockets"]
    fn mtu_direct_requires_matching_ack_and_restarts_after_candidate_change() -> Result<()> {
        use rustix::net::sockopt::{ip_mtu_discover, set_ip_mtu_discover, Ipv4PathMtuDiscovery};
        let (sa, sb, relay) = (socket()?, socket()?, socket()?);
        let key = Zeroizing::new([6; 32]);
        let mut a = Paths::new(
            addr(&relay)?,
            A,
            [1; 32],
            &network()?,
            PathPolicy::RelayAllowed,
        )?;
        a.set_key(
            B,
            Zeroizing::new(PROOF),
            None,
            Some(key.clone()),
            None,
            START + BIND_LIFE,
        )?;
        let id = identity(B);
        let peer = a.peers.get_mut(&id).unwrap();
        let route = peer.route.as_mut().unwrap();
        route.set_candidate(Some(addr(&sb)?), START, &mut peer.stats.probes);
        route.direct_until = START + DIRECT_LIFE;
        peer.next_probe = START + DIRECT_LIFE;
        set_ip_mtu_discover(&sa, Ipv4PathMtuDiscovery::DONT)?;
        a.tick(&sa, START)?;
        assert_eq!(ip_mtu_discover(&sa)?, Ipv4PathMtuDiscovery::DONT);
        let (_, bytes) = read(&sb)?;
        assert_eq!(bytes.len() + 28, 729);
        assert!(valid(&bytes, &key));
        assert!(!valid(&bytes, &Zeroizing::new(PROOF)));
        let request = Frame::parse(&bytes).unwrap();
        assert_eq!(request.kind, 16);
        const CAP: [u8; 2] = 1433u16.to_be_bytes();
        const BASE: [u8; 2] = 729u16.to_be_bytes();
        let mut reply = Frame {
            src: id,
            dst: a.me,
            kind: 17,
            seq: 1,
            nonce: request.nonce,
            body: &BASE,
        };
        let ack = reply.encode(&mut [0; MAX_PACKET], &key)?.to_vec();
        let mut wrong = ack.clone();
        *wrong.last_mut().unwrap() ^= 1;
        let mut invalid = vec![wrong];
        reply.kind = 19; // ACK for the other path
        invalid.push(reply.encode(&mut [0; MAX_PACKET], &key)?.to_vec());
        reply.kind = 17;
        reply.body = &CAP;
        invalid.push(reply.encode(&mut [0; MAX_PACKET], &key)?.to_vec());
        reply.body = &BASE;
        reply.nonce[0] ^= 1;
        invalid.push(reply.encode(&mut [0; MAX_PACKET], &key)?.to_vec());
        for packet in invalid {
            assert!(a.inbound(&sa, addr(&sb)?, &packet, START)?.is_none());
        }
        a.inbound(&sa, addr(&sa)?, &ack, START)?;
        a.tick(&sa, START)?;
        let row = stats::test_row(&a, START);
        assert!(row["path_mtu_bytes"].is_null());
        assert_eq!(row["mtu_discovery"]["direct"]["ack_total"], 0);
        for _ in 0..2 {
            assert!(a.inbound(&sa, addr(&sb)?, &ack, START)?.is_none());
        }
        a.tick(&sa, START)?;
        let row = stats::test_row(&a, START);
        assert_eq!(row["mtu_discovery"]["direct"]["ack_total"], 1);
        assert_eq!(row["path_mtu_bytes"], 729);
        assert_eq!(row["probes"]["reply_total"], 0);
        let t = START + RETRY;
        a.tick(&sa, t)?;
        let (_, cap) = read(&sb)?;
        assert_eq!(cap.len() + 28, 1433);
        reply.nonce = Frame::parse(&cap).unwrap().nonce;
        reply.seq = 2;
        reply.body = &CAP;
        let late = reply.encode(&mut [0; MAX_PACKET], &key)?.to_vec();
        a.inbound(&sa, addr(&sb)?, &late, t + RETRY)?;
        a.tick(&sa, t + RETRY)?;
        let row = stats::test_row(&a, t + RETRY);
        assert_eq!(row["path_mtu_bytes"], 729);
        assert_eq!(row["mtu_discovery"]["direct"]["timeout_total"], 1);
        let peer = a.peers.get_mut(&id).unwrap();
        peer.route
            .as_mut()
            .unwrap()
            .set_candidate(None, t + RETRY, &mut peer.stats.probes);
        a.tick(&sa, t + RETRY)?;
        let row = stats::test_row(&a, t + RETRY);
        assert!(row["mtu_discovery"]["direct"]["confirmed_outer_bytes"].is_null());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires loopback UDP sockets"]
    fn mtu_relay_requires_end_to_end_proof_and_never_counts_as_data() -> Result<()> {
        let (sa, sb, r) = (socket()?, socket()?, socket()?);
        let mut d = directory()?;
        let mut a = Paths::new(addr(&r)?, A, [1; 32], &network()?, PathPolicy::RelayOnly)?;
        let mut b = Paths::new(addr(&r)?, B, [2; 32], &network()?, PathPolicy::RelayOnly)?;
        register(&mut d, &r, &mut a, &sa)?;
        register(&mut d, &r, &mut b, &sb)?;
        let key = Zeroizing::new([6; 32]);
        let expires = START + BIND_LIFE;
        a.set_key(
            B,
            Zeroizing::new(PROOF),
            None,
            Some(key.clone()),
            None,
            expires,
        )?;
        b.set_key(
            A,
            Zeroizing::new(PROOF),
            None,
            Some(key.clone()),
            None,
            expires,
        )?;
        a.tick(&sa, START)?;
        dispatch(&mut d, &r, START)?;
        let (from, request) = read(&sb)?;
        assert_eq!(request.len() + 28, 729);
        assert_eq!(request[4], mtu::DELIVERY_DF);
        assert!(b.inbound(&sb, from, &request, START)?.is_none());
        dispatch(&mut d, &r, START)?;
        let (_, response) = read(&sa)?;
        assert_eq!(response.len() + 28, 216);
        let ack = Frame::parse(&response).unwrap().body;
        assert!(valid(ack, &key));
        let mut damaged = ack.to_vec();
        damaged[HEADER] ^= 1;
        wrap_delivery(&mut a, &sa, b.me, &damaged, START)?;
        a.tick(&sa, START)?;
        assert!(stats::test_row(&a, START)["path_mtu_bytes"].is_null());
        for _ in 0..2 {
            wrap_delivery(&mut a, &sa, b.me, ack, START)?;
        }
        a.tick(&sa, START)?;
        let row = stats::test_row(&a, START);
        assert_eq!(row["path_mtu_bytes"], 729);
        assert_eq!(row["mtu_discovery"]["relay"]["ack_total"], 1);
        assert_eq!(row["mtu_discovery"]["direct"]["sent_total"], 0);
        assert_eq!(row["relay"]["tx_packets_total"], 0);
        assert_eq!(row["probes"]["reply_total"], 0);
        let restart = START + CLIENT_LIFE;
        a.tick(&sa, restart)?;
        let row = stats::test_row(&a, restart);
        assert!(row["mtu_discovery"]["relay"]["confirmed_outer_bytes"].is_null());
        assert_eq!(row["mtu_discovery"]["relay"]["ack_total"], 1);
        Ok(())
    }

    // A directory can wrap any bytes in a new authenticated DELIVERY.
    // It cannot create a matching peer proof or reopen an old sequence.
    fn wrap_delivery(
        receiver: &mut Paths,
        socket: &UdpSocket,
        src: Id,
        body: &[u8],
        now: Duration,
    ) -> Result<()> {
        let session = receiver.session.as_ref().unwrap();
        let frame = Frame {
            kind: DELIVERY,
            src,
            dst: receiver.me,
            body,
            nonce: session.token,
            seq: session.rx.high + 1,
        };
        let mut buf = [0; MAX_PACKET];
        let packet = frame.encode(&mut buf, &receiver.ticket)?;
        assert!(receiver
            .inbound(socket, receiver.server, packet, now)?
            .is_none());
        Ok(())
    }

    #[test]
    #[ignore = "requires loopback UDP sockets"]
    fn relay_rtt_requires_a_fresh_end_to_end_echo_and_never_enables_direct() -> Result<()> {
        let (sa, sb, r) = (socket()?, socket()?, socket()?);
        let mut d = directory()?;
        let mut a = Paths::new(addr(&r)?, A, [1; 32], &network()?, PathPolicy::RelayOnly)?;
        let mut b = Paths::new(addr(&r)?, B, [2; 32], &network()?, PathPolicy::RelayOnly)?;
        register(&mut d, &r, &mut a, &sa)?;
        register(&mut d, &r, &mut b, &sb)?;
        let key = Zeroizing::new([6; 32]);
        let expires = START + BIND_LIFE;
        a.set_key(
            B,
            Zeroizing::new(PROOF),
            Some(key.clone()),
            None,
            None,
            expires,
        )?;
        b.set_key(
            A,
            Zeroizing::new(PROOF),
            Some(key.clone()),
            None,
            None,
            expires,
        )?;
        a.tick(&sa, START)?;
        dispatch(&mut d, &r, START)?;
        let (src, received) = read(&sb)?;
        assert_eq!(received.len(), 2 * usize::from(ENVELOPE));
        let request = Frame::parse(&received).unwrap().body;
        assert!(b.inbound(&sb, src, &received, START)?.is_none());
        dispatch(&mut d, &r, START)?;
        let (src, response) = read(&sa)?;
        assert_eq!(response.len(), received.len());
        assert_eq!(src, addr(&r)?);
        let echo = Frame::parse(&response).unwrap().body;
        assert!(valid(echo, &key));
        assert!(!valid(echo, &a.ticket));

        // A new valid outer tag never suffices for a mismatched, reflected,
        // malformed or tampered inner response. These must not consume the
        // expected sequence or disturb the live nonce.
        wrap_delivery(&mut a, &sa, b.me, request, START)?;
        let mut corrupt = echo.to_vec();
        corrupt[HEADER] ^= 1;
        wrap_delivery(&mut a, &sa, b.me, &corrupt, START)?;
        for case in 0..6 {
            let mut wrong = Frame::parse(echo).unwrap();
            match case {
                0 => wrong.nonce[0] ^= 1,
                1 => wrong.src = a.me,
                2 => wrong.dst = b.me,
                3 => wrong.kind = ECHO,
                4 => wrong.body = &[1],
                _ => wrong.seq = 0,
            }
            let mut buf = [0; MAX_PACKET];
            wrap_delivery(&mut a, &sa, b.me, wrong.encode(&mut buf, &key)?, START)?;
        }
        assert_eq!(stats::test_row(&a, START)["relay_probes"]["reply_total"], 0);
        let now = START + Duration::from_millis(75);
        wrap_delivery(&mut a, &sa, b.me, echo, now)?;
        wrap_delivery(&mut a, &sa, b.me, echo, now)?;
        let row = stats::test_row(&a, now);
        assert_eq!(row["relay_probes"]["reply_total"], 1);
        assert_eq!(row["relay_probes"]["rtt_ms"], 75.0);
        assert_eq!(row["relay_probe_control"]["tx_bytes_total"], 186);
        assert_eq!(row["relay"]["tx_bytes_total"], 0);
        assert_eq!(row["probes"]["sent_total"], 0);
        assert_eq!(row["comparison"]["reason"], "relay_only");
        assert!(row["comparison"]["candidate"].is_null());
        assert_eq!(row["selected"], "relay");

        // The peer replay window outlives a registration and duplicate key install.
        let later = START + PROBE_INTERVAL;
        b.session = Some(Session::new([8; 16], later));
        b.set_key(
            A,
            Zeroizing::new(PROOF),
            Some(key.clone()),
            None,
            None,
            expires,
        )?;
        wrap_delivery(&mut b, &sb, a.me, request, later)?;
        assert_eq!(
            stats::test_row(&b, later)["relay_probe_control"]["tx_packets_total"],
            1
        );
        a.tick(&sa, later)?;
        wrap_delivery(&mut a, &sa, b.me, echo, later)?;
        let end = later + PROBE_INTERVAL;
        a.tick(&sa, end)?;
        a.tick(&sa, end)?;
        let row = stats::test_row(&a, end);
        assert_eq!(row["relay_probes"]["sent_total"], 3);
        assert_eq!(row["relay_probes"]["timeout_total"], 1);
        a.set_key(
            B,
            Zeroizing::new([7; 32]),
            Some(Zeroizing::new([8; 32])),
            None,
            None,
            expires,
        )?;
        a.tick(&sa, end)?;
        let row = stats::test_row(&a, end);
        assert_eq!(row["relay_probes"]["sent_total"], 3);
        assert_eq!(row["relay_probes"]["cancelled_total"], 1);
        assert!(row["relay_probes"]["rtt_ms"].is_null());
        assert!(row["relay_probes"]["response_ratio"].is_null());
        Ok(())
    }

    #[test]
    fn restricts_candidates_and_malformed_packets() -> Result<()> {
        let server: Addr = "1.1.1.1:52200".parse()?;
        let mut p = Paths::new(server, A, [1; 32], &network()?, PathPolicy::RelayAllowed)?;
        let bound: Addr = "8.8.8.8:5000".parse()?;
        p.observed = Some("8.8.4.4:5001".parse()?);
        for candidate in [
            "127.0.0.1:1234",
            "10.0.0.1:7777",
            "100.64.1.1:8800",
            "169.254.169.254:8080",
            "224.0.0.2:5200",
            "192.88.99.1:5000",
            "192.0.2.5:5000",
            "198.18.1.1:5000",
            "10.250.0.123:5000",
            "1.2.3.4:53",
            "0.0.0.0:1234",
            "1.1.1.1:52200",
            "1.1.1.1:52201",
            "8.8.8.8:6000",
            "8.8.4.4:5001",
            "255.255.255.255:8888",
        ] {
            let addr = candidate.parse()?;
            assert!(!p.safe(addr, addr, bound), "{candidate}");
        }
        assert!(p.safe(
            "1.2.3.4:4000".parse()?,
            p.peers[&identity(B)].endpoint,
            bound
        ));
        assert!(p
            .set_key(B, Zeroizing::new([1; 32]), None, None, None, START)
            .is_err());
        assert!(p
            .set_key("unknown", Zeroizing::new(PROOF), None, None, None, START)
            .is_err());
        for n in [
            0,
            1,
            4,
            HEADER,
            HEADER + TAG - 1,
            MAX_PACKET,
            MAX_PACKET + 1,
            65536,
        ] {
            let mut packet = vec![0; n];
            assert!(Frame::parse(&packet).is_none());
            if n >= MAGIC.len() {
                packet[..MAGIC.len()].copy_from_slice(MAGIC);
                assert_eq!(Frame::parse(&packet).is_some(), n == MAX_PACKET);
                assert!(!valid(&packet, &p.ticket));
            }
        }
        Ok(())
    }

    #[test]
    fn limits_nonpublic_candidates_to_the_intended_scope() -> Result<()> {
        let mut p = Paths::new(
            "127.0.0.1:52200".parse()?,
            A,
            [1; 32],
            &network()?,
            PathPolicy::RelayAllowed,
        )?;
        let signed = p.peers[&identity(B)].endpoint;
        let any: Addr = "0.0.0.0:51101".parse()?;
        let public: Addr = "1.2.3.4:4000".parse()?;
        let broadcast: Addr = "127.0.0.255:4000".parse()?;
        assert!(p.safe(signed, signed, p.local));
        assert!(!p.safe(broadcast, broadcast, p.local));
        assert!(!p.safe(signed, signed, any));
        assert!(!p.safe(p.local, signed, p.local));
        assert!(!p.safe("127.0.0.1:65535".parse()?, signed, p.local));
        assert!(!p.safe(public, public, p.local));

        for (relay, peer) in [
            ("10.10.10.10:52200", "10.11.1.1:4000"),
            ("172.16.1.1:52200", "172.31.255.2:4000"),
            ("192.168.1.1:52200", "192.168.2.1:4000"),
            ("100.64.0.1:52200", "100.127.255.1:4000"),
        ] {
            p.server = relay.parse()?;
            let peer: Addr = peer.parse()?;
            assert!(p.safe(peer, peer, any));
            assert!(!p.safe(peer, signed, any));
            assert!(!p.safe(Addr::new(*peer.ip(), 4001), peer, any));
            assert!(!p.safe(signed, signed, p.local));
            assert!(!p.safe(public, public, any));
        }
        p.server = "192.0.2.1:52200".parse()?;
        assert!(!p.safe(public, public, any));
        assert!(p.safe("198.51.100.4:54000".parse()?, signed, any));
        p.local = "198.51.100.4:51101".parse()?;
        assert!(!p.safe("198.51.100.4:54000".parse()?, signed, any));
        Ok(())
    }

    #[test]
    fn accepts_one_announcement_during_each_query_window() -> Result<()> {
        let mut p = Paths::new(
            "192.0.2.1:52200".parse()?,
            A,
            [1; 32],
            &network()?,
            PathPolicy::RelayAllowed,
        )?;
        p.set_key(
            B,
            Zeroizing::new(PROOF),
            None,
            None,
            None,
            START + BIND_LIFE,
        )?;
        let peer = p.peers.get_mut(&identity(B)).unwrap();
        let route = peer.route.as_mut().unwrap();
        route.next_query = START + RETRY;
        assert!(!route.accept_announcement(START));
        route.awaiting_candidate = true;
        assert!(route.accept_announcement(START));
        assert!(!route.accept_announcement(START));
        route.awaiting_candidate = true;
        assert!(!route.accept_announcement(START + RETRY));
        Ok(())
    }

    #[test]
    fn peers_keep_their_probe_budget_when_candidates_or_keys_change() -> Result<()> {
        let mut p = Paths::new(
            "192.0.2.1:52200".parse()?,
            A,
            [1; 32],
            &network()?,
            PathPolicy::RelayAllowed,
        )?;
        p.set_key(
            B,
            Zeroizing::new(PROOF),
            None,
            None,
            None,
            START + BIND_LIFE,
        )?;
        let id = identity(B);
        let peer = p.peers.get_mut(&id).unwrap();
        let route = peer.route.as_mut().unwrap();
        route.set_candidate(
            Some("198.51.100.4:54000".parse()?),
            START,
            &mut peer.stats.probes,
        );
        peer.stats.probes.sent();
        route.challenge = Some(([5; 16], START));
        route.direct_until = START + DIRECT_LIFE;
        peer.next_probe = START + PROBE_INTERVAL;
        assert!(peer.echo_limit.allows(START, 1));
        route.set_candidate(
            Some("198.51.100.4:54001".parse()?),
            START,
            &mut peer.stats.probes,
        );
        assert!(route.direct(START).is_none());
        assert!(route.challenge.is_none());
        assert_eq!(peer.stats.probes.snapshot(START)["cancelled_total"], 1);
        assert_eq!(peer.next_probe, START + PROBE_INTERVAL);
        p.set_key(
            B,
            Zeroizing::new([10; 32]),
            None,
            None,
            None,
            START + BIND_LIFE,
        )?;
        let peer = p.peers.get_mut(&id).unwrap();
        assert_eq!(peer.next_probe, START + PROBE_INTERVAL);
        assert!(!peer.echo_limit.allows(START, 1));
        Ok(())
    }

    #[test]
    fn sequence_window_and_quota_are_bounded() {
        let mut w = Window::default();
        for good in [1, 129, 2, 4, u64::MAX, u64::MAX - 127] {
            assert!(w.accept(good));
        }
        for stale in [0, 1, 2, 128, 129, u64::MAX, u64::MAX - 128] {
            assert!(!w.accept(stale));
        }
        let mut quota = Limit::default();
        assert!(quota.allows(START, 1));
        assert!(!quota.allows(START, 1));
        assert!(quota.allows(START + RETRY, 1));
    }
}
