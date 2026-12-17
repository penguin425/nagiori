//! UDP rendezvous, authenticated direct-path checks and opaque WireGuard relay.
//! This layer never changes the engine's signed peer-to-endpoint bindings.
use crate::runtime::boot;
use anyhow::{ensure, Context, Result};
use hmac::{Hmac, Mac};
use nagiori_policy::Network;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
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
    let mut bytes = ZERO;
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

    fn send(&self, socket: &UdpSocket, to: Addr, key: &Secret) {
        if self.body.len() > MAX_BODY {
            return;
        }
        let mut buf = [0; MAX_PACKET];
        buf[..4].copy_from_slice(MAGIC);
        buf[4] = self.kind;
        buf[5..21].copy_from_slice(&self.src);
        buf[21..37].copy_from_slice(&self.dst);
        buf[37..53].copy_from_slice(&self.nonce);
        buf[53..61].copy_from_slice(&self.seq.to_be_bytes());
        let end = HEADER + self.body.len();
        buf[HEADER..end].copy_from_slice(self.body);
        let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(&**key) else {
            return;
        };
        mac.update(&buf[..end]);
        buf[end..end + TAG].copy_from_slice(&mac.finalize().into_bytes());
        // Backpressure and unreachable destinations count as datagram loss.
        let _ = socket.send_to(&buf[..end + TAG], to);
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
            Frame {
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
        Frame {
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
                },
            );
        }
        Ok(Self {
            members,
            total: Limit::default(),
        })
    }

    fn receive(&mut self, socket: &UdpSocket, source: Addr, packet: &[u8], now: Duration) {
        let Some(f) = Frame::parse(packet) else {
            return;
        };
        if source.port() < 1024 || scope(*source.ip()).is_none() || !self.total.allows(now, 65_536)
        {
            return;
        }
        let Some(sender) = self.members.get_mut(&f.src) else {
            return;
        };
        if !valid(packet, &sender.ticket) {
            return;
        }
        if matches!(f.kind, REGISTER | CONFIRM) {
            sender.register(socket, source, &f, now);
            return;
        }
        if !sender.traffic.allows(now, 8192) {
            return;
        }
        let Some(bound) = sender.current(now) else {
            return;
        };
        if source != bound.source
            || f.nonce != bound.session.token
            || !bound.session.rx.accept(f.seq)
        {
            return;
        }
        bound.session.alive = now;
        match f.kind {
            PING if f.dst == ZERO && f.body.is_empty() => {
                let response = bound.session.frame(PONG, ZERO, f.src, &[]);
                response.send(socket, source, &sender.ticket);
            }
            QUERY if !bound.private && f.dst != f.src && f.body.len() == 6 => {
                let Some(other) = self.members.get_mut(&f.dst).and_then(|p| p.current(now)) else {
                    return;
                };
                if other.private {
                    return;
                }
                let addr = addr_bytes(other.source);
                let Some(sender) = self.members.get_mut(&f.src) else {
                    return;
                };
                if let Some(bound) = &mut sender.binding {
                    bound.session.frame(CANDIDATE, f.dst, f.src, &addr).send(
                        socket,
                        source,
                        &sender.ticket,
                    );
                }
            }
            FORWARD if f.dst != f.src && f.body.len() >= 32 => {
                let Some(other) = self.members.get_mut(&f.dst) else {
                    return;
                };
                if !other.egress.allows(now, 8192) {
                    return;
                }
                let Some(target) = other.current(now) else {
                    return;
                };
                let to = target.source;
                target.session.frame(DELIVERY, f.src, f.dst, f.body).send(
                    socket,
                    to,
                    &other.ticket,
                );
            }
            _ => (),
        }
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
                directory.receive(&socket, source, &buf[..n], boot())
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
    expires: Duration,
    candidate: Option<Addr>,
    candidate_until: Duration,
    direct_until: Duration,
    challenge: Option<Id>,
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

    fn set_candidate(&mut self, remote: Option<Addr>, now: Duration) {
        if self.candidate != remote {
            self.challenge = None;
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
    ) -> Result<()> {
        let Some(remote) = self.candidate else {
            return Ok(());
        };
        // An established peer can continue proving reachability even during
        // a directory outage. Stale, unverified candidates are discarded.
        if now >= self.candidate_until && self.direct(now).is_none() {
            self.candidate = None;
            self.challenge = None;
            return Ok(());
        }
        if now >= *next_probe {
            let challenge = random()?;
            let mut frame = self.control.frame(PROBE, me, target, &[]);
            frame.nonce = challenge;
            frame.send(socket, remote, &self.key);
            self.challenge = Some(challenge);
            *next_probe = now.saturating_add(PROBE_INTERVAL);
        }
        Ok(())
    }
}

struct Peer {
    id: String,
    endpoint: Addr,
    route: Option<Route>,
    direct: Option<bool>,
    // A changed candidate or a fresh key must not reset the traffic budget.
    next_probe: Duration,
    echo_limit: Limit,
}

impl Peer {
    fn report(&mut self, now: Duration, registered: bool) {
        let Some(route) = &self.route else {
            return;
        };
        let direct = route.direct(now).is_some();
        if now < route.expires && (direct || registered) && self.direct != Some(direct) {
            eprintln!(
                "path peer={} mode={}",
                self.id,
                if direct { "direct" } else { "relay" }
            );
            self.direct = Some(direct);
        }
    }
}

pub struct Paths {
    server: Addr,
    local: Addr,
    observed: Option<Addr>,
    me: Id,
    ticket: Secret,
    private: bool,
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
        relay_only: bool,
    ) -> Result<Self> {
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
                    direct: None,
                    next_probe: Duration::ZERO,
                    echo_limit: Limit::default(),
                },
            );
        }
        Ok(Self {
            server,
            local,
            observed: None,
            me,
            ticket: Zeroizing::new(ticket),
            private: relay_only,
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

    pub fn set_key(&mut self, id: &str, probe: [u8; 32], expires: Duration) -> Result<()> {
        ensure!(
            probe != [0; 32] && probe != *self.ticket,
            "invalid independent path key"
        );
        let peer = self
            .peers
            .get_mut(&identity(id))
            .context("path peer not configured")?;
        ensure!(peer.id == id, "path identity collision");
        if let Some(route) = &mut peer.route {
            if *route.key == probe {
                // Never reset replay windows or extend a key on duplicate install.
                route.expires = route.expires.min(expires);
                return Ok(());
            }
        }
        peer.route = Some(Route {
            key: Zeroizing::new(probe),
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
        Ok(())
    }

    pub fn tick(&mut self, socket: &UdpSocket, now: Duration) -> Result<()> {
        if self
            .session
            .as_ref()
            .is_some_and(|s| now.saturating_sub(s.alive) >= CLIENT_LIFE)
        {
            self.session = None;
            self.next_hello = Duration::ZERO;
        }
        if let Some(session) = &mut self.session {
            if now >= self.next_ping {
                session
                    .frame(PING, self.me, ZERO, &[])
                    .send(socket, self.server, &self.ticket);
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
            body[0] = u8::from(self.private);
            Frame {
                kind: REGISTER,
                src: self.me,
                dst: ZERO,
                nonce: hello,
                seq: 0,
                body: &body,
            }
            .send(socket, self.server, &self.ticket);
            self.next_hello = now.saturating_add(RETRY);
        }
        for (&tag, peer) in &mut self.peers {
            if peer.route.as_ref().is_some_and(|r| now >= r.expires) {
                peer.route = None;
                peer.direct = None;
            }
            let Some(route) = &mut peer.route else {
                continue;
            };
            if !self.private {
                if let Some(session) = &mut self.session {
                    if now >= route.next_query {
                        session.frame(QUERY, self.me, tag, &[0; 6]).send(
                            socket,
                            self.server,
                            &self.ticket,
                        );
                        route.awaiting_candidate = true;
                        route.next_query = now.saturating_add(if route.candidate.is_some() {
                            PULSE
                        } else {
                            RETRY
                        });
                    }
                }
                route.probe(socket, self.me, tag, now, &mut peer.next_probe)?;
            }
            peer.report(now, self.session.is_some());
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
                    && f.body[0] == u8::from(self.private) =>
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
                .send(socket, self.server, &self.ticket);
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
                    if let Some(route) = &mut peer.route {
                        if changed {
                            route.set_candidate(None, now);
                        }
                        route.awaiting_candidate = false;
                        route.next_query = Duration::ZERO;
                    }
                    peer.report(now, true);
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
    ) -> Option<(Addr, Vec<u8>)> {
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
        let candidate = if f.kind == CANDIDATE && !self.private {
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
            route.set_candidate(Some(remote), now);
        }
        (f.kind == DELIVERY && f.body.len() >= 32).then(|| (peer.endpoint, f.body.to_vec()))
    }

    pub fn inbound(
        &mut self,
        socket: &UdpSocket,
        source: Addr,
        packet: &[u8],
        now: Duration,
    ) -> Result<Option<(Addr, Vec<u8>)>> {
        let Some(f) = Frame::parse(packet) else {
            return Ok(None);
        };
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
        if self.private {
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
            || !valid(packet, &route.key)
        {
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
                response.send(socket, source, &route.key);
            }
            ECHO if f.body.is_empty()
                && Some(f.nonce) == route.challenge
                && now < peer.next_probe
                && route.control.rx.accept(f.seq) =>
            {
                route.challenge = None;
                route.direct_until = now.saturating_add(DIRECT_LIFE);
                peer.report(now, self.session.is_some());
            }
            DIRECT
                if f.body.len() >= 32
                    && f.nonce == ZERO
                    && route.direct(now) == Some(source)
                    && route.data.rx.accept(f.seq) =>
            {
                return Ok(Some((peer.endpoint, f.body.to_vec())));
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
        if now >= route.expires {
            return Ok(());
        }
        if let Some(remote) = route.direct(now) {
            route
                .data
                .frame(DIRECT, self.me, tag, packet)
                .send(socket, remote, &route.key);
        } else if let Some(session) = &mut self.session {
            if now.saturating_sub(session.alive) < CLIENT_LIFE {
                session.frame(FORWARD, self.me, tag, packet).send(
                    socket,
                    self.server,
                    &self.ticket,
                );
            }
        }
        Ok(())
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
        d.receive(s, src, &packet, now);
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
        let mut a = Paths::new(addr(&r)?, A, [1; 32], &network()?, false)?;
        a.tick(&s, START)?;
        dispatch(&mut d, &r, START)?;
        control(&mut a, &s, START)?;
        let (from, reply) = read(&r)?;
        d.receive(&r, addr(&other)?, &reply, START);
        assert!(d.members[&a.me].binding.is_none());
        let mut corrupt = reply.clone();
        corrupt[HEADER + 1] ^= 1;
        d.receive(&r, from, &corrupt, START);
        assert!(d.members[&a.me].binding.is_none());
        d.receive(&r, from, &reply, START);
        control(&mut a, &s, START)?;
        assert!(d.members[&a.me].binding.is_some());
        d.receive(&r, from, &reply, START + BIND_LIFE);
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
        let mut a = Paths::new(addr(&r)?, A, [1; 32], &net, true)?;
        let mut b = Paths::new(addr(&r)?, B, [2; 32], &net, false)?;
        register(&mut d, &r, &mut a, &sa)?;
        register(&mut d, &r, &mut b, &sb)?;
        a.set_key(B, PROOF, START + BIND_LIFE)?;
        b.set_key(A, PROOF, START + BIND_LIFE)?;
        a.tick(&sa, START)?;
        a.send_at(&sa, a.peers[&b.me].endpoint, &[4; MAX_BODY], START)?;
        let (from, request) = read(&r)?;
        assert_eq!(request.len(), MAX_PACKET);
        d.receive(&r, addr(&sb)?, &request, START);
        d.receive(&r, from, &request, START);
        d.receive(&r, from, &request, START);
        let (src, delivered) = read(&sb)?;
        assert_eq!(src, addr(&r)?);
        assert_eq!(d.members[&b.me].egress.count, 1);
        assert!(b.inbound(&sb, from, &delivered, START)?.is_none());
        let mut forged = delivered.clone();
        forged[HEADER] ^= 1;
        assert!(b.inbound(&sb, src, &forged, START)?.is_none());
        assert_eq!(
            b.inbound(&sb, src, &delivered, START)?,
            Some((b.peers[&a.me].endpoint, vec![4; MAX_BODY]))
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
        let mut a = Paths::new(addr(&r)?, A, [1; 32], &net, false)?;
        let mut b = Paths::new(addr(&r)?, B, [2; 32], &net, false)?;
        register(&mut d, &r, &mut a, &sa)?;
        register(&mut d, &r, &mut b, &sb)?;
        a.set_key(B, PROOF, START + BIND_LIFE)?;
        b.set_key(A, PROOF, START + BIND_LIFE)?;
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
        assert_eq!(a.peers[&b.me].direct, Some(false));
        a.inbound(&sa, src, &echo, START)?;
        control(&mut b, &sb, START)?;
        assert_eq!(a.peers[&b.me].direct, Some(true));
        assert_eq!(b.peers[&a.me].direct, Some(true));
        a.send_at(&sa, dst, &[4; 64], START)?;
        let (from, data) = read(&sb)?;
        assert_eq!(from, addr(&sa)?);
        let mut forged = data.clone();
        forged[HEADER] ^= 1;
        assert!(b.inbound(&sb, from, &forged, START)?.is_none());
        assert_eq!(
            b.inbound(&sb, from, &data, START)?,
            Some((b.peers[&a.me].endpoint, vec![4; 64]))
        );
        b.set_key(A, PROOF, START + 2 * BIND_LIFE)?;
        assert!(b.inbound(&sb, from, &data, START)?.is_none());

        let later = START + DIRECT_LIFE;
        a.tick(&sa, later)?;
        assert_eq!(a.peers[&b.me].direct, Some(false));
        a.inbound(&sa, src, &echo, later)?;
        assert_eq!(a.peers[&b.me].direct, Some(false));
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
        assert_eq!(a.peers[&b.me].direct, Some(true));
        b.tick(&sb, START + BIND_LIFE)?;
        assert!(b.peers[&a.me].route.is_none());
        Ok(())
    }

    #[test]
    fn restricts_candidates_and_malformed_packets() -> Result<()> {
        let server: Addr = "1.1.1.1:52200".parse()?;
        let mut p = Paths::new(server, A, [1; 32], &network()?, false)?;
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
        assert!(p.set_key(B, [1; 32], START).is_err());
        assert!(p.set_key("unknown", PROOF, START).is_err());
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
        let mut p = Paths::new("127.0.0.1:52200".parse()?, A, [1; 32], &network()?, false)?;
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
        let mut p = Paths::new("192.0.2.1:52200".parse()?, A, [1; 32], &network()?, false)?;
        p.set_key(B, PROOF, START + BIND_LIFE)?;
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
        let mut p = Paths::new("192.0.2.1:52200".parse()?, A, [1; 32], &network()?, false)?;
        p.set_key(B, PROOF, START + BIND_LIFE)?;
        let id = identity(B);
        let peer = p.peers.get_mut(&id).unwrap();
        let route = peer.route.as_mut().unwrap();
        route.set_candidate(Some("198.51.100.4:54000".parse()?), START);
        route.challenge = Some([5; 16]);
        route.direct_until = START + DIRECT_LIFE;
        peer.next_probe = START + PROBE_INTERVAL;
        assert!(peer.echo_limit.allows(START, 1));
        route.set_candidate(Some("198.51.100.4:54001".parse()?), START);
        assert!(route.direct(START).is_none());
        assert!(route.challenge.is_none());
        assert_eq!(peer.next_probe, START + PROBE_INTERVAL);
        p.set_key(B, [10; 32], START + BIND_LIFE)?;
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
