//! Discovery and final proof use the same UDP socket. The G09 caller
//! takes ownership of it. Standalone diagnostics discard it immediately.
use super::{
    external, identity, key, lan_pair, node_key, not_local, proof, random, stun, wire, Addr, Check,
    Network, Tx,
};
use crate::{
    auto::{Config, PathPolicy},
    runtime::boot,
    store::{self, Role, Store},
};
use anyhow::{bail, ensure, Context, Result};
use ed25519_dalek::{SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use std::{
    collections::VecDeque,
    net::{SocketAddr, UdpSocket},
    time::Duration,
};

const POLL: Duration = Duration::from_millis(250);
const CHECK: Duration = Duration::from_millis(150);

struct Attempt {
    net: Network,
    local: Addr,
    signed_peer: Addr,
    private: SigningKey,
    peer: VerifyingKey,
    observer: VerifyingKey,
    generation: u64,
    issued: u64,
    expires: u64,
    context: [u8; 32],
    src: super::Id,
    dst: super::Id,
}

impl Attempt {
    fn authorize(state: &Store, opts: &Check, vpn: bool) -> Result<Self> {
        ensure!(
            state.data.role == Role::Node && state.data.auto(),
            "NAT checks require an auto node"
        );
        let saved = state
            .data
            .accepted
            .as_ref()
            .context("no accepted snapshot")?;
        let (verified, net) = state.validate(saved.snapshot.clone())?;
        let mut expected = saved.mark.clone();
        let mark = verified.mark;
        expected.verified_at = mark.verified_at;
        ensure!(mark == expected, "NAT check checkpoint mismatch");
        let cfg = Config::parse(&verified.snapshot.manifest.payload)?;
        ensure!(
            state.data.guard.as_ref() == Some(&net) && state.data.path_approved(&cfg),
            "pending local network approval"
        );
        ensure!(
            matches!(
                cfg.path_policy,
                Some(PathPolicy::DirectOnly | PathPolicy::RelayAllowed | PathPolicy::Adaptive)
            ),
            "NAT checks require an explicit signed policy permitting direct paths"
        );
        Self::prepare(state, opts, &cfg, &mark, net, vpn)
    }

    fn prepare(
        state: &Store,
        opts: &Check,
        cfg: &Config,
        mark: &nagiori_trust::HighWater,
        net: Network,
        vpn: bool,
    ) -> Result<Self> {
        if vpn {
            ensure!(
                cfg.path_policy == Some(PathPolicy::DirectOnly),
                "direct NAT VPN requires signed direct-only policy"
            );
            ensure!(net.mtu <= 1440, "direct NAT VPN requires MTU <= 1440");
        }
        let me = net.node(state.local(&net)?)?;
        let other = net.node(&opts.peer)?;
        let (from, to) = if opts.accept {
            (other, me)
        } else {
            (me, other)
        };
        net.decide(from, to, &opts.protocol, opts.port)
            .context("NAT check denied by ACL")?;
        let mut local = me.endpoint.context("missing local endpoint")?;
        let signed_peer = other.endpoint.context("missing peer endpoint")?;
        if let Some(ip) = opts.bind_ip {
            local.set_ip(ip);
        }
        ensure!(
            super::allowed_port(local.port())
                && !net.cidr.contains(local.ip())
                && (external(&net, local, opts.lab)
                    || (!opts.lab
                        && local.ip().is_private()
                        && !matches!(local.ip().octets()[3], 0 | 255))),
            "invalid local address for NAT check"
        );
        ensure!(
            external(&net, opts.observer, opts.lab)
                && opts.observer.ip() != local.ip()
                && cfg.relay != Some(opts.observer)
                && not_local(*opts.observer.ip())
                && net.nodes.iter().all(|n| n.endpoint != Some(opts.observer)),
            "invalid or conflicting observer address"
        );
        if opts.allow_lan {
            ensure!(Some(local)==me.endpoint && lan_pair(&net,local,signed_peer,opts.lab)
                && not_local(*signed_peer.ip()),"LAN check requires approved, distinct local and peer endpoints on the same private /24");
        }
        let peer = node_key(other)?;
        let observer = key(&opts.observer_key)?;
        ensure!(
            net.nodes
                .iter()
                .all(|n| node_key(n).is_ok_and(|k| k != observer)),
            "observer must use a separate key"
        );
        let seed = state.auth_seed(&net)?;
        let private = SigningKey::from_bytes((&seed[..32]).try_into()?);
        let context = Sha256::digest(serde_json::to_vec(&(
            if vpn {
                "nagiori/g09/connect/v1"
            } else {
                "nagiori/g08/consent/v1"
            },
            &mark.network,
            &mark.owner_pub,
            &mark.owner_pq,
            mark.generation,
            &mark.manifest_hash,
            &from.id,
            &to.id,
            &opts.protocol,
            opts.port,
            opts.observer,
            observer.to_bytes(),
            opts.lab,
        ))?)
        .into();
        let issued = store::now()?;
        ensure!(
            issued >= mark.verified_at && issued < mark.expires,
            "lease expired or clock rolled back"
        );
        let expires = issued.saturating_add(wire::TTL).min(mark.expires);
        Ok(Self {
            src: identity(&me.id),
            dst: identity(&other.id),
            local,
            signed_peer,
            net,
            private,
            peer,
            observer,
            generation: mark.generation,
            context,
            issued,
            expires,
        })
    }

    fn offer(&self, opts: &Check, tx: Tx, mapped: Addr, cookie: [u8; 36]) -> Result<wire::Offer> {
        ensure!(
            external(&self.net, mapped, opts.lab) && mapped.ip() != opts.observer.ip(),
            "invalid STUN mapping"
        );
        Ok(wire::Offer {
            context: self.context,
            src: self.src,
            dst: self.dst,
            tx,
            mapped,
            lan: opts.allow_lan.then_some(self.local),
            issued: self.issued,
            expires: self.expires,
            cookie,
        })
    }

    fn candidates(
        &self,
        opts: &Check,
        own: &wire::Offer,
        peer: &wire::Offer,
    ) -> Result<VecDeque<Path>> {
        let mut paths = VecDeque::new();
        if let (Some(local), Some(remote)) = (own.lan, peer.lan) {
            ensure!(
                opts.allow_lan
                    && local == self.local
                    && remote == self.signed_peer
                    && lan_pair(&self.net, local, remote, opts.lab)
                    && not_local(*remote.ip()),
                "unapproved LAN candidate"
            );
            paths.push_back(Path {
                local,
                remote,
                lan: true,
            });
        }
        let remote = peer.mapped;
        ensure!(
            external(&self.net, remote, opts.lab)
                && remote.ip() != self.local.ip()
                && remote.ip() != opts.observer.ip()
                && not_local(*remote.ip()),
            "forbidden STUN candidate"
        );
        // Shared public addresses can represent this device. Use only the
        // explicitly pinned LAN pair when both mappings have the same IP.
        if remote.ip() != own.mapped.ip() && !paths.iter().any(|p| p.remote == remote) {
            paths.push_back(Path {
                local: own.mapped,
                remote,
                lan: false,
            });
        }
        ensure!(!paths.is_empty(), "no permitted remote candidate");
        Ok(paths)
    }
}

#[derive(Clone, Copy)]
struct Path {
    local: Addr,
    remote: Addr,
    lan: bool,
}

struct Exchange {
    own: wire::Offer,
    remote: Option<wire::Offer>,
    peer_seq: u8,
    ready: bool,
    polls: u8,
    outstanding: VecDeque<([u8; 32], Option<Tx>)>,
}

impl Exchange {
    fn new(own: wire::Offer) -> Self {
        Self {
            own,
            remote: None,
            peer_seq: 0,
            ready: false,
            polls: 0,
            outstanding: VecDeque::new(),
        }
    }

    fn poll(&mut self, private: &SigningKey) -> wire::Packet {
        let seen = self.remote.as_ref().map(|p| p.tx);
        self.polls += 1;
        let poll = self.own.poll(private, self.polls, seen);
        if self.outstanding.len() == 4 {
            self.outstanding.pop_front();
        }
        self.outstanding
            .push_back((Sha256::digest(poll).into(), seen));
        poll
    }

    fn receive(&mut self, b: &[u8], attempt: &Attempt, now: u64) {
        let Some(i) = self
            .outstanding
            .iter()
            .position(|(h, _)| b.get(4..36) == Some(h))
        else {
            return;
        };
        let (hash, seen) = self.outstanding[i];
        let Some(response) = wire::Signed::from_receipt(b, &hash, &attempt.observer, now) else {
            return;
        };
        // Discard older hashes too. A delayed receipt cannot roll back
        // an observer-confirmed change to a still-unpaired transaction.
        self.outstanding.drain(..=i);
        let other = &response.offer;
        if other.src != self.own.dst
            || other.dst != self.own.src
            || other.context != self.own.context
            || other.tx == self.own.tx
            || response.seen.is_some_and(|v| v != self.own.tx)
            || self.remote.as_ref().is_some_and(|old| {
                if old.tx == other.tx {
                    old != other || response.seq <= self.peer_seq
                } else {
                    self.ready || other.issued < old.issued
                }
            })
            || !response.valid(&attempt.peer)
        {
            return;
        }
        // Neither a signed old offer nor an observer alone can establish
        // consent. Both sides must name the other's freshly generated ID.
        self.ready |= response.seen == Some(self.own.tx) && seen == Some(other.tx);
        self.peer_seq = response.seq;
        self.remote = Some(response.offer);
    }
}

struct Trial {
    path: Path,
    state: proof::Proof,
    binding: [u8; 32],
    sent: u8,
    grace: u8,
    next: Duration,
}

impl Trial {
    fn new(path: Path, exchange: &Exchange, accept: bool) -> Result<Self> {
        let remote = exchange.remote.as_ref().context("missing consent")?;
        let binding = if accept {
            remote.binding(&exchange.own, path.lan)
        } else {
            exchange.own.binding(remote, path.lan)
        };
        Ok(Self {
            path,
            state: proof::Proof::new(binding, !accept),
            binding,
            sent: 0,
            grace: 0,
            next: Duration::ZERO,
        })
    }
}

fn send(socket: &UdpSocket, b: &[u8], to: Addr) -> Result<()> {
    // A failed send consumes its scheduled attempt. A transient failure
    // on the LAN must still allow the independently verified STUN path.
    match socket.send_to(b, to) {
        Ok(n) => ensure!(n == b.len(), "short UDP write"),
        Err(e) if super::transient(&e) => (),
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

struct Verified {
    path: Path,
    binding: [u8; 32],
    expires: u64,
}

fn discover(socket: &UdpSocket, opts: &Check, a: &Attempt) -> Result<Verified> {
    let start = boot();
    let mut next_binding = start;
    let mut bindings = 0;
    let mut transaction = random()?;
    let mut next_poll = start;
    let mut exchange: Option<Exchange> = None;
    let mut paths = VecDeque::new();
    let mut trial: Option<Trial> = None;
    let mut started = None;
    let mut buf = [0; 65536];
    let mut received = 0;
    loop {
        let t = boot();
        let now = store::now()?;
        let live = now >= a.issued
            && now < a.expires
            && t.saturating_sub(start) < Duration::from_secs(wire::TTL);
        if !live {
            bail!("NAT check expired before mutual consent or direct verification");
        }
        if t >= next_binding && bindings < 5 {
            if exchange.is_some() {
                transaction = random()?;
            }
            send(socket, &stun::request(transaction), opts.observer)?;
            bindings += 1;
            next_binding = t + if exchange.is_some() {
                Duration::from_secs(3)
            } else {
                Duration::from_millis(500)
            };
        }
        if let Some(e) = &mut exchange {
            if let Some(peer) = &e.remote {
                ensure!(peer.live(now), "peer consent expired");
            }
            if t >= next_poll
                && e.polls < wire::MAX_POLLS
                && started.is_none_or(|at| t.saturating_sub(at) < Duration::from_secs(1))
            {
                send(socket, &e.poll(&a.private), opts.observer)?;
                next_poll = t + POLL;
            }
            if e.ready && started.is_none() {
                let remote = e.remote.as_ref().context("missing reciprocal consent")?;
                paths = a.candidates(opts, &e.own, remote)?;
                started = Some(t);
            }
            if started.is_some() {
                if trial.is_none() {
                    let path = paths.pop_front().context(
                        "direct UDP verification failed, check NAT mapping and firewall",
                    )?;
                    trial = Some(Trial::new(path, e, opts.accept)?);
                }
                if let Some(active) = &mut trial {
                    if t >= active.next {
                        if active.state.complete() && (active.grace >= 3 || active.sent == 16) {
                            let end = e.remote.as_ref().context("missing peer offer")?.expires;
                            return Ok(Verified {
                                path: active.path,
                                binding: active.binding,
                                expires: a.expires.min(end),
                            });
                        }
                        if active.sent == 16 {
                            trial = None;
                            continue;
                        }
                        if active.state.complete() {
                            active.grace += 1;
                        }
                        let check = active.state.next(&a.private)?;
                        send(socket, &check, active.path.remote)?;
                        active.sent += 1;
                        active.next = t + CHECK;
                    }
                }
            } else if e.polls >= wire::MAX_POLLS && t >= next_poll {
                bail!("no matching signed consent from peer or pinned observer");
            }
        } else if bindings >= 5 && t >= next_binding {
            bail!("no valid STUN Binding response from observer");
        }
        let (size, from) = match socket.recv_from(&mut buf) {
            Ok((n, SocketAddr::V4(from))) => (n, from),
            Ok(_) => continue,
            Err(err) if super::transient(&err) => continue,
            Err(err) => return Err(err.into()),
        };
        received += 1;
        ensure!(received <= 256, "UDP input budget exhausted");
        let b = &buf[..size];
        if from == opts.observer {
            if let Some((mapped, cookie)) = stun::parse(b, transaction) {
                if let Some(e) = &exchange {
                    ensure!(e.own.mapped == mapped, "NAT mapping changed during check");
                } else {
                    exchange = Some(Exchange::new(a.offer(opts, transaction, mapped, cookie)?));
                    next_binding = t + Duration::from_secs(3);
                }
            } else if size == wire::SIZE {
                if let Some(e) = &mut exchange {
                    e.receive(b, a, now);
                }
            }
        } else if let Some(active) = &mut trial {
            if from == active.path.remote && size == proof::SIZE {
                active.state.receive(b, &a.peer);
            }
        }
    }
}

pub(crate) fn check(opts: Check, redact: bool) -> Result<()> {
    // Hold the writer lock for this one short attempt. No changing approval,
    // credentials or generation underneath an outstanding signed consent.
    let state = Store::open(&opts.state)?;
    let a = Attempt::authorize(&state, &opts, false)?;
    let socket = UdpSocket::bind(a.local).context("bind signed UDP port for NAT check")?;
    socket.set_read_timeout(Some(Duration::from_millis(25)))?;
    socket.set_write_timeout(Some(Duration::from_millis(25)))?;
    let path = discover(&socket, &opts, &a)?.path;
    // Keep the public report on an allowlist even if more diagnostics are added.
    let mut report = serde_json::json!({
        "reachable": true,
        "provisional": true,
        "path": if path.lan { "lan" } else { "stun" },
    });
    if !redact {
        report["peer"] = opts.peer.into();
        report["generation"] = a.generation.into();
        report["local_candidate"] = path.local.to_string().into();
        report["remote_candidate"] = path.remote.to_string().into();
    }
    println!("{report}");
    Ok(())
}

pub(crate) struct Candidate {
    pub remote: Addr,
    pub peer: String,
    pub binding: [u8; 32],
    pub expires: u64,
}

pub(crate) fn preflight(
    state: &Store,
    opts: &Check,
    accepted: &store::Accepted,
    net: &Network,
) -> Result<()> {
    ensure!(state.data.auto(), "direct NAT VPN requires v3 auto");
    Attempt::prepare(
        state,
        opts,
        &Config::parse(&accepted.snapshot.manifest.payload)?,
        &accepted.mark,
        net.clone(),
        true,
    )?;
    Ok(())
}

pub(crate) fn connect(state: &Store, opts: Check) -> Result<(UdpSocket, Candidate)> {
    let a = Attempt::authorize(state, &opts, true)?;
    let socket = UdpSocket::bind(a.local).context("bind signed NAT UDP port")?;
    socket.set_read_timeout(Some(Duration::from_millis(25)))?;
    socket.set_write_timeout(Some(Duration::from_millis(25)))?;
    let verified = discover(&socket, &opts, &a)?;
    socket.set_read_timeout(None)?;
    socket.set_write_timeout(None)?;
    Ok((
        socket,
        Candidate {
            remote: verified.path.remote,
            peer: opts.peer,
            binding: verified.binding,
            expires: verified.expires,
        },
    ))
}
