//! Workers own only TLS state. Only the packet loop may install a PSK.
//! A replacement generation drops the entire collection of worker handles,
//! so a late completion can never install a key into a newer engine.
use super::{
    tls::{Negotiated, Session},
    Config, PathPolicy, SUITE,
};
use crate::{runtime::boot, store::Store};
use anyhow::{ensure, Context, Result};
use nagiori_policy::Network;
use nagiori_wire::Engine;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream},
    sync::Arc,
    thread::{self, JoinHandle},
    time::Duration,
};
const TIMEOUT: Duration = Duration::from_secs(4);
const RETRY: Duration = Duration::from_secs(1);
const LIMIT: usize = 16;

// Never let a trickle of bytes extend the handshake timeout indefinitely.
struct Timed(TcpStream, Duration);
impl Timed {
    fn left(&self) -> io::Result<Duration> {
        self.1
            .checked_sub(boot())
            .filter(|n| !n.is_zero())
            .ok_or(io::ErrorKind::TimedOut.into())
    }
}
impl Read for Timed {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        self.0.set_read_timeout(Some(self.left()?))?;
        self.0.read(b)
    }
}
impl Write for Timed {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.0.set_write_timeout(Some(self.left()?))?;
        self.0.write(b)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}
struct Job {
    started: Duration,
    target: Option<String>,
    handle: JoinHandle<Result<Negotiated>>,
}
struct Slot {
    endpoint: SocketAddrV4,
    due: Duration,
    busy: bool,
    serial: u64,
    expiry: Option<Duration>,
    next_warning: Duration,
}
pub struct Rotator {
    pub(crate) paths: Option<crate::relay::path::Paths>,
    pub(crate) access: Option<crate::relay::Access>,
    session: Arc<Session>,
    local: String,
    generation: u64,
    interval: Duration,
    slots: BTreeMap<String, Slot>,
    sources: BTreeSet<Ipv4Addr>,
    jobs: Vec<Job>,
    next: Duration,
}
impl Rotator {
    pub fn new(
        store: &Store,
        net: &Network,
        access: Option<crate::relay::Access>,
        compare_paths: bool,
        discover_mtu: bool,
        adaptive_fec: bool,
        peer_options: crate::relay::path::PeerOptions,
    ) -> Result<Self> {
        let a = store.data.accepted.as_ref().context("missing checkpoint")?;
        let cfg = Config::parse(&a.snapshot.manifest.payload)?;
        ensure!(cfg.network == *net, "wrong auto network");
        let local = store.local(net)?;
        ensure!(
            cfg.relay == access.as_ref().map(|a| a.server),
            "signed relay changed; restart required"
        );
        // Re-evaluate the newly verified policy on every generation. Access
        // stores only the local restriction, never a previous signed choice.
        let policy = cfg
            .path_guard()
            .policy
            .effective(access.as_ref().is_some_and(|a| a.only), compare_paths);
        let mut paths = access
            .as_ref()
            .map(|a| crate::relay::path::Paths::new(a.server, local, *a.secret, net, policy))
            .transpose()?;
        if let Some(paths) = &mut paths {
            paths.configure_peer_relay(cfg.peer_relay.as_ref(), peer_options)?;
        }
        let pq = store.data.pq.as_ref().context("missing v3 profile")?;
        let binding = Sha256::digest(serde_json::to_vec(&(
            SUITE,
            &a.mark.manifest_hash,
            &store.data.owner_pub,
            &pq.owner_key,
        ))?)
        .into();
        let mut session = Session::new(net, local, &*store.auth_seed(net)?, binding)?;
        session.peer_relay = paths.as_ref().is_some_and(|p| p.peer_relay_enabled());
        session.discover_mtu = discover_mtu && paths.is_some();
        session.adaptive_fec = adaptive_fec && paths.is_some();
        session.compare_paths =
            (compare_paths || policy == PathPolicy::Adaptive) && paths.is_some();
        let session = Arc::new(session);
        let mut slots = BTreeMap::new();
        let mut sources = BTreeSet::new();
        for n in &net.nodes {
            let endpoint = n.endpoint.context("missing v3 endpoint")?;
            if n.id.as_str() < local {
                sources.insert(*endpoint.ip());
            }
            if n.id != local {
                slots.insert(
                    n.id.clone(),
                    Slot {
                        endpoint,
                        due: Duration::ZERO,
                        busy: false,
                        serial: 0,
                        expiry: None,
                        next_warning: Duration::ZERO,
                    },
                );
            }
        }
        Ok(Self {
            paths,
            access,
            session,
            local: local.into(),
            generation: a.mark.generation,
            interval: Duration::from_secs(cfg.rekey_seconds),
            slots,
            sources,
            jobs: vec![],
            next: Duration::ZERO,
        })
    }
    pub fn poll(&mut self, listener: Option<&TcpListener>, engine: &mut Engine) -> Result<()> {
        let now = boot();
        if now < self.next {
            return Ok(());
        }
        self.next = now + Duration::from_millis(40);
        engine.expire(now);
        for (id, slot) in &mut self.slots {
            if slot.expiry.is_some_and(|e| e <= now) {
                slot.expiry = None;
                eprintln!("auto-key expired peer={id} generation={}", self.generation);
            }
        }
        for i in (0..self.jobs.len()).rev() {
            if !self.jobs[i].handle.is_finished() {
                continue;
            }
            let job = self.jobs.swap_remove(i);
            if let Some(id) = &job.target {
                let slot = self.slots.get_mut(id).context("missing target")?;
                slot.busy = false;
                slot.due = now + RETRY;
            }
            let Ok(Ok(Negotiated {
                id,
                key,
                probe,
                relay_probe,
                mtu_probe,
                peer_relay,
                fec,
            })) = job.handle.join()
            else {
                if let Some(id) = job.target {
                    let slot = self.slots.get_mut(&id).context("unknown target")?;
                    if now >= slot.next_warning {
                        eprintln!("auto-key retry peer={id} generation={} check TCP endpoint, generation and identity",self.generation);
                        slot.next_warning = now + Duration::from_secs(30);
                    }
                }
                continue;
            };
            if now >= job.started + TIMEOUT {
                continue;
            }
            let slot = self.slots.get_mut(&id).context("unapproved peer")?;
            // A key's life starts with the attempt, never with delayed delivery.
            // Do not let late handshakes replace a newer key.
            let expires = job.started + self.interval * 3;
            if slot.expiry.is_some_and(|old| old >= expires) {
                continue;
            }
            engine.install_psk(&id, key, expires)?;
            if let Some(paths) = &mut self.paths {
                let keys = crate::relay::path::PathKeys {
                    probe,
                    relay_probe,
                    mtu_probe,
                    peer_key: peer_relay,
                    fec,
                };
                paths.install_keys(&id, keys, expires)?;
            }
            slot.due = now + self.interval;
            slot.expiry = Some(expires);
            slot.serial += 1;
            eprintln!(
                "auto-key peer={id} generation={} serial={}",
                self.generation, slot.serial
            );
        }
        let mut active = self.jobs.iter().filter(|j| j.target.is_some()).count();
        // Earliest due first, so an unreachable peer cannot starve others.
        let mut pending: Vec<_> = self
            .slots
            .iter_mut()
            .filter(|(id, s)| {
                (**id > self.local || self.access.is_some()) && !s.busy && now >= s.due
            })
            .collect();
        pending.sort_by_key(|(_, s)| s.due);
        for (id, slot) in pending {
            if active >= LIMIT {
                break;
            }
            let session = self.session.clone();
            let target = id.clone();
            let ep = slot.endpoint;
            let access = self.access.clone();
            let local = self.local.clone();
            let handle = thread::Builder::new().spawn(move || {
                if let Some(a) = access {
                    let stream =
                        crate::relay::rendezvous::connect(a.server, &local, &target, &a.secret)?;
                    stream.set_nodelay(true)?;
                    // Both dial out. The relay chooses a stream, never a peer identity.
                    return session.negotiate(
                        Timed(stream, now + TIMEOUT),
                        *ep.ip(),
                        local < target,
                        Some(&target),
                    );
                }
                let stream =
                    TcpStream::connect_timeout(&SocketAddr::V4(ep), Duration::from_secs(2))?;
                stream.set_nodelay(true)?;
                session.negotiate(Timed(stream, now + TIMEOUT), *ep.ip(), true, Some(&target))
            })?;
            slot.busy = true;
            self.jobs.push(Job {
                started: now,
                target: Some(id.clone()),
                handle,
            });
            active += 1;
        }
        let Some(listener) = listener else {
            return Ok(());
        };
        for _ in 0..LIMIT {
            if self.jobs.len() - active >= LIMIT {
                break;
            }
            let (tcp, addr) = match listener.accept() {
                Ok(s) => s,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::ConnectionAborted | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue
                }
                Err(e) => return Err(e.into()),
            };
            let SocketAddr::V4(addr) = addr else { continue };
            if !self.sources.contains(addr.ip()) {
                continue;
            }
            let session = self.session.clone();
            let handle = thread::Builder::new().spawn(move || {
                tcp.set_nonblocking(false)?;
                tcp.set_nodelay(true)?;
                session.negotiate(Timed(tcp, now + TIMEOUT), *addr.ip(), false, None)
            })?;
            self.jobs.push(Job {
                started: now,
                target: None,
                handle,
            });
        }
        Ok(())
    }
}
