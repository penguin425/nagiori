//! Single-threaded packet loop. Only this loop owns the active generation.
//! On Linux, TUN fd 0 and 1 belong to a separate provisioner.
use crate::auto::Rotator;
use crate::store::{self, Role, Store};
use crate::sync::{Consumer, Feed};
use anyhow::{ensure, Context, Result};
use nagiori_policy::Network;
use nagiori_wire::{Engine, Output};
#[cfg(target_os = "linux")]
use rustix::{
    event::{poll, PollFd, PollFlags, Timespec},
    fs::{fcntl_getfl, fcntl_setfl, OFlags},
    io::{self, Errno},
    time::{clock_gettime, ClockId},
};
use std::{
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, UdpSocket},
    path::Path,
    time::Duration,
};

#[cfg(target_os = "linux")]
pub(crate) fn boot() -> Duration {
    let t = clock_gettime(ClockId::Boottime);
    Duration::new(t.tv_sec as u64, t.tv_nsec as u32)
}

// Account for suspend on desktop even on hosts where Instant pauses in
// sleep. A backwards clock step never pauses or extends the elapsed timer.
#[cfg(any(target_os = "windows", target_os = "macos"))]
pub(crate) fn boot() -> Duration {
    use std::{
        sync::Mutex,
        time::{Instant, SystemTime},
    };
    static CLOCK: Mutex<Option<(Instant, SystemTime, Duration)>> = Mutex::new(None);
    let mut clock = CLOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (now, wall) = (Instant::now(), SystemTime::now());
    let elapsed = clock.map_or(Duration::ZERO, |(last, then, total)| {
        total.saturating_add(
            now.duration_since(last)
                .max(wall.duration_since(then).unwrap_or_default()),
        )
    });
    *clock = Some((now, wall, elapsed));
    elapsed
}

struct Deadline {
    wall: u64,
    boot: Duration,
}
impl Deadline {
    fn new(expires: u64) -> Result<Self> {
        let start = boot();
        let wall = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
        let remaining = Duration::from_secs(expires)
            .checked_sub(wall)
            .context("expired snapshot")?;
        Ok(Self {
            wall: expires,
            boot: start.checked_add(remaining).context("invalid expiry")?,
        })
    }
    fn active(&self, wall: u64, boot: Duration) -> bool {
        wall < self.wall && boot < self.boot
    }
    fn check(&self) -> Result<()> {
        ensure!(
            self.active(store::now()?, boot()),
            "lease expired; forwarding stopped"
        );
        Ok(())
    }
}

#[derive(PartialEq, Eq)]
struct Link {
    own: Ipv4Addr,
    bind: Option<SocketAddrV4>,
    relay: Option<SocketAddrV4>,
    peers: Vec<Ipv4Addr>,
    endpoints: Vec<Ipv4Addr>,
    mtu: u16,
}

impl Link {
    fn from(net: &Network, local: &str, relay: Option<SocketAddrV4>) -> Result<Self> {
        let own = net.node(local)?.ip;
        let mut peers = Vec::new();
        let mut endpoints = Vec::new();
        for peer in net.nodes.iter().filter(|p| p.id != local) {
            peers.push(peer.ip);
            if let Some(ep) = peer.endpoint {
                endpoints.push(*ep.ip());
            }
        }
        peers.sort();
        if let Some(server) = relay {
            endpoints = vec![*server.ip()];
        }
        endpoints.sort();
        Ok(Self {
            own,
            bind: net.node(local)?.endpoint,
            relay,
            peers,
            endpoints,
            mtu: net.mtu,
        })
    }
    #[cfg(target_os = "linux")]
    fn envelope(&self) -> u16 {
        if self.relay.is_some() {
            crate::relay::path::ENVELOPE
        } else {
            0
        }
    }
    #[cfg(target_os = "linux")]
    fn check(&self, name: &str) -> Result<()> {
        nagiori_net::verify_active(
            name,
            self.own,
            &self.peers,
            &self.endpoints,
            self.mtu,
            self.envelope(),
        )
    }
}

impl Store {
    pub fn check_pairs(&self, net: &Network) -> Result<Option<crate::pq::Keys>> {
        let text = &self
            .data
            .accepted
            .as_ref()
            .context("missing checkpoint")?
            .snapshot
            .manifest
            .payload;
        self.pair_keys(net, text)
    }
    fn engine(&self, net: Network) -> Result<Engine> {
        let local = self.local(&net)?;
        let secret = self.secret(Role::Node)?;
        if self.data.auto() {
            return Engine::new_auto(net, local, *secret);
        }
        match self.check_pairs(&net)? {
            Some(keys) => Engine::new_pq(net, local, *secret, keys),
            None => Engine::new(net, local, *secret),
        }
    }
}

fn signed_relay(store: &Store, payload: &str) -> Result<Option<SocketAddrV4>> {
    if store.data.auto() {
        Ok(crate::auto::Config::parse(payload)?.relay)
    } else {
        Ok(None)
    }
}

fn access(
    link: &Link,
    net: &Network,
    local: &str,
    ticket: Option<&Path>,
    only: bool,
) -> Result<Option<crate::relay::Access>> {
    match (link.relay, ticket) {
        (Some(server), Some(file)) => Ok(Some(crate::relay::load(file, net, local, server, only)?)),
        (None, None) if !only => Ok(None),
        (Some(_), None) => anyhow::bail!("this signed network requires --ticket"),
        _ => anyhow::bail!("--ticket and --relay-only require a signed relay"),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn up(
    state: &Path,
    snapshot: &Path,
    iface: &str,
    listen: Option<SocketAddrV4>,
    dry: bool,
    ticket: Option<&Path>,
    relay_only: bool,
    path_stats: bool,
    compare_paths: bool,
    discover_mtu: bool,
    adaptive_fec: bool,
    host_peer_relay: Option<u32>,
    no_peer_relay: bool,
    sync_config: Option<&Path>,
    direct_args: crate::traversal::DirectArgs,
) -> Result<()> {
    ensure!(
        !discover_mtu || cfg!(target_os = "linux"),
        "--discover-mtu requires Linux IPv4 do-not-fragment support"
    );
    let nat = direct_args.check(state, listen)?;
    let mut store = Store::open(state)?;
    ensure!(store.data.role == Role::Node, "expected node state");
    // Refresh before activation. Never contact the network for a dry run.
    let feed = if let Some(config) = sync_config.filter(|_| !dry) {
        #[cfg(target_os = "linux")]
        check_privileges()?;
        Some(Feed::start(&mut store, config, snapshot, Consumer::Vpn)?)
    } else {
        None
    };
    let raw = if feed.is_some() {
        store::document(
            &store
                .data
                .accepted
                .as_ref()
                .context("missing checkpoint")?
                .snapshot,
        )?
    } else {
        store::read_bytes(snapshot)?
    };
    let (a, net) = store.validate(serde_json::from_slice(&raw)?)?;
    let relay = signed_relay(&store, &a.snapshot.manifest.payload)?;
    let peer_options = crate::relay::path::PeerOptions {
        host_limit: host_peer_relay,
        disabled: no_peer_relay,
    };
    let verify_host = |store: &Store, config: &str| -> Result<()> {
        if host_peer_relay.is_some() {
            ensure!(
                store.data.auto() && !relay_only && !no_peer_relay,
                "hosting requires an approved peer relay and direct paths"
            );
            let config = crate::auto::Config::parse(config)?;
            let local = store.local(&net)?;
            ensure!(
                config.peer_relay.as_ref().is_some_and(|r| r.node == local),
                "--host-peer-relay requires this node to be the signed peer relay"
            );
        }
        Ok(())
    };
    // A real activation records signed removals even when there is no
    // authorized local endpoint to listen on. A dry-run never commits.
    let verify_listen = |local: &str| -> Result<()> {
        let endpoint = net.node(local)?.endpoint.context("no fixed endpoint")?;
        ensure!(
            listen.is_none_or(|v| v.port() == endpoint.port()
                && (nat.is_some() || v.ip().is_unspecified() || v == endpoint)),
            "v3 listen must use the configured fixed endpoint"
        );
        Ok(())
    };
    if dry {
        store.check_guard(&a, &net)?;
        if let Some(opts) = &nat {
            crate::traversal::preflight(&store, opts, &a, &net)?;
        }
        verify_host(&store, &a.snapshot.manifest.payload)?;
        if store.data.auto() {
            verify_listen(store.local(&net)?)?;
            store.auth_seed(&net)?;
            store.secret(Role::Node)?;
            crate::auto::check_available()?;
        } else {
            store.pair_keys(&net, &a.snapshot.manifest.payload)?;
        }
        let local = store.local(&net)?;
        let link = Link::from(&net, local, relay)?;
        access(&link, &net, local, ticket, relay_only)?;
        #[cfg(any(target_os = "macos", target_os = "windows"))]
        let plan = crate::desktop::plan(&net, local, iface, relay)?;
        #[cfg(target_os = "linux")]
        let plan = nagiori_net::Plan::inspect(
            iface,
            link.own,
            &link.peers,
            &link.endpoints,
            link.mtu,
            link.envelope(),
        )?;
        println!("{}", serde_json::to_string_pretty(&plan)?);
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    check_privileges()?;
    let expires = a.mark.expires;
    store.admit(a, &net, None)?;
    verify_host(
        &store,
        &store
            .data
            .accepted
            .as_ref()
            .context("missing checkpoint")?
            .snapshot
            .manifest
            .payload,
    )?;
    let local = store.local(&net)?;
    if store.data.auto() {
        verify_listen(local)?;
    }
    let link = Link::from(&net, local, relay)?;
    let access = access(&link, &net, local, ticket, relay_only)?;
    #[cfg(target_os = "linux")]
    link.check(iface)?;
    let default_port = net.node(local)?.endpoint.map_or(0, |ep| ep.port());
    let addr = listen.unwrap_or(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, default_port));
    ensure!(
        !net.cidr.contains(addr.ip()),
        "cannot bind UDP transport to overlay address"
    );
    let (socket, direct) = if let Some(opts) = nat {
        crate::auto::check_available()?;
        let (socket, candidate) = crate::traversal::connect(&store, opts)?;
        // Preflight the actual observed underlay endpoint before emitting
        // any TLS flights or installing keys. Never authorize it as a peer.
        #[cfg(target_os = "linux")]
        nagiori_net::verify_active(
            iface,
            link.own,
            &link.peers,
            &[*candidate.remote.ip()],
            link.mtu,
            0,
        )?;
        let direct = crate::auto::Direct::new(&store, &net, candidate)?;
        (socket, Some(direct))
    } else {
        (UdpSocket::bind(addr).context("bind UDP listener")?, None)
    };
    socket.set_nonblocking(true)?;
    let listener = if direct.is_none() && store.data.auto() && relay.is_none() {
        let endpoint = net.node(local)?.endpoint.context("no fixed endpoint")?;
        let listener = TcpListener::bind(endpoint).context("bind v3 TCP key exchange")?;
        listener.set_nonblocking(true)?;
        Some(listener)
    } else {
        None
    };
    let auto = (direct.is_none() && store.data.auto())
        .then(|| {
            Rotator::new(
                &store,
                &net,
                access,
                compare_paths,
                discover_mtu,
                adaptive_fec,
                peer_options,
            )
        })
        .transpose()?;
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    let device = crate::desktop::Device::open(
        &net,
        local,
        iface,
        relay,
        direct.as_ref().map(|d| d.remote_ip()),
    )?;
    let mut active = Active {
        compare_paths,
        discover_mtu,
        adaptive_fec,
        peer_options,
        reporter: (path_stats || compare_paths || discover_mtu || adaptive_fec)
            .then(crate::relay::path::Reporter::new)
            .transpose()?,
        feed,
        direct,
        auto,
        listener,
        #[cfg(any(target_os = "windows", target_os = "macos"))]
        device,
        engine: store.engine(net)?,
        deadline: Deadline::new(expires)?,
        link,
        raw,
    };
    eprintln!("nagiori up: {local} interface={iface} lease_until={expires}");
    active.run(&mut store, snapshot, iface, &socket)
}

#[cfg(target_os = "linux")]
fn check_privileges() -> Result<()> {
    ensure!(
        !rustix::process::geteuid().is_root(),
        "run engine without root privileges"
    );
    let status = std::fs::read_to_string("/proc/self/status")?;
    for field in ["CapEff:", "CapPrm:", "CapAmb:"] {
        let value = status
            .lines()
            .find_map(|line| line.strip_prefix(field))
            .context("missing capability data")?;
        ensure!(
            u64::from_str_radix(value.trim(), 16)? == 0,
            "unexpected engine capabilities"
        );
    }
    Ok(())
}

struct Active {
    compare_paths: bool,
    discover_mtu: bool,
    adaptive_fec: bool,
    peer_options: crate::relay::path::PeerOptions,
    reporter: Option<crate::relay::path::Reporter>,
    feed: Option<Feed>,
    auto: Option<Rotator>,
    direct: Option<crate::auto::Direct>,
    listener: Option<TcpListener>,
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    device: crate::desktop::Device,
    engine: Engine,
    deadline: Deadline,
    link: Link,
    raw: Vec<u8>,
}

impl Active {
    fn refresh(&mut self, store: &mut Store, path: &Path, _iface: &str) -> Result<()> {
        if let Some(feed) = &self.feed {
            if let Some(event) = feed.next()? {
                return event.apply(store, path, false, Consumer::Vpn, |store, accepted, net| {
                    let bytes = store::document(&accepted.snapshot)?;
                    self.apply(store, accepted, net, bytes, _iface)
                });
            }
            return Ok(());
        }
        let Ok(bytes) = store::read_bytes(path) else {
            return Ok(());
        };
        if bytes == self.raw {
            return Ok(());
        }
        // Untrusted delivery errors do not invalidate or extend a current lease.
        // Once a *valid* newer generation arrives any activation failure is fatal.
        let next = serde_json::from_slice(&bytes)
            .map_err(anyhow::Error::from)
            .and_then(|s| store.validate(s));
        let (accepted, net) = match next {
            Ok(ok) => ok,
            Err(_) => {
                eprintln!("snapshot rejected; current lease unchanged");
                return Ok(());
            }
        };
        self.apply(store, accepted, net, bytes, _iface)
    }

    fn apply(
        &mut self,
        store: &mut Store,
        accepted: store::Accepted,
        net: Network,
        bytes: Vec<u8>,
        _iface: &str,
    ) -> Result<()> {
        let current = &store
            .data
            .accepted
            .as_ref()
            .context("missing checkpoint")?
            .mark;
        if current.issued == accepted.mark.issued && current.generation == accepted.mark.generation
        {
            self.raw = bytes;
            return Ok(());
        }
        let changed = current.generation != accepted.mark.generation;
        let deadline = Deadline::new(accepted.mark.expires)?;
        let generation = accepted.mark.generation;
        let relay = signed_relay(store, &accepted.snapshot.manifest.payload)?;
        store.admit(accepted, &net, None)?;
        let local = store.local(&net)?;
        if changed {
            ensure!(
                self.direct.is_none(),
                "generation changed, repeat NAT consent and discovery on both nodes"
            );
            let link = Link::from(&net, local, relay)?;
            ensure!(
                link == self.link,
                "topology changed; stopped for TUN reprovisioning"
            );
            #[cfg(target_os = "linux")]
            link.check(_iface)?;
            if let Some(rotator) = &mut self.auto {
                *rotator = Rotator::new(
                    store,
                    &net,
                    rotator.access.clone(),
                    self.compare_paths,
                    self.discover_mtu,
                    self.adaptive_fec,
                    self.peer_options,
                )?;
            }
            self.engine = store.engine(net)?;
        }
        self.raw = bytes;
        self.deadline = deadline;
        eprintln!(
            "applied generation={generation} lease_until={}",
            self.deadline.wall
        );
        Ok(())
    }
    fn flush(&mut self, socket: &UdpSocket, out: Vec<Output>) -> Result<()> {
        for event in out {
            self.deadline.check()?;
            match event {
                Output::Network(addr, bytes) => {
                    if let Some(direct) = &mut self.direct {
                        direct.send_data(socket, addr, &bytes);
                        continue;
                    }
                    if let Some(paths) = self.auto.as_mut().and_then(|r| r.paths.as_mut()) {
                        paths.send(socket, addr, &bytes)?;
                        continue;
                    }
                    // Datagram backpressure is packet loss, never a reason to
                    // switch to an unauthenticated transport or queue indefinitely.
                    if let Err(err) = socket.send_to(&bytes, addr) {
                        if err.kind() == std::io::ErrorKind::InvalidInput {
                            return Err(err.into());
                        }
                    }
                }
                #[cfg(any(target_os = "windows", target_os = "macos"))]
                Output::Tunnel(bytes) => self.device.send(&bytes)?,
                #[cfg(target_os = "linux")]
                Output::Tunnel(bytes) => match io::write(std::io::stdout(), &bytes) {
                    Ok(n) => ensure!(n == bytes.len(), "short TUN write"),
                    Err(Errno::AGAIN) => {}
                    Err(e) => return Err(e.into()),
                },
            }
        }
        Ok(())
    }
    fn receive_udp(&mut self, socket: &UdpSocket, buf: &mut [u8]) -> Result<bool> {
        match socket.recv_from(buf) {
            Ok((n, SocketAddr::V4(peer))) => {
                // A hosting node may forward inside inbound(), without
                // producing an engine event that would pass through flush.
                self.deadline.check()?;
                let now = boot();
                let out = if let Some(direct) = &mut self.direct {
                    let Some(logical) = direct.receive(peer, &buf[..n], now)? else {
                        return Ok(true);
                    };
                    self.engine.inbound(logical, &buf[..n], now)
                } else if let Some(paths) = self.auto.as_mut().and_then(|r| r.paths.as_mut()) {
                    use crate::relay::path::Inbound;
                    let mut outputs = Vec::new();
                    let recovery = match paths.inbound(socket, peer, &buf[..n], now)? {
                        None => return Ok(true),
                        Some(Inbound::Data(from, data)) => {
                            outputs = self.engine.inbound(from, &data, now);
                            if self.reporter.is_some()
                                && outputs.iter().any(|o| matches!(o, Output::Tunnel(_)))
                            {
                                paths
                                    .verified_rx(from, peer, &buf[..n], now)
                                    .map(|wg| (from, wg))
                            } else {
                                None
                            }
                        }
                        Some(Inbound::Recovery(from, data)) => Some((from, data)),
                    };
                    // An erasure yields untrusted ciphertext. Use the same peer,
                    // replay window, flow table and ACL as for a normal datagram.
                    // Never feed recovered packets back into the decoder.
                    if let Some((from, wg)) = recovery {
                        let checked = self.engine.inbound(from, &wg, now);
                        paths.recovery_result(
                            from,
                            checked.iter().any(|o| matches!(o, Output::Tunnel(_))),
                        );
                        outputs.extend(checked);
                    }
                    outputs
                } else {
                    self.engine.inbound(peer, &buf[..n], now)
                };
                self.flush(socket, out)?;
                Ok(true)
            }
            Ok(_) => Ok(true),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::Interrupted
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionRefused
                ) =>
            {
                Ok(false)
            }
            Err(e) => Err(e.into()),
        }
    }

    fn run(
        &mut self,
        store: &mut Store,
        path: &Path,
        iface: &str,
        socket: &UdpSocket,
    ) -> Result<()> {
        #[cfg(any(target_os = "windows", target_os = "macos"))]
        let stop = {
            use std::sync::{atomic::AtomicBool, Arc};
            let stop = Arc::new(AtomicBool::new(false));
            #[cfg(target_os = "windows")]
            {
                let handler = stop.clone();
                ctrlc::set_handler(move || {
                    handler.store(true, std::sync::atomic::Ordering::Release)
                })?;
            }
            #[cfg(target_os = "macos")]
            for sig in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
                signal_hook::flag::register(sig, stop.clone())?;
            }
            stop
        };
        #[cfg(target_os = "linux")]
        let tun = std::io::stdin();
        #[cfg(target_os = "linux")]
        for fd in [&tun as &dyn std::os::fd::AsFd, &std::io::stdout()] {
            fcntl_setfl(fd, fcntl_getfl(fd)? | OFlags::NONBLOCK)?;
        }
        let mut buf = [0u8; 65_536];
        let mut next_tick = Duration::ZERO;
        #[cfg(target_os = "linux")]
        let interval = Timespec {
            tv_sec: 0,
            tv_nsec: if self.auto.is_some() || self.direct.is_some() {
                50_000_000
            } else {
                250_000_000
            },
        };
        loop {
            self.deadline.check()?;
            let t = boot();
            if t >= next_tick {
                self.refresh(store, path, iface)?;
                self.deadline.check()?;
                next_tick = t + Duration::from_millis(500);
                let out = self.engine.tick(t);
                self.flush(socket, out)?;
            }
            if let Some(direct) = &mut self.direct {
                direct.poll(socket, &mut self.engine)?;
            }
            if let Some(rotator) = &mut self.auto {
                rotator.poll(self.listener.as_ref(), &mut self.engine)?;
                if let Some(paths) = &mut rotator.paths {
                    let now = boot();
                    paths.tick(socket, now)?;
                    if let (Some(reporter), Some(active)) =
                        (&mut self.reporter, &store.data.accepted)
                    {
                        reporter.sample(paths, active.mark.generation, now);
                    }
                }
            }
            #[cfg(any(target_os = "windows", target_os = "macos"))]
            {
                if stop.load(std::sync::atomic::Ordering::Acquire) {
                    return Ok(());
                }
                let n = self.device.receive(&mut buf)?;
                if n > 0 {
                    let out = self.engine.outbound(&buf[..n], boot());
                    self.flush(socket, out)?;
                }
                if !self.receive_udp(socket, &mut buf)? && n == 0 {
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
            #[cfg(target_os = "linux")]
            {
                let mut fds = [
                    PollFd::new(&tun, PollFlags::IN),
                    PollFd::new(socket, PollFlags::IN),
                ];
                let timeout = if self.direct.as_ref().is_some_and(|d| d.busy()) {
                    Timespec {
                        tv_sec: 0,
                        tv_nsec: 5_000_000,
                    }
                } else {
                    interval
                };
                match poll(&mut fds, Some(&timeout)) {
                    Err(Errno::INTR) => continue,
                    Err(err) => return Err(err.into()),
                    Ok(0) => continue,
                    Ok(_) => {}
                }
                self.deadline.check()?;
                let fail = PollFlags::NVAL | PollFlags::HUP | PollFlags::ERR;
                ensure!(!fds[0].revents().intersects(fail), "lost TUN");
                ensure!(
                    !fds[1]
                        .revents()
                        .intersects(PollFlags::NVAL | PollFlags::HUP),
                    "lost UDP socket"
                );
                if fds[1].revents().contains(PollFlags::ERR) {
                    socket.take_error()?;
                }
                if fds[0].revents().contains(PollFlags::IN) {
                    match io::read(&tun, &mut buf[..]) {
                        Ok(0) => anyhow::bail!("TUN closed"),
                        Ok(n) => {
                            let out = self.engine.outbound(&buf[..n], boot());
                            self.flush(socket, out)?;
                        }
                        Err(Errno::AGAIN | Errno::INTR) => {}
                        Err(e) => return Err(e.into()),
                    }
                }
                if fds[1].revents().contains(PollFlags::IN) {
                    self.receive_udp(socket, &mut buf)?;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn suspend_or_wall_expiry_stops_forwarding() {
        let d = Deadline {
            wall: 1000,
            boot: Duration::from_secs(50),
        };
        assert!(d.active(999, Duration::from_secs(49)));
        assert!(!d.active(1000, Duration::from_secs(49)));
        assert!(!d.active(900, Duration::from_secs(50)));
    }
}
