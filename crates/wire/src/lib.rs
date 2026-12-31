//! IPv4 WireGuard data plane. The caller validates the signed generation and
//! enforces its lifetime. Replace this entire object (including pending output)
//! on generation changes, expiry, or revocation. Tick at least once a second.
//!
//! Never write unauthenticated frames or a raw BoringTun result to the TUN.
#![forbid(unsafe_code)]

use anyhow::{ensure, Context, Result};
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use nagiori_packet::{Flows, Protocol};
use nagiori_policy::{Network, Node};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::time::Duration;
use zeroize::Zeroizing;

type PairwiseKeys = BTreeMap<String, Zeroizing<[u8; 32]>>;

enum Profile<'a> {
    Classic,
    Pairwise(&'a PairwiseKeys),
    Automatic,
}

// Keep all live PSK digests and a bounded history per peer. The authenticated
// exchange above this layer remains responsible for rejecting replayed epochs.
const RECENT_KEYS: usize = 64;

struct Automatic {
    secret: StaticSecret,
    clock: Duration,
    deadlines: BTreeSet<(Duration, Ipv4Addr)>,
    next_index: u32,
}

const PER_PEER_FLOWS: usize = 512;
const KEEPALIVE: u16 = 25;
const WG_DATA_OVERHEAD: usize = 32;
const WG_HANDSHAKE: usize = 148;
const MAX_PADDING: usize = 15;
// Equal to BoringTun 0.7's pending queue bound. Also bounds work per event.
const MAX_DRAIN: usize = 256;

pub enum Output {
    Network(SocketAddrV4, Vec<u8>),
    Tunnel(Vec<u8>),
}

struct Peer {
    node: Node,
    address: Option<SocketAddrV4>,
    public: PublicKey,
    tunnel: Option<Tunn>,
    recent_keys: VecDeque<[u8; 32]>,
    flows: Flows,
}

pub struct Engine {
    network: Network,
    local: Node,
    peers: HashMap<Ipv4Addr, Peer>,
    fixed: HashMap<SocketAddrV4, Ipv4Addr>,
    roaming: Option<Ipv4Addr>,
    automatic: Option<Automatic>,
    // One scratch buffer per engine, not per datagram or peer.
    scratch: Vec<u8>,
    next_probe: Duration,
}

fn permitted(network: &Network, src: &Node, dst: &Node, proto: Protocol, port: u16) -> bool {
    let name = match proto {
        Protocol::Tcp => "tcp",
        Protocol::Udp => "udp",
    };
    network.decide(src, dst, name, port).is_some()
}

impl Engine {
    /// Classic WireGuard only. A network requesting PQ keys must never
    /// silently fall back to a handshake without a preshared key.
    pub fn new(network: Network, local: &str, secret: [u8; 32]) -> Result<Self> {
        Self::build(network, local, secret, Profile::Classic)
    }

    /// The caller must authenticate and derive the keys for this exact
    /// network generation. The map is erased on drop; BoringTun owns its
    /// own copy of each PSK for the lifetime of the corresponding tunnel.
    pub fn new_pq(
        network: Network,
        local: &str,
        secret: [u8; 32],
        psks: BTreeMap<String, Zeroizing<[u8; 32]>>,
    ) -> Result<Self> {
        Self::build(network, local, secret, Profile::Pairwise(&psks))
    }

    /// All peers start disconnected. No WireGuard tunnel exists for a peer
    /// until the caller authenticates that peer and installs its first PSK.
    pub fn new_auto(network: Network, local: &str, secret: [u8; 32]) -> Result<Self> {
        Self::build(network, local, secret, Profile::Automatic)
    }

    fn build(
        network: Network,
        local: &str,
        secret: [u8; 32],
        profile: Profile<'_>,
    ) -> Result<Self> {
        network.validate()?;
        let local = network.node(local)?.clone();
        ensure!(
            network.nodes.iter().all(|n| match profile {
                Profile::Classic => n.kem_key.is_none() && n.auth_key.is_none(),
                Profile::Pairwise(_) => n.kem_key.is_some() && n.auth_key.is_none(),
                Profile::Automatic =>
                    n.kem_key.is_none() && n.auth_key.is_some() && n.endpoint.is_some(),
            }),
            "WireGuard profile does not match the signed network"
        );
        if let Profile::Pairwise(keys) = profile {
            ensure!(
                keys.len() == network.nodes.len() - 1
                    && network
                        .nodes
                        .iter()
                        .all(|n| n.id == local.id || keys.contains_key(&n.id)),
                "expected one preshared key per remote node"
            );
            // Store only references, never a second copy of the PSKs.
            let mut unique = HashSet::new();
            for psk in keys.values() {
                ensure!(
                    **psk != [0; 32] && unique.insert(&**psk),
                    "preshared keys must be nonzero and unique"
                );
            }
        }
        let key = StaticSecret::from(secret);
        ensure!(
            secret != [0; 32] && hex::encode(PublicKey::from(&key).as_bytes()) == local.public_key,
            "WireGuard key does not match the approved local node"
        );
        let mut peers = HashMap::new();
        let mut fixed = HashMap::new();
        let mut roaming = None;
        for (index, node) in network.nodes.iter().enumerate() {
            if node.id == local.id {
                continue;
            }
            if let Some(addr) = node.endpoint {
                ensure!(
                    Some(addr) != local.endpoint && fixed.insert(addr, node.ip).is_none(),
                    "duplicate WireGuard endpoint"
                );
            } else {
                ensure!(
                    local.endpoint.is_some() && roaming.replace(node.ip).is_none(),
                    "only one node may lack a fixed endpoint"
                );
            }
            let mut bytes = [0; 32];
            hex::decode_to_slice(&node.public_key, &mut bytes)?;
            let public = PublicKey::from(bytes);
            ensure!(
                key.diffie_hellman(&public).was_contributory(),
                "invalid peer key"
            );
            let index = u32::try_from(index + 1)?;
            let make_tunnel = |psk| {
                Tunn::new(
                    key.clone(),
                    public,
                    psk,
                    local.endpoint.is_none().then_some(KEEPALIVE),
                    index,
                    None,
                )
            };
            let tunnel = match profile {
                Profile::Classic => Some(make_tunnel(None)),
                Profile::Pairwise(keys) => {
                    let psk = keys.get(&node.id).context("missing peer PSK")?;
                    Some(make_tunnel(Some(**psk)))
                }
                Profile::Automatic => None,
            };
            peers.insert(
                node.ip,
                Peer {
                    node: node.clone(),
                    address: node.endpoint,
                    public,
                    tunnel,
                    recent_keys: VecDeque::new(),
                    flows: Flows::new(PER_PEER_FLOWS),
                },
            );
        }
        let capacity =
            (usize::from(network.mtu) + WG_DATA_OVERHEAD + MAX_PADDING).max(WG_HANDSHAKE);
        Ok(Self {
            local,
            network,
            peers,
            fixed,
            roaming,
            automatic: matches!(profile, Profile::Automatic).then_some(Automatic {
                secret: key,
                clock: Duration::ZERO,
                deadlines: BTreeSet::new(),
                next_index: 1,
            }),
            scratch: vec![0; capacity],
            next_probe: Duration::ZERO,
        })
    }

    /// Reap expired v3 tunnels, queued data and flow grants. Use the same
    /// boot-time clock on every event, including just before installing keys.
    pub fn expire(&mut self, now: Duration) {
        let Some(auto) = &mut self.automatic else {
            return;
        };
        auto.clock = auto.clock.max(now);
        while let Some(&(deadline, ip)) = auto.deadlines.first() {
            if deadline > auto.clock {
                break;
            }
            auto.deadlines.pop_first();
            if let Some(peer) = self.peers.get_mut(&ip) {
                peer.tunnel = None;
                peer.flows.clear();
            }
        }
    }

    /// Replace one peer's WireGuard tunnel with a fresh, authenticated key.
    /// Timely rotations preserve flow state, but never carry pending packets
    /// or traffic keys over to the new session. The expiry is absolute.
    pub fn install_psk(
        &mut self,
        id: &str,
        key: Zeroizing<[u8; 32]>,
        expires: Duration,
    ) -> Result<()> {
        self.install(id, key, expires, None)
    }

    /// Preserve the verified NAT mapping during idle periods using
    /// WireGuard's built-in persistent keepalive on this peer only.
    pub fn install_direct_psk(
        &mut self,
        id: &str,
        key: Zeroizing<[u8; 32]>,
        expires: Duration,
    ) -> Result<()> {
        self.install(id, key, expires, Some(10))
    }

    fn install(
        &mut self,
        id: &str,
        key: Zeroizing<[u8; 32]>,
        expires: Duration,
        keepalive: Option<u16>,
    ) -> Result<()> {
        let auto = self
            .automatic
            .as_mut()
            .context("automatic key exchange required")?;
        ensure!(expires > auto.clock, "expired peer PSK");
        ensure!(*key != [0; 32], "zero peer PSK");
        // BoringTun uses the upper 24 bits for this index and the lower
        // eight bits for sessions. Never wrap an index within this engine.
        ensure!(auto.next_index <= 0x00ff_ffff, "tunnel index exhausted");
        let digest: [u8; 32] = Sha256::digest(key.as_slice()).into();
        ensure!(
            !self
                .peers
                .values()
                .any(|peer| peer.recent_keys.contains(&digest)),
            "duplicate peer PSK"
        );
        let ip = self.network.node(id)?.ip;
        let peer = self.peers.get_mut(&ip).context("expected a remote peer")?;
        peer.tunnel = Some(Tunn::new(
            auto.secret.clone(),
            peer.public,
            Some(*key),
            keepalive,
            auto.next_index,
            None,
        ));
        auto.next_index += 1;
        auto.deadlines.retain(|(_, addr)| *addr != ip);
        auto.deadlines.insert((expires, ip));
        if peer.recent_keys.len() == RECENT_KEYS {
            peer.recent_keys.pop_front();
        }
        peer.recent_keys.push_back(digest);
        Ok(())
    }

    pub fn last_handshake_age(&self, id: &str) -> Option<Duration> {
        let node = self.network.node(id).ok()?;
        self.peers
            .get(&node.ip)?
            .tunnel
            .as_ref()?
            .time_since_last_handshake()
    }

    /// Send only to the peer owning the destination /32. Route selection alone
    /// cannot authorize a flow; check the complete packet before encapsulation.
    pub fn outbound(&mut self, ipv4: &[u8], now: Duration) -> Vec<Output> {
        self.expire(now);
        if ipv4.len() > usize::from(self.network.mtu) {
            return vec![];
        }
        let Some(IpAddr::V4(ip)) = Tunn::dst_address(ipv4) else {
            return vec![];
        };
        let Some(peer) = self.peers.get_mut(&ip) else {
            return vec![];
        };
        let (Some(addr), Some(tunnel)) = (peer.address, peer.tunnel.as_mut()) else {
            return vec![];
        };
        if !peer
            .flows
            .permit(ipv4, self.local.ip, ip, now, |proto, port| {
                permitted(&self.network, &self.local, &peer.node, proto, port)
            })
        {
            return vec![];
        }
        match tunnel.encapsulate(ipv4, &mut self.scratch) {
            TunnResult::WriteToNetwork(bytes) => vec![Output::Network(addr, bytes.to_vec())],
            _ => vec![],
        }
    }

    /// A source address selects a possible tunnel, never a security identity.
    /// Each tunnel has its own signed peer key and per-peer ACL/flow state.
    pub fn inbound(&mut self, source: SocketAddrV4, datagram: &[u8], now: Duration) -> Vec<Output> {
        self.expire(now);
        // Empty input is a BoringTun control operation (drain), not a datagram.
        if datagram.is_empty()
            || datagram.len() > self.scratch.len()
            || source.port() == 0
            || source.ip().octets()[0] == 0
            || source.ip().octets()[0] >= 224
            || self.network.cidr.contains(source.ip())
            || Some(source) == self.local.endpoint
        {
            return vec![];
        }
        let candidate = self.fixed.get(&source).copied().or(self.roaming);
        let Some(peer) = candidate.and_then(|ip| self.peers.get_mut(&ip)) else {
            return vec![];
        };
        let Some(tunnel) = &mut peer.tunnel else {
            return vec![];
        };
        let origin = Some(IpAddr::V4(*source.ip()));
        let mut outputs = Vec::new();
        match tunnel.decapsulate(origin, datagram, &mut self.scratch) {
            TunnResult::WriteToNetwork(reply) => {
                // Handshake and cookie replies go to the request's source,
                // but neither can redirect queued user data to that address.
                outputs.push(Output::Network(source, reply.to_vec()));
                if reply.len() != WG_DATA_OVERHEAD || reply[0] != 4 {
                    return outputs;
                }
            }
            TunnResult::WriteToTunnelV4(ipv4, _) => {
                if ipv4.len() > usize::from(self.network.mtu)
                    || !peer
                        .flows
                        .permit(ipv4, peer.node.ip, self.local.ip, now, |proto, port| {
                            permitted(&self.network, &peer.node, &self.local, proto, port)
                        })
                {
                    return vec![];
                }
                outputs.push(Output::Tunnel(ipv4.to_vec()));
            }
            // Done also represents cookie processing; only a verified, empty
            // transport data packet is a WireGuard keepalive.
            TunnResult::Done if datagram.len() == WG_DATA_OVERHEAD && datagram[0] == 4 => {}
            _ => return vec![],
        }
        // A locally generated keepalive following a handshake response is
        // sufficient to flush a fixed peer, not to discover a roaming address.
        if peer.node.endpoint.is_none() {
            if datagram[0] != 4 {
                return outputs;
            }
            peer.address = Some(source);
        }
        for _ in 0..MAX_DRAIN {
            let TunnResult::WriteToNetwork(packet) =
                tunnel.decapsulate(None, &[], &mut self.scratch)
            else {
                break;
            };
            outputs.push(Output::Network(source, packet.to_vec()));
        }
        outputs
    }

    /// BoringTun has its own internal timers. The supplied monotonic timestamp
    /// also drives initial NAT probes when this device has no fixed address.
    pub fn tick(&mut self, now: Duration) -> Vec<Output> {
        self.expire(now);
        let probe = self.local.endpoint.is_none() && now >= self.next_probe;
        if probe {
            self.next_probe = now.saturating_add(Duration::from_secs(KEEPALIVE.into()));
        }
        let mut output = Vec::new();
        for peer in self.peers.values_mut() {
            let Some(tunnel) = &mut peer.tunnel else {
                continue;
            };
            let event = tunnel.update_timers(&mut self.scratch);
            let Some(addr) = peer.address else { continue };
            if let TunnResult::WriteToNetwork(bytes) = event {
                output.push(Output::Network(addr, bytes.to_vec()));
            } else if probe && tunnel.time_since_last_handshake().is_none() {
                if let TunnResult::WriteToNetwork(bytes) =
                    tunnel.format_handshake_initiation(&mut self.scratch, false)
                {
                    output.push(Output::Network(addr, bytes.to_vec()));
                }
            }
        }
        output
    }
}
