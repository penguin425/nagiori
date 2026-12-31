//! G08. Single-attempt, reciprocal discovery and provisional UDP checks.
//! No tunnel, PSK, relay credentials, forwarding or persistent path grants.
mod client;
mod observer;
mod proof;
mod stun;
mod wire;

use crate::store;
use anyhow::{ensure, Context, Result};
use ed25519_dalek::VerifyingKey;
use nagiori_policy::{Network, Node};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::{
    net::{Ipv4Addr, SocketAddrV4, UdpSocket},
    path::PathBuf,
};

type Addr = SocketAddrV4;
type Id = [u8; 16];
type Tx = [u8; 12];

#[derive(clap::Args)]
pub(crate) struct Observer {
    /// Reviewed v3 network.json containing public node credentials.
    #[arg(long)]
    config: PathBuf,
    /// UDP only. Pin the public key printed at startup on both nodes.
    #[arg(long)]
    listen: Addr,
    /// Restrict all addresses to TEST-NET for an isolated lab.
    #[arg(long)]
    lab: bool,
}

#[derive(clap::Args)]
pub(crate) struct Check {
    /// Approved auto node with a current signed path policy. Stop up first.
    #[arg(long)]
    state: PathBuf,
    #[arg(long)]
    peer: String,
    /// Consent as the destination of this specific ACL flow.
    #[arg(long)]
    accept: bool,
    #[arg(long, default_value="tcp", value_parser=["tcp","udp"])]
    protocol: String,
    /// Application ACL port. No application connection is opened.
    #[arg(long, value_parser=clap::value_parser!(u16).range(1..))]
    port: u16,
    /// Explicitly trusted STUN and coordination endpoint.
    #[arg(long)]
    observer: Addr,
    /// Observer Ed25519 public key, 64 hex characters verified out of band.
    #[arg(long)]
    observer_key: String,
    /// Local interface address. Always use the signed UDP port.
    #[arg(long)]
    bind_ip: Option<Ipv4Addr>,
    /// Also consent to the exact signed LAN endpoints on one private /24.
    #[arg(long)]
    allow_lan: bool,
    /// Restrict all addresses to TEST-NET for an isolated lab.
    #[arg(long)]
    lab: bool,
}

pub(crate) use client::check;
pub(crate) use observer::serve;

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0; N];
    OsRng
        .try_fill_bytes(&mut out)
        .map_err(|_| anyhow::anyhow!("OS randomness unavailable"))?;
    ensure!(out != [0; N], "invalid random nonce");
    Ok(out)
}

fn identity(name: &str) -> Id {
    let digest = Sha256::new()
        .chain_update(b"nagiori/g08/id/v1\0")
        .chain_update(name)
        .finalize();
    let mut id = [0; 16];
    id.copy_from_slice(&digest[..16]);
    id
}

fn key(hex: &str) -> Result<VerifyingKey> {
    let key = VerifyingKey::from_bytes(&store::decode(hex)?)?;
    ensure!(!key.is_weak(), "invalid identity key");
    Ok(key)
}

pub(crate) fn node_key(node: &Node) -> Result<VerifyingKey> {
    key(node
        .auth_key
        .as_deref()
        .and_then(|s| s.get(..64))
        .context("expected v3 node identity")?)
}

fn allowed_port(port: u16) -> bool {
    port >= 1024 && !matches!(port, 1900 | 3702 | 5353 | 5355 | 11211)
}

// TEST-NET and live networks are disjoint, including for reflected addresses.
// Keep conservative exclusions even when an observer vouches for an address.
fn external(net: &Network, addr: Addr, lab: bool) -> bool {
    let ip = *addr.ip();
    if !allowed_port(addr.port()) || net.cidr.contains(&ip) || matches!(ip.octets()[3], 0 | 255) {
        return false;
    }
    if lab || ip.is_documentation() {
        return lab && ip.is_documentation();
    }
    !ip.is_private()
        && !ip.is_link_local()
        && !ip.is_loopback()
        && !matches!(
            ip.octets(),
            [0 | 224..=255, ..]
                | [100, 64..=127, ..]
                | [192, 0, 0, _]
                | [192, 88, 99, _]
                | [198, 18..=19, ..]
        )
}

fn lan_pair(net: &Network, local: Addr, remote: Addr, lab: bool) -> bool {
    local.ip() != remote.ip()
        && local.ip().octets()[..3] == remote.ip().octets()[..3]
        && [local, remote].into_iter().all(|addr| {
            let ip = *addr.ip();
            allowed_port(addr.port())
                && !net.cidr.contains(&ip)
                && !matches!(ip.octets()[3], 0 | 255)
                && if lab {
                    ip.is_documentation()
                } else {
                    ip.is_private()
                }
        })
}

// Checking additional local interface addresses must never send a datagram.
// Conservatively skip the candidate when the platform cannot tell us.
fn not_local(ip: Ipv4Addr) -> bool {
    matches!(UdpSocket::bind((ip,0)), Err(e) if e.kind()==std::io::ErrorKind::AddrNotAvailable)
}

fn transient(error: &std::io::Error) -> bool {
    use std::io::ErrorKind::*;
    matches!(
        error.kind(),
        WouldBlock
            | TimedOut
            | Interrupted
            | ConnectionReset
            | ConnectionRefused
            | HostUnreachable
            | NetworkUnreachable
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_and_lab_destinations_are_disjoint() {
        let net: Network =
            serde_json::from_str(include_str!("../crates/policy/examples/network.json")).unwrap();
        for ip in [
            "0.0.0.0",
            "127.0.0.1",
            "169.254.1.2",
            "192.0.0.5",
            "192.168.0.1",
            "100.64.0.2",
            "10.250.0.5",
            "172.20.1.5",
            "198.18.1.1",
            "192.88.99.1",
            "8.8.8.255",
            "8.8.8.0",
            "224.0.0.1",
            "255.255.255.255",
            "240.0.0.1",
        ] {
            let addr = Addr::new(ip.parse().unwrap(), 5000);
            for lab in [true, false] {
                assert!(!external(&net, addr, lab));
            }
        }
        for (ip, lab) in [
            ("192.0.2.1", true),
            ("203.0.113.3", true),
            ("8.8.8.8", false),
        ] {
            let mut addr = Addr::new(ip.parse().unwrap(), 5000);
            assert!(external(&net, addr, lab));
            assert!(!external(&net, addr, !lab));
            for port in [0, 53, 443, 1023, 1900, 3702, 5353, 5355, 11211] {
                addr.set_port(port);
                assert!(!external(&net, addr, lab));
            }
        }
        let local = "192.168.1.22:51101".parse().unwrap();
        assert!(lan_pair(
            &net,
            local,
            "192.168.1.23:51102".parse().unwrap(),
            false
        ));
        for other in [
            "192.168.1.22:51102",
            "192.168.2.22:51102",
            "192.168.1.23:53",
            "192.168.1.255:51102",
            "127.0.0.1:51102",
            "10.250.0.5:51102",
        ] {
            assert!(!lan_pair(&net, local, other.parse().unwrap(), false));
        }
    }
}

/// Optional activation of a single direct peer. Requiring the complete
/// argument set prevents an incomplete NAT configuration starting TCP.
#[derive(clap::Args)]
pub(crate) struct DirectArgs {
    /// Experimental single-peer UDP key exchange on a signed direct-only network.
    #[arg(long, value_name="NODE", requires_all=["observer","observer_key","nat_port"], conflicts_with="ticket")]
    nat_peer: Option<String>,
    /// Application flow used to authorize discovery. The signed ACL governs the VPN.
    #[arg(long, requires="nat_peer", value_parser=clap::value_parser!(u16).range(1..))]
    nat_port: Option<u16>,
    /// Protocol of the discovery flow (default tcp).
    #[arg(long, requires="nat_peer", value_parser=["tcp","udp"])]
    nat_protocol: Option<String>,
    /// Consent as the recipient of this discovery flow.
    #[arg(long, requires = "nat_peer")]
    nat_accept: bool,
    /// Self-hosted UDP observer address for initial discovery.
    #[arg(long, requires = "nat_peer")]
    observer: Option<Addr>,
    /// Verified observer public key (64 hex characters).
    #[arg(long, requires = "nat_peer")]
    observer_key: Option<String>,
    /// Also allow the signed private LAN pair on the same /24.
    #[arg(long, requires = "nat_peer")]
    allow_lan: bool,
    /// Isolated TEST-NET addresses only.
    #[arg(long, requires = "nat_peer")]
    lab: bool,
}

impl DirectArgs {
    pub(crate) fn check(
        self,
        state: &std::path::Path,
        listen: Option<Addr>,
    ) -> Result<Option<Check>> {
        let Some(peer) = self.nat_peer else {
            return Ok(None);
        };
        Ok(Some(Check {
            state: state.into(),
            peer,
            accept: self.nat_accept,
            protocol: self.nat_protocol.unwrap_or_else(|| "tcp".to_owned()),
            port: self.nat_port.context("missing --nat-port")?,
            observer: self.observer.context("missing --observer")?,
            observer_key: self.observer_key.context("missing --observer-key")?,
            bind_ip: listen.map(|s| *s.ip()).filter(|ip| !ip.is_unspecified()),
            allow_lan: self.allow_lan,
            lab: self.lab,
        }))
    }
}
pub(crate) use client::{connect, preflight, Candidate};
