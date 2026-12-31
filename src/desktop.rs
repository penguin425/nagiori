//! Desktop TUN provisioning. Only the signed /32s are routed, regardless of
//! the size of the address pool. The platform backend owns its route cleanup.
#![forbid(unsafe_code)]

#[cfg(target_os = "macos")]
#[path = "desktop/macos.rs"]
mod platform;
#[cfg(target_os = "windows")]
#[path = "desktop/windows.rs"]
mod platform;

use anyhow::{ensure, Result};
use ipnet::Ipv4Net;
use nagiori_packet::mtu;
use nagiori_policy::Network;
use serde_json::{json, Value};
use std::net::{Ipv4Addr, SocketAddrV4};

struct Spec<'a> {
    interface: &'a str,
    own: Ipv4Addr,
    peers: Vec<Ipv4Addr>,
    endpoints: Vec<Ipv4Addr>,
    mtu: u16,
    relay: bool,
}

impl<'a> Spec<'a> {
    fn inspect(
        net: &Network,
        local: &str,
        interface: &'a str,
        relay: Option<SocketAddrV4>,
        observed: Option<Ipv4Addr>,
    ) -> Result<Self> {
        net.validate()?;
        ensure!(
            interface.len() <= 32
                && interface
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphabetic)
                && interface
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_')),
            "expected an ASCII interface name (1-32 characters)"
        );
        let own = net.node(local)?.ip;
        let mut peers = Vec::new();
        let mut endpoints = Vec::new();
        for peer in net.nodes.iter().filter(|p| p.id != local) {
            peers.push(peer.ip);
            if let Some(ep) = peer.endpoint {
                endpoints.push(*ep.ip());
            }
        }
        peers.sort_unstable();
        if let Some(server) = relay {
            ensure!(
                !net.cidr.contains(server.ip()),
                "relay cannot be inside the overlay"
            );
            endpoints = vec![*server.ip()];
        } else {
            endpoints.sort_unstable();
            endpoints.dedup();
        }
        if let Some(ip) = observed {
            ensure!(!net.cidr.contains(&ip), "observed endpoint in overlay");
            endpoints.push(ip);
        }
        let spec = Self {
            interface,
            own,
            peers,
            endpoints,
            mtu: net.mtu,
            relay: relay.is_some(),
        };
        platform::inspect(&spec)?;
        Ok(spec)
    }

    fn check_prefix(&self, prefix: Ipv4Net) -> Result<()> {
        if prefix.prefix_len() > 0 {
            for addr in std::iter::once(&self.own).chain(&self.peers) {
                ensure!(
                    !prefix.contains(addr),
                    "virtual address {addr} conflicts with existing IPv4 prefix {prefix}"
                );
            }
        }
        Ok(())
    }

    fn check_gateway(&self, gateway: Ipv4Addr) -> Result<()> {
        ensure!(
            self.own != gateway && !self.peers.contains(&gateway),
            "proposed address is currently a gateway: {gateway}"
        );
        Ok(())
    }

    // Check the local known egress MTU, not the end-to-end path MTU.
    fn check_mtu(&self, endpoint: Ipv4Addr, limit: u32) -> Result<()> {
        let envelope = if self.relay {
            crate::relay::path::ENVELOPE
        } else {
            0
        };
        let outer = mtu::required_outer(self.mtu, envelope);
        ensure!(
            outer <= limit,
            "encapsulated size {outer} exceeds egress MTU {limit} for {endpoint}, {}",
            mtu::preflight_hint(limit, envelope, self.mtu)
        );
        Ok(())
    }
}

pub fn plan(
    net: &Network,
    local: &str,
    interface: &str,
    relay: Option<SocketAddrV4>,
) -> Result<Value> {
    let spec = Spec::inspect(net, local, interface, relay, None)?;
    Ok(json!({
        "ifname": platform::planned_name(spec.interface),
        "address": format!("{}/32",spec.own),
        "routes": spec.peers.iter().map(|ip| format!("{ip}/32")).collect::<Vec<_>>(),
        "mtu": spec.mtu,
        "unchanged": ["dns","default_route","firewall"]
    }))
}

pub struct Device {
    inner: platform::Tunnel,
    mtu: usize,
}

impl Device {
    pub fn open(
        net: &Network,
        local: &str,
        interface: &str,
        relay: Option<SocketAddrV4>,
        observed: Option<Ipv4Addr>,
    ) -> Result<Self> {
        let spec = Spec::inspect(net, local, interface, relay, observed)?;
        let inner = platform::Tunnel::open(&spec)?;
        Ok(Self {
            inner,
            mtu: usize::from(spec.mtu),
        })
    }

    pub fn receive(&mut self, buf: &mut [u8]) -> Result<usize> {
        ensure!(buf.len() >= self.mtu, "TUN buffer below MTU");
        self.inner.receive(&mut buf[..self.mtu])
    }

    pub fn send(&mut self, packet: &[u8]) -> Result<()> {
        ensure!(
            (20..=self.mtu).contains(&packet.len()) && packet[0] >> 4 == 4,
            "invalid packet for IPv4 TUN"
        );
        self.inner.send(packet)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn check_only_proposed_hosts_but_protect_underlay() -> Result<()> {
        let mut s = Spec {
            interface: "mesh0",
            own: "10.10.1.9".parse()?,
            peers: vec!["10.10.1.11".parse()?],
            endpoints: vec!["192.0.2.3".parse()?],
            mtu: 1380,
            relay: false,
        };
        s.check_prefix("0.0.0.0/0".parse()?)?;
        s.check_prefix("10.10.1.8/32".parse()?)?;
        assert!(s.check_prefix("10.10.1.9/32".parse()?).is_err());
        assert!(s.check_prefix("10.10.1.10/31".parse()?).is_err());
        assert!(s.check_gateway(s.peers[0]).is_err());
        s.check_mtu(s.endpoints[0], 1452)?;
        assert!(s.check_mtu(s.endpoints[0], 1451).is_err());
        s.mtu = 1280;
        s.relay = true;
        s.check_mtu(s.endpoints[0], 1433)?;
        assert!(s.check_mtu(s.endpoints[0], 1432).is_err());
        Ok(())
    }
}
