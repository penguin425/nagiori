use super::Spec;
use anyhow::{bail, ensure, Context, Result};
use ipnet::Ipv4Net;
use std::{
    collections::HashMap,
    io::{ErrorKind, Read, Write},
    net::Ipv4Addr,
    process::Command,
};
use tun::AbstractDevice;

fn run(program: &str, args: &[&str]) -> Result<String> {
    let result = Command::new(program)
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .output()
        .with_context(|| format!("execute {program}"))?;
    ensure!(
        result.status.success(),
        "{program} {args:?}: {}",
        String::from_utf8_lossy(&result.stderr).trim()
    );
    Ok(String::from_utf8(result.stdout)?)
}

pub(super) fn planned_name(requested: &str) -> &str {
    if requested == "mesh0" {
        "utunN"
    } else {
        requested
    }
}

// Darwin netstat shortens network destinations, e.g. 10, 172.16/12,
// 192.168.1. The omitted suffix consists of zero octets.
fn destination(value: &str) -> Result<Ipv4Net> {
    if value == "default" {
        return Ok(Ipv4Net::default());
    }
    let (addr, bits) = match value.split_once('/') {
        Some((addr, bits)) => (addr, Some(bits.parse::<u8>()?)),
        None => (value, None),
    };
    let mut octets = [0u8; 4];
    let mut count = 0u8;
    for part in addr.split('.') {
        *octets
            .get_mut(usize::from(count))
            .context("invalid IPv4 route")? = part.parse()?;
        count += 1;
    }
    Ok(Ipv4Net::new(
        Ipv4Addr::from(octets),
        bits.unwrap_or(count * 8),
    )?)
}

fn interfaces(spec: &Spec, data: &str) -> Result<HashMap<String, u32>> {
    let mut mtu = HashMap::new();
    for line in data.lines() {
        let words: Vec<_> = line.split_whitespace().collect();
        let Some(first) = words.first() else { continue };
        if let Some(name) = first
            .strip_suffix(':')
            .filter(|_| !line.starts_with(char::is_whitespace))
        {
            ensure!(name != spec.interface, "interface {name} already exists");
            if let Some(idx) = words.iter().position(|s| *s == "mtu") {
                mtu.insert(
                    name.to_string(),
                    words.get(idx + 1).context("missing link MTU")?.parse()?,
                );
            }
        }
        if *first == "inet" {
            let ip: Ipv4Addr = words.get(1).context("missing IPv4")?.parse()?;
            let m = words
                .iter()
                .position(|s| *s == "netmask")
                .context("missing IPv4 mask")?;
            let value = words.get(m + 1).context("missing IPv4 mask")?;
            let mask = if let Some(hex) = value.strip_prefix("0x") {
                Ipv4Addr::from(u32::from_str_radix(hex, 16)?)
            } else {
                value.parse()?
            };
            spec.check_prefix(Ipv4Net::new(ip, 32)?)?;
            spec.check_prefix(Ipv4Net::with_netmask(ip, mask)?)?;
        }
    }
    ensure!(!mtu.is_empty(), "cannot read interface list");
    Ok(mtu)
}

pub(super) fn inspect(spec: &Spec) -> Result<()> {
    if spec.interface != "mesh0" {
        let suffix = spec
            .interface
            .strip_prefix("utun")
            .context("use mesh0 (automatic) or utunN on macOS")?;
        let number: u16 = suffix.parse().context("invalid utun number")?;
        ensure!(number.to_string() == suffix, "invalid utun name");
    }
    let mtus = interfaces(spec, &run("/sbin/ifconfig", &["-a"])?)?;
    let table = run("/usr/sbin/netstat", &["-rn", "-f", "inet"])?;
    let mut rows = table.lines();
    let header = rows
        .find(|l| l.trim_start().starts_with("Destination"))
        .context("missing IPv4 routes")?;
    let col = header
        .split_whitespace()
        .position(|h| h == "Netif")
        .context("missing Netif column")?;
    let mut routes = Vec::new();
    for line in rows.filter(|l| !l.trim().is_empty()) {
        let fields: Vec<_> = line.split_whitespace().collect();
        let net =
            destination(fields[0]).with_context(|| format!("unsupported route {}", fields[0]))?;
        spec.check_prefix(net)?;
        if let Ok(gw) = fields.get(1).context("missing gateway")?.parse() {
            spec.check_gateway(gw)?
        }
        routes.push((net, *fields.get(col).context("missing route interface")?));
    }
    for ep in &spec.endpoints {
        let (_, name) = routes
            .iter()
            .filter(|(net, _)| net.contains(ep))
            .max_by_key(|(net, _)| net.prefix_len())
            .with_context(|| format!("no egress route for {ep}"))?;
        spec.check_mtu(
            *ep,
            *mtus
                .get(*name)
                .with_context(|| format!("unknown MTU for {name}"))?,
        )?;
    }
    Ok(())
}

pub(super) struct Tunnel {
    device: tun::Device,
    name: String,
    installed: Vec<Ipv4Addr>,
}

impl Tunnel {
    pub(super) fn open(spec: &Spec) -> Result<Self> {
        let mut config = tun::configure();
        config.mtu(spec.mtu).platform_config(|p| {
            p.enable_routing(false);
        });
        if spec.interface != "mesh0" {
            config.tun_name(spec.interface);
        }
        let device = tun::create(&config).context("create macOS utun")?;
        let name = device.tun_name()?;
        ensure!(
            name.starts_with("utun") && (spec.interface == "mesh0" || spec.interface == name),
            "unexpected utun name"
        );
        // Supplying the same local and remote IPv4 to the point-to-point
        // interface keeps the kernel from claiming any peer as the far end.
        let own = spec.own.to_string();
        run(
            "/sbin/ifconfig",
            &[
                &name,
                "inet",
                &own,
                &own,
                "netmask",
                "255.255.255.255",
                "up",
            ],
        )?;
        ensure!(
            device.address()? == spec.own
                && device.netmask()? == Ipv4Addr::BROADCAST
                && device.mtu()? == spec.mtu,
            "utun configuration mismatch"
        );
        device.set_nonblock()?;
        let mut tunnel = Self {
            device,
            name,
            installed: Vec::new(),
        };
        for &peer in &spec.peers {
            run(
                "/sbin/route",
                &[
                    "-n",
                    "add",
                    "-host",
                    &peer.to_string(),
                    "-interface",
                    &tunnel.name,
                ],
            )?;
            tunnel.installed.push(peer);
            ensure!(tunnel.owns(peer)?, "route selection mismatch for {peer}");
        }
        eprintln!("macOS utun ready: {}", tunnel.name);
        Ok(tunnel)
    }

    fn owns(&self, peer: Ipv4Addr) -> Result<bool> {
        let route = run("/sbin/route", &["-n", "get", &peer.to_string()])?;
        let field = |key: &str| {
            route
                .lines()
                .find_map(|line| line.trim_start().strip_prefix(key).map(str::trim))
        };
        Ok(field("interface:") == Some(self.name.as_str())
            && field("destination:").and_then(|s| s.parse::<Ipv4Addr>().ok()) == Some(peer)
            && field("flags:")
                .is_some_and(|flags| flags.contains("HOST") && !flags.contains("GATEWAY")))
    }

    pub(super) fn receive(&mut self, buf: &mut [u8]) -> Result<usize> {
        match self.device.read(buf) {
            Ok(0) => bail!("utun closed"),
            Ok(n) => Ok(n),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => Ok(0),
            Err(e) => Err(e.into()),
        }
    }
    pub(super) fn send(&mut self, packet: &[u8]) -> Result<()> {
        match self.device.write(packet) {
            Ok(n) => ensure!(n == packet.len(), "short utun write"),
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            Err(e) => return Err(e.into()),
        }
        Ok(())
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        for &peer in self.installed.iter().rev() {
            if !matches!(self.owns(peer), Ok(true)) {
                eprintln!("skipping changed or unavailable route {peer}");
                continue;
            }
            if let Err(e) = run(
                "/sbin/route",
                &[
                    "-n",
                    "delete",
                    "-host",
                    &peer.to_string(),
                    "-interface",
                    &self.name,
                ],
            ) {
                eprintln!("could not remove route {peer}: {e}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn darwin_route_abbreviations() -> Result<()> {
        for (source, expected) in [
            ("default", "0.0.0.0/0"),
            ("10", "10.0.0.0/8"),
            ("172.16/12", "172.16.0.0/12"),
            ("192.168.33", "192.168.33.0/24"),
            ("192.0.2.1", "192.0.2.1/32"),
        ] {
            assert_eq!(destination(source)?.to_string(), expected);
        }
        assert!(destination("10.2.3.4.5").is_err());
        assert!(destination("10/40").is_err());
        Ok(())
    }
}
