//! Read-only Linux network inspection. No route, address or firewall mutators.
//! Only the default IPv4 policy routing rules are supported.
#![forbid(unsafe_code)]

use anyhow::{bail, ensure, Context, Result};
use ipnet::Ipv4Net;
use nagiori_packet::mtu;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use std::{collections::BTreeSet, fs, net::Ipv4Addr, path::Path, process::Command};

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Plan {
    pub ifname: String,
    pub address: String,
    pub routes: Vec<String>,
    pub mtu: u16,
    pub unchanged: [&'static str; 5],
}

impl Plan {
    /// Only proposed /32s participate in conflict checks, never a hardcoded pool.
    pub fn inspect(
        ifname: &str,
        own: Ipv4Addr,
        peers: &[Ipv4Addr],
        endpoints: &[Ipv4Addr],
        mtu: u16,
        envelope: u16,
    ) -> Result<Self> {
        let mut request = Request::new(ifname, own, peers, endpoints, mtu)?;
        request.envelope = envelope;
        let host = Host::inspect()?;
        request.check(&host, false)?;
        request.check_paths(&host, false)?;
        Ok(request.plan())
    }
}

/// Check an already configured, inherited IFF_TUN device, including both file
/// descriptors and the route actually selected for each destination.
pub fn verify_active(
    ifname: &str,
    own: Ipv4Addr,
    peers: &[Ipv4Addr],
    endpoints: &[Ipv4Addr],
    mtu: u16,
    envelope: u16,
) -> Result<()> {
    let mut request = Request::new(ifname, own, peers, endpoints, mtu)?;
    request.envelope = envelope;
    for fd in [0, 1] {
        let info = fs::read_to_string(format!("/proc/self/fdinfo/{fd}"))?;
        ensure!(
            fd_matches(&info, ifname),
            "fd {fd} is not the required TUN {ifname}"
        );
    }
    let host = Host::inspect()?;
    request.check(&host, true)?;
    request.check_paths(&host, true)
}

fn fd_matches(info: &str, name: &str) -> bool {
    info.lines()
        .any(|line| line.strip_prefix("iff:").is_some_and(|v| v.trim() == name))
}

struct Request<'a> {
    name: &'a str,
    own: Ipv4Addr,
    peers: BTreeSet<Ipv4Addr>,
    endpoints: BTreeSet<Ipv4Addr>,
    mtu: u16,
    envelope: u16,
}

impl<'a> Request<'a> {
    fn new(
        name: &'a str,
        own: Ipv4Addr,
        peers: &[Ipv4Addr],
        endpoints: &[Ipv4Addr],
        mtu: u16,
    ) -> Result<Self> {
        ensure!(
            name.len() <= 15
                && name.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
                && name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_')),
            "invalid interface name"
        );
        ensure!((576..=9000).contains(&mtu), "invalid IPv4 MTU {mtu}");
        ensure!(
            peers.len() <= 255 && endpoints.len() <= 256,
            "too many peers or endpoints"
        );
        let request = Self {
            name,
            own,
            peers: peers.iter().copied().collect(),
            endpoints: endpoints.iter().copied().collect(),
            mtu,
            envelope: 0,
        };
        ensure!(
            request.peers.len() == peers.len() && !request.peers.contains(&own),
            "duplicate virtual address"
        );
        for ip in request.inner() {
            ensure!(
                (1..224).contains(&ip.octets()[0]) && !ip.is_loopback() && !ip.is_link_local(),
                "reserved virtual address {ip}"
            );
            ensure!(
                !request.endpoints.contains(&ip),
                "endpoint {ip} would route back into the tunnel"
            );
        }
        Ok(request)
    }

    fn inner(&self) -> impl Iterator<Item = Ipv4Addr> + '_ {
        std::iter::once(self.own).chain(self.peers.iter().copied())
    }

    fn plan(&self) -> Plan {
        Plan {
            ifname: self.name.to_string(),
            address: format!("{}/32", self.own),
            routes: self.peers.iter().map(|ip| format!("{ip}/32")).collect(),
            mtu: self.mtu,
            unchanged: ["dns", "default_route", "ip_rules", "netfilter", "fwmark"],
        }
    }

    fn check(&self, host: &Host, active: bool) -> Result<()> {
        ensure!(
            host.rules
                == json!([
                    {"priority":0,"src":"all","table":"local"},
                    {"priority":32766,"src":"all","table":"main"},
                    {"priority":32767,"src":"all","table":"default"}
                ]),
            "custom IPv4 policy routing is unsupported"
        );
        let mut found = false;
        for link in &host.links {
            let name = &link.ifname;
            let info = &link.linkinfo;
            ensure!(
                info["info_kind"] != "vrf" && info["info_slave_kind"] != "vrf",
                "unsupported VRF on {name}"
            );
            let tunnel = name == self.name;
            if tunnel {
                ensure!(active && !found, "interface {name} already exists");
                found = true;
                ensure!(
                    info["info_kind"] == "tun"
                        && info["info_data"]["type"] == "tun"
                        && info["info_data"]["pi"] == false
                        && info["info_data"]["vnet_hdr"] == false
                        && info["info_data"]["persist"] == false
                        && info["info_data"]["multi_queue"] == false,
                    "expected nonpersistent single-queue TUN without PI or vnet headers"
                );
                ensure!(
                    link.flags.iter().any(|v| v == "UP") && link.mtu == u32::from(self.mtu),
                    "wrong link state or MTU on {name}"
                );
            }
            let mut matches_own = false;
            for address in link.addr_info.iter().filter(|a| a.family == "inet") {
                let ip = address.local.parse::<Ipv4Addr>()?;
                if tunnel {
                    ensure!(
                        address.prefixlen == 32 && ip == self.own && !matches_own,
                        "unexpected IPv4 address on {name}"
                    );
                    matches_own = true;
                } else {
                    let prefix = Ipv4Net::new(ip, address.prefixlen)?;
                    self.check_overlap(prefix, name)?;
                }
            }
            ensure!(!tunnel || matches_own, "missing /32 address on {name}");
        }
        ensure!(found == active, "missing active TUN {}", self.name);

        for route in &host.routes {
            let net = parse_destination(&route.dst)?;
            let dev = route.dev.as_deref().unwrap_or("unknown interface");
            if dev == self.name {
                let target = net.addr();
                let local = route.kind.as_deref() == Some("local") && target == self.own;
                let peer = route.kind.as_deref().unwrap_or("unicast") == "unicast"
                    && self.peers.contains(&target);
                ensure!(
                    active && net.prefix_len() == 32 && route.gateway.is_none() && (local || peer),
                    "unexpected route {} on {dev}",
                    route.dst
                );
                continue;
            }
            if net.prefix_len() != 0 {
                self.check_overlap(net, dev)?;
            }
            if let Some(gw) = route.gateway {
                ensure!(
                    !self.inner().any(|ip| ip == gw),
                    "gateway {gw} on {dev} is a proposed virtual address"
                );
            }
        }
        Ok(())
    }

    fn check_overlap(&self, prefix: Ipv4Net, dev: &str) -> Result<()> {
        if let Some(ip) = self.inner().find(|ip| prefix.contains(ip)) {
            bail!("address {ip} conflicts with {} on {dev}", prefix.trunc());
        }
        Ok(())
    }

    fn check_endpoint(&self, host: &Host, ep: Ipv4Addr, route: &Value) -> Result<()> {
        let dev = route["dev"].as_str().context("missing endpoint device")?;
        ensure!(dev != self.name, "endpoint {ep} recurses through {dev}");
        let link = host
            .links
            .iter()
            .find(|l| l.ifname == dev)
            .context("endpoint device disappeared")?;
        let mut limit = link.mtu;
        // iproute2 can expose the route MTU or an exception cached by Linux.
        for metric in route["metrics"]
            .as_array()
            .into_iter()
            .flatten()
            .chain([route])
        {
            if let Some(value) = metric.get("mtu") {
                let mtu = value.as_u64().context("unsupported path MTU format")?;
                limit = limit.min(mtu.try_into()?);
            }
        }
        let wire_size = mtu::required_outer(self.mtu, self.envelope);
        ensure!(
            wire_size <= limit,
            "encapsulated size {wire_size} exceeds known MTU {limit} for {ep} via {dev}, {}",
            mtu::preflight_hint(limit, self.envelope, self.mtu)
        );
        Ok(())
    }

    fn check_paths(&self, host: &Host, active: bool) -> Result<()> {
        for ep in &self.endpoints {
            let route = route_get(*ep)?;
            self.check_endpoint(host, *ep, &route)?;
        }
        if active {
            for peer in &self.peers {
                let route = route_get(*peer)?;
                ensure!(
                    route["dev"] == self.name
                        && route["prefsrc"] == self.own.to_string()
                        && route.get("gateway").is_none(),
                    "wrong route selected for {peer}"
                );
            }
        }
        Ok(())
    }
}

fn parse_destination(dst: &str) -> Result<Ipv4Net> {
    Ok(match dst {
        "default" => Ipv4Net::default(),
        s if s.contains('/') => s.parse()?,
        s => Ipv4Net::new(s.parse()?, 32)?,
    })
}

#[derive(Deserialize)]
struct Host {
    links: Vec<Link>,
    rules: Value,
    routes: Vec<Route>,
}

#[derive(Deserialize)]
struct Link {
    ifname: String,
    mtu: u32,
    flags: Vec<String>,
    #[serde(default)]
    linkinfo: Value,
    addr_info: Vec<Address>,
}

#[derive(Deserialize)]
struct Address {
    family: String,
    local: String,
    prefixlen: u8,
}

#[derive(Deserialize)]
struct Route {
    #[serde(rename = "type")]
    kind: Option<String>,
    dst: String,
    dev: Option<String>,
    gateway: Option<Ipv4Addr>,
}

impl Host {
    fn inspect() -> Result<Self> {
        Ok(Self {
            links: ip(&["-d", "address", "show"])?,
            rules: ip(&["-4", "rule", "show"])?,
            routes: ip(&["-4", "route", "show", "table", "all"])?,
        })
    }
}

fn route_get(addr: Ipv4Addr) -> Result<Value> {
    let mut answer: Vec<Value> = ip(&["-4", "route", "get", &addr.to_string()])?;
    ensure!(answer.len() == 1, "ambiguous route to {addr}");
    answer.pop().context("missing route")
}

fn ip<T: DeserializeOwned>(args: &[&str]) -> Result<T> {
    let path = ["/usr/sbin/ip", "/usr/bin/ip", "/sbin/ip"]
        .into_iter()
        .find(|p| Path::new(p).is_file())
        .context("iproute2 is required")?;
    let output = Command::new(path)
        .env_clear()
        .arg("-j")
        .args(args)
        .output()?;
    ensure!(
        output.status.success(),
        "ip {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr).trim()
    );
    serde_json::from_slice(&output.stdout).context("unexpected iproute2 JSON")
}

#[cfg(test)]
mod tests {
    use super::*;
    const OWN: Ipv4Addr = Ipv4Addr::new(10, 250, 0, 2);
    const PEER: Ipv4Addr = Ipv4Addr::new(10, 250, 0, 5);
    fn request() -> Result<Request<'static>> {
        Request::new("mesh0", OWN, &[PEER], &[], 1380)
    }
    fn host() -> Result<Host> {
        Ok(serde_json::from_value(json!({
            "links":[{"ifname":"eth0","mtu":1500,"flags":["UP"],"addr_info":[
                {"family":"inet","local":"100.100.0.1","prefixlen":20},
                {"family":"inet6","local":"::1","prefixlen":128}
            ]}],
            "routes":[{"dev":"eth0","dst":"default","gateway":"100.100.0.7"}],
            "rules":[
                {"priority":0,"src":"all","table":"local"},
                {"priority":32766,"src":"all","table":"main"},
                {"priority":32767,"src":"all","table":"default"}
            ]
        }))?)
    }

    #[test]
    fn t02_cgnat_is_not_globally_blocked() -> Result<()> {
        let host = host()?;
        let requested = Request::new(
            "mesh0",
            OWN,
            &[PEER, Ipv4Addr::new(100, 65, 64, 2)],
            &[],
            1380,
        )?;
        requested.check(&host, false)?;
        assert_eq!(requested.plan().routes, ["10.250.0.5/32", "100.65.64.2/32"]);
        assert_eq!(requested.plan().address, "10.250.0.2/32");
        let collision = Request::new("mesh0", OWN, &[Ipv4Addr::new(100, 100, 14, 7)], &[], 1380)?;
        assert!(collision.check(&host, false).is_err());
        Ok(())
    }

    #[test]
    fn t02_reject_overlaps_and_policy_routing() -> Result<()> {
        for dst in ["10.0.0.0/8", "10.250.0.5", "10.250.0.2/32"] {
            let mut h = host()?;
            h.routes
                .push(serde_json::from_value(json!({"dst":dst,"dev":"other"}))?);
            assert!(request()?.check(&h, false).is_err());
        }
        let mut h = host()?;
        h.links[0].linkinfo = json!({"info_kind":"vrf"});
        assert!(request()?.check(&h, false).is_err());
        h = host()?;
        h.rules[1]["fwmark"] = json!("0x1");
        assert!(request()?.check(&h, false).is_err());
        Ok(())
    }

    #[test]
    fn invalid_requests() {
        for name in ["", "lo;exit", "../tun", "012", "longinterfacename"] {
            assert!(Request::new(name, OWN, &[PEER], &[], 1380).is_err());
        }
        assert!(Request::new("mesh0", OWN, &[PEER], &[PEER], 1380).is_err());
        assert!(Request::new("mesh0", OWN, &[OWN], &[], 1380).is_err());
        assert!(Request::new("mesh0", OWN, &[PEER], &[], 1).is_err());
    }

    #[test]
    fn t08_endpoint_limit_includes_padding() -> Result<()> {
        let r = request()?;
        let h = host()?;
        let ep = Ipv4Addr::new(192, 0, 2, 1);
        // 1380 rounded to 1392, then IPv4 + UDP + WireGuard headers.
        r.check_endpoint(&h, ep, &json!({"dev":"eth0","mtu":1452}))?;
        for path in [
            json!({"dev":"eth0","mtu":1451}),
            json!({"dev":"eth0","metrics":[{"mtu":1440}]}),
            json!({"dev":"mesh0"}),
        ] {
            assert!(r.check_endpoint(&h, ep, &path).is_err());
        }
        Ok(())
    }

    #[test]
    fn path_envelope_is_included_in_mtu_check() -> Result<()> {
        let mut r = request()?;
        r.mtu = 1280;
        r.envelope = 93;
        let h = host()?;
        let ep = Ipv4Addr::new(192, 0, 2, 1);
        r.check_endpoint(&h, ep, &json!({"dev":"eth0","mtu":1433}))?;
        let error = r
            .check_endpoint(&h, ep, &json!({"dev":"eth0","mtu":1432}))
            .unwrap_err();
        assert!(error.to_string().contains("1264 bytes"));
        Ok(())
    }

    #[test]
    fn inherited_tun_only() -> Result<()> {
        assert!(fd_matches("pos:\t0\niff:\tmesh0\n", "mesh0"));
        assert!(!fd_matches("iff:\tmesh00\n", "mesh0"));
        let mut h = host()?;
        h.links.push(serde_json::from_value(json!({
            "ifname":"mesh0","mtu":1380,"flags":["UP"],
            "addr_info":[{"family":"inet","local":"10.250.0.2","prefixlen":32}],
            "linkinfo":{"info_kind":"tun","info_data":{"type":"tun","pi":false,"persist":false,"vnet_hdr":false,"multi_queue":false}}
        }))?);
        h.routes.push(serde_json::from_value(
            json!({"dst":"10.250.0.5","dev":"mesh0"}),
        )?);
        let r = request()?;
        assert!(r.check(&h, false).is_err());
        r.check(&h, true)?;
        h.routes.push(serde_json::from_value(
            json!({"dst":"default","dev":"mesh0"}),
        )?);
        assert!(r.check(&h, true).is_err());
        Ok(())
    }
}
