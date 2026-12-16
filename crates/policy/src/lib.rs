//! Signed network contents and first-match decisions for new flows.
//! Check the envelope size and signature in the caller, then call
//! `Network::validate` before activating a snapshot.
#![forbid(unsafe_code)]

use anyhow::{ensure, Context, Result};
use ipnet::Ipv4Net;
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddrV4};

mod impact;
pub use impact::{access_changes, AccessChange};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    pub cidr: Ipv4Net,
    pub mtu: u16,
    pub nodes: Vec<Node>,
    pub policy: Policy,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Node {
    pub id: String,
    pub ip: Ipv4Addr,
    pub groups: Vec<String>,
    pub public_key: String,
    pub endpoint: Option<SocketAddrV4>,
    /// Hex-encoded ML-KEM-768 encapsulation key. Legacy networks omit this field.
    #[serde(
        default,
        deserialize_with = "read_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub kem_key: Option<String>,
    /// v3 identity, encoded as Ed25519 followed by ML-DSA-87 (lowercase hex).
    #[serde(
        default,
        deserialize_with = "read_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub auth_key: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub default: DefaultAction,
    pub evaluation: Evaluation,
    pub rules: Vec<Rule>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DefaultAction {
    Deny,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Evaluation {
    FirstMatch,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Allow,
    Deny,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
    Any,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub action: Action,
    pub src: String,
    pub dst: String,
    pub protocol: Protocol,
    #[serde(
        default,
        deserialize_with = "read_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub port: Option<u16>,
}

// Only omission can select the default. Explicit null must never broaden a
// rule or silently disable a required key.
fn read_present<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    de: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(de).map(Some)
}

fn valid_name(name: &str) -> bool {
    (1..=63).contains(&name.len())
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn valid_key(key: &str) -> bool {
    let mut bytes = [0; 32];
    if key.bytes().any(|b| b.is_ascii_uppercase()) || hex::decode_to_slice(key, &mut bytes).is_err()
    {
        return false;
    }
    // Require the canonical little-endian u-coordinate (< 2^255-19).
    // RFC 7748 input decoding otherwise allows multiple encodings of one key.
    let mut modulus = [0xff; 32];
    modulus[0] = 0xed;
    modulus[31] = 0x7f;
    // A fixed public test scalar suffices to reject low-order points.
    bytes.iter().rev().lt(modulus.iter().rev()) && x25519_dalek::x25519([42; 32], bytes) != [0; 32]
}

fn usable_ip(ip: Ipv4Addr) -> bool {
    (1..224).contains(&ip.octets()[0]) && !ip.is_link_local()
}

// Check the encoding here. The cryptographic layer validates the decoded key.
fn valid_kem_encoding(key: &str) -> bool {
    let mut bytes = [0; 1184];
    key.len() == 2 * bytes.len()
        && !key.bytes().any(|b| b.is_ascii_uppercase())
        && hex::decode_to_slice(key, &mut bytes).is_ok()
        && bytes.iter().any(|&b| b != 0)
}

fn auth_parts(key: &str) -> Result<(&str, &str)> {
    let mut bytes = [0; 32 + 2592];
    ensure!(
        key.len() == bytes.len() * 2
            && !key.bytes().any(|b| b.is_ascii_uppercase())
            && hex::decode_to_slice(key, &mut bytes).is_ok(),
        "expected lowercase Ed25519 and ML-DSA-87 public keys"
    );
    let ed = ed25519_dalek::VerifyingKey::from_bytes(bytes[..32].try_into()?)?;
    ensure!(
        !ed.is_weak() && ed.to_edwards().compress().as_bytes() == ed.as_bytes(),
        "weak or noncanonical Ed25519 key"
    );
    ensure!(bytes[32..].iter().any(|&b| b != 0), "zero ML-DSA-87 key");
    // Hex decoding above ensures an ASCII split at the Ed25519 boundary.
    Ok(key.split_at(64))
}

impl Network {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (1..=256).contains(&self.nodes.len()),
            "expected 1..=256 nodes"
        );
        if self.nodes.iter().any(|node| node.auth_key.is_some()) {
            ensure!(
                (2..=64).contains(&self.nodes.len()),
                "v3 requires 2..=64 nodes"
            );
            ensure!(
                self.nodes
                    .iter()
                    .all(|node| node.auth_key.is_some() && node.kem_key.is_none()),
                "v3 requires auth_key on every node and forbids kem_key"
            );
            ensure!(
                self.nodes.iter().all(|node| node.endpoint.is_some()),
                "v3 requires a fixed endpoint on every node"
            );
        }
        ensure!(self.policy.rules.len() <= 1024, "more than 1024 rules");
        ensure!(
            (576..=9000).contains(&self.mtu),
            "IPv4 MTU outside 576..=9000"
        );
        let first = self.cidr.network();
        let last = self.cidr.broadcast();
        ensure!(self.cidr.addr() == first, "CIDR has host bits set");
        ensure!(
            usable_ip(first)
                && usable_ip(last)
                && !first.is_loopback()
                && !self.cidr.contains(&Ipv4Addr::new(127, 0, 0, 0))
                && !self.cidr.contains(&Ipv4Addr::new(169, 254, 0, 0)),
            "overlay CIDR overlaps a reserved range"
        );

        let mut ids = HashSet::new();
        let mut ips = HashSet::new();
        let mut keys = HashSet::new();
        let mut kem_keys = HashSet::new();
        let mut ed_keys = HashSet::new();
        let mut dsa_keys = HashSet::new();
        let mut endpoints = HashSet::new();
        let mut groups = HashSet::new();
        for node in &self.nodes {
            ensure!(
                valid_name(&node.id) && ids.insert(&node.id),
                "invalid or duplicate node ID"
            );
            ensure!(
                self.cidr.contains(&node.ip)
                    && (self.cidr.prefix_len() >= 31 || (node.ip != first && node.ip != last))
                    && ips.insert(node.ip),
                "{}: invalid or duplicate overlay IP {}",
                node.id,
                node.ip
            );
            ensure!(
                keys.insert(&node.public_key) && valid_key(&node.public_key),
                "{}: invalid or duplicate WireGuard public key",
                node.id
            );
            if let Some(key) = &node.kem_key {
                ensure!(
                    valid_kem_encoding(key) && kem_keys.insert(key),
                    "{}: invalid or duplicate ML-KEM-768 public key",
                    node.id
                );
            }
            if let Some(key) = &node.auth_key {
                let (ed, dsa) =
                    auth_parts(key).with_context(|| format!("{}: invalid auth_key", node.id))?;
                ensure!(
                    ed_keys.insert(ed) && dsa_keys.insert(dsa),
                    "{}: duplicate Ed25519 or ML-DSA-87 public key",
                    node.id
                );
            }
            if let Some(ep) = node.endpoint {
                ensure!(
                    usable_ip(*ep.ip()) && ep.port() != 0 && !self.cidr.contains(ep.ip()),
                    "{}: invalid UDP endpoint or endpoint inside overlay",
                    node.id
                );
            }
            // None is also a unique slot: two roaming peers could not discover each other.
            ensure!(
                endpoints.insert(node.endpoint),
                "duplicate endpoint or multiple roaming nodes"
            );
            let mut memberships = HashSet::new();
            ensure!(node.groups.len() <= 64, "{}: more than 64 groups", node.id);
            for group in &node.groups {
                ensure!(
                    valid_name(group) && memberships.insert(group),
                    "{}: invalid or duplicate group",
                    node.id
                );
                groups.insert(group.as_str());
            }
        }

        ensure!(
            kem_keys.is_empty() || kem_keys.len() == self.nodes.len(),
            "kem_key must be present on all nodes or omitted on all nodes"
        );

        let mut rule_ids = HashSet::new();
        for rule in &self.policy.rules {
            ensure!(
                valid_name(&rule.id) && rule_ids.insert(&rule.id),
                "invalid or duplicate rule ID"
            );
            for selector in [&rule.src, &rule.dst] {
                ensure!(
                    selector == "*"
                        || selector
                            .strip_prefix("group:")
                            .is_some_and(|g| groups.contains(g)),
                    "{}: invalid selector or undefined group",
                    rule.id
                );
            }
            ensure!(
                matches!(
                    (rule.protocol, rule.port),
                    (Protocol::Tcp | Protocol::Udp, Some(1..)) | (Protocol::Any, None)
                ),
                "{}: tcp/udp require a nonzero port and any requires no port",
                rule.id
            );
        }
        Ok(())
    }

    pub fn node(&self, id: &str) -> Result<&Node> {
        self.nodes
            .iter()
            .find(|n| n.id == id)
            .context("node absent from signed network")
    }

    /// Evaluate a new flow against a validated network. Drop stale or substituted
    /// memberships even when the matching rule uses a wildcard.
    pub fn decide(&self, src: &Node, dst: &Node, protocol: &str, port: u16) -> Option<&str> {
        let transport = match protocol {
            "tcp" => Protocol::Tcp,
            "udp" => Protocol::Udp,
            _ => return None,
        };
        if port == 0 || src.id == dst.id || !self.nodes.contains(src) || !self.nodes.contains(dst) {
            return None;
        }
        let rule = self.policy.rules.iter().find(|r| {
            let service = match r.protocol {
                Protocol::Any => r.port.is_none(),
                p => p == transport && r.port == Some(port),
            };
            service && matches_node(&r.src, src) && matches_node(&r.dst, dst)
        })?;
        (rule.action == Action::Allow).then_some(rule.id.as_str())
    }
}

fn matches_node(selector: &str, node: &Node) -> bool {
    selector == "*"
        || selector
            .strip_prefix("group:")
            .is_some_and(|g| node.groups.iter().any(|s| s == g))
}

#[cfg(test)]
mod tests;
