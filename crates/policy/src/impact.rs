//! Effective permission changes for offline review of a proposed network.
use super::{matches_node, Action, Network, Protocol, Rule};
use anyhow::{ensure, Context, Result};
use serde::Serialize;
use std::collections::BTreeMap;

// Two full 64-node, 1024-rule snapshots fit the work budget. Limit even a
// highly fragmented result before accumulating a large report in memory.
const MAX_RULE_CHECKS: usize = 2 * 64 * 64 * 1024;
const MAX_RANGES: usize = 16_384;

/// An inclusive destination-port range for one directed permission change.
#[derive(Debug, Clone, Eq, PartialEq, Serialize)]
pub struct AccessChange {
    pub src: String,
    pub dst: String,
    pub protocol: &'static str,
    pub port_start: u16,
    pub port_end: u16,
    pub granted: bool,
}

// Precompute group membership once per selector and node. The pair loop then
// performs only indexed boolean checks, independent of group count and names.
struct MatchedRule<'a> {
    rule: &'a Rule,
    src: Vec<bool>,
    dst: Vec<bool>,
}

fn compile(net: &Network) -> Vec<MatchedRule<'_>> {
    let members = |selector: &str| {
        net.nodes
            .iter()
            .map(|n| matches_node(selector, n))
            .collect()
    };
    net.policy
        .rules
        .iter()
        .map(|rule| MatchedRule {
            rule,
            src: members(&rule.src),
            dst: members(&rule.dst),
        })
        .collect()
}

// For each explicitly named port, keep the first decision in each snapshot.
// All other ports share the decision of the first matching "any", or deny.
type Ports = BTreeMap<u16, [Option<bool>; 2]>;

#[derive(Default)]
struct Pair {
    tcp: Ports,
    udp: Ports,
    fallback: [bool; 2],
}

impl Pair {
    fn evaluate(&mut self, side: usize, rules: &[MatchedRule<'_>], src: usize, dst: usize) {
        for matched in rules {
            if !matched.src[src] || !matched.dst[dst] {
                continue;
            }
            let rule = matched.rule;
            let allow = rule.action == Action::Allow;
            let ports = match rule.protocol {
                Protocol::Tcp => &mut self.tcp,
                Protocol::Udp => &mut self.udp,
                Protocol::Any => {
                    self.fallback[side] = allow;
                    break;
                }
            };
            if let Some(port) = rule.port {
                ports.entry(port).or_default()[side].get_or_insert(allow);
            }
        }
    }

    fn append(self, src: &str, dst: &str, changes: &mut Vec<AccessChange>) -> Result<()> {
        for (protocol, ports) in [("tcp", self.tcp), ("udp", self.udp)] {
            let initial = changes.len();
            let mut emit = |start: u32, end: u32, [old, new]: [bool; 2]| -> Result<()> {
                if old == new || start > end {
                    return Ok(());
                }
                if let Some(last) = changes[initial..].last_mut() {
                    if last.granted == new && u32::from(last.port_end) + 1 == start {
                        last.port_end = end as u16;
                        return Ok(());
                    }
                }
                ensure!(
                    changes.len() < MAX_RANGES,
                    "access diff exceeds {MAX_RANGES} ranges"
                );
                changes.push(AccessChange {
                    src: src.to_owned(),
                    dst: dst.to_owned(),
                    protocol,
                    port_start: start as u16,
                    port_end: end as u16,
                    granted: new,
                });
                Ok(())
            };
            // u32 allows a sentinel just beyond the last valid port, 65535.
            let mut start = 1;
            for (port, [old, new]) in ports {
                let p = u32::from(port);
                emit(start, p - 1, self.fallback)?;
                emit(
                    p,
                    p,
                    [
                        old.unwrap_or(self.fallback[0]),
                        new.unwrap_or(self.fallback[1]),
                    ],
                )?;
                start = p + 1;
            }
            emit(start, u32::from(u16::MAX), self.fallback)?;
        }
        Ok(())
    }
}

/// Validate and compare two networks, returning only changes in effective
/// TCP/UDP access. Identity replacement produces separate removal and grant
/// entries even if the displayed ID stays the same. Endpoint changes alone
/// have no impact. Exceeding a work or report limit fails the entire diff.
pub fn access_changes(old: &Network, new: &Network) -> Result<Vec<AccessChange>> {
    old.validate().context("invalid previous network")?;
    new.validate().context("invalid proposed network")?;
    if old == new {
        return Ok(Vec::new());
    }
    let work = |n: &Network| n.nodes.len().pow(2) * n.policy.rules.len();
    ensure!(
        work(old) + work(new) <= MAX_RULE_CHECKS,
        "access diff exceeds {MAX_RULE_CHECKS} rule checks"
    );

    // A missing side means every flow to or from that identity is denied.
    let mut identities = BTreeMap::new();
    for (side, net) in [old, new].into_iter().enumerate() {
        for (index, node) in net.nodes.iter().enumerate() {
            let identity = (
                &node.id,
                node.ip,
                &node.public_key,
                &node.kem_key,
                &node.auth_key,
            );
            identities.entry(identity).or_insert([None; 2])[side] = Some(index);
        }
    }
    let rules = [compile(old), compile(new)];
    let mut changes = Vec::new();
    for ((src, ..), from) in &identities {
        for ((dst, ..), to) in &identities {
            if src == dst {
                continue;
            }
            let mut pair = Pair::default();
            for side in 0..2 {
                if let (Some(s), Some(d)) = (from[side], to[side]) {
                    pair.evaluate(side, &rules[side], s, d);
                }
            }
            pair.append(src, dst, &mut changes)?;
        }
    }
    Ok(changes)
}
