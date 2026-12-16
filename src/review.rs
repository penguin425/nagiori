//! A valid signature alone cannot widen an enrolled v3 node's ACL.
//! Compare effective permissions against the last locally authorized network.
//! The high-water mark can be newer than that baseline after a refusal.
use crate::store::{Accepted, Role, Store};
use anyhow::{ensure, Context, Result};
use nagiori_policy::{access_changes, AccessChange, Network};
use serde::Serialize;
use sha2::{Digest, Sha256};

#[derive(Serialize)]
pub struct Report {
    pub digest: String,
    pub changes: Vec<AccessChange>,
    pub approval_required: bool,
    pub initial: bool,
    pub node: Option<String>,
    pub generation: Option<u64>,
    pub rekey_seconds: Option<u64>,
    pub relay: Option<std::net::SocketAddrV4>,
    pub identities: Vec<Identity>,
}

#[derive(Serialize)]
pub struct Identity {
    id: String,
    ip: std::net::Ipv4Addr,
    endpoint: Option<std::net::SocketAddrV4>,
    fingerprint: String,
}

fn report(
    old: Option<&Network>,
    net: &Network,
    local: Option<&str>,
    accepted: Option<&Accepted>,
) -> Result<Report> {
    let empty;
    let baseline = if let Some(n) = old {
        n
    } else {
        empty = {
            let mut n = net.clone();
            n.policy.rules.clear();
            n
        };
        &empty
    };
    let mut changes = access_changes(baseline, net)?;
    if let Some(id) = local {
        changes.retain(|c| c.src == id || c.dst == id);
    }
    let initial = old.is_none();
    let approval_required = local.is_some() && !initial && changes.iter().any(|c| c.granted);
    let digest = hex::encode(Sha256::digest(serde_json::to_vec(&(
        "mesh-vpn/v3/local-access-review",
        local,
        old,
        net,
        accepted.map(|a| &a.mark.manifest_hash),
    ))?));
    let identities = net
        .nodes
        .iter()
        .map(|n| {
            Ok(Identity {
                id: n.id.clone(),
                ip: n.ip,
                endpoint: n.endpoint,
                fingerprint: hex::encode(Sha256::digest(serde_json::to_vec(&(
                    &n.public_key,
                    &n.auth_key,
                    &n.kem_key,
                ))?)),
            })
        })
        .collect::<Result<_>>()?;
    let config = accepted
        .map(|a| crate::auto::Config::parse(&a.snapshot.manifest.payload))
        .transpose()?;
    Ok(Report {
        digest,
        changes,
        initial,
        approval_required,
        identities,
        node: local.map(str::to_owned),
        generation: accepted.map(|a| a.mark.generation),
        rekey_seconds: config.as_ref().map(|c| c.rekey_seconds),
        relay: config.and_then(|c| c.relay),
    })
}

impl Store {
    pub fn preview_config(&self, net: &Network) -> Result<Report> {
        ensure!(self.data.role == Role::Owner, "expected owner state");
        let old = self
            .data
            .issued
            .as_ref()
            .map(crate::pq::stored_network)
            .transpose()?;
        report(old.as_ref(), net, None, None)
    }
    pub fn preview_node(&self, a: &Accepted, net: &Network) -> Result<Report> {
        ensure!(
            self.data.auto() && self.data.role == Role::Node,
            "expected auto node state"
        );
        report(
            self.data.guard.as_ref(),
            net,
            Some(self.local(net)?),
            Some(a),
        )
    }
    pub fn check_guard(&self, a: &Accepted, net: &Network) -> Result<()> {
        if self.data.auto() && self.data.guard.as_ref() != Some(net) {
            ensure!(
                self.data.guard.is_some() || self.data.accepted.is_none(),
                "local access baseline is missing"
            );
            let r = self.preview_node(a, net)?;
            ensure!(!r.approval_required, "new access requires local review and approval; run nagiori review with the signed snapshot");
        }
        Ok(())
    }
    pub fn admit(&mut self, a: Accepted, net: &Network, digest: Option<&str>) -> Result<()> {
        if let Some(expected) = digest {
            let r = self.preview_node(&a, net)?;
            ensure!(expected == r.digest, "review digest mismatch");
            ensure!(r.approval_required, "no new permissions require approval");
            self.data.guard = Some(net.clone());
        } else if self.data.auto() {
            if let Err(reason) = self.check_guard(&a, net) {
                // Even a revoked node must not return to an older generation.
                // Treat local removal as loss of all prior grants.
                if self.local(net).is_err() {
                    let mut empty = net.clone();
                    empty.policy.rules.clear();
                    self.data.guard = Some(empty);
                }
                self.commit(a, net).context("persist denied generation")?;
                return Err(reason);
            }
            self.data.guard = Some(net.clone());
        }
        self.commit(a, net)
    }
}
