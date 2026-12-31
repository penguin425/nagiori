//! A valid signature alone cannot widen a node's approved ACL or path policy.
//! Compare effective permissions against the last locally authorized network.
//! The high-water mark can be newer than that baseline after a refusal.
use crate::{
    auto::{identity_fingerprint, Config, PathGuard, PathPolicy, PeerRelay},
    store::{Accepted, Record, Role, Store},
};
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
    pub payload_version: Option<u8>,
    pub path_policy: Option<PathPolicy>,
    pub peer_relay: Option<PeerRelay>,
    pub previous_path: Option<PathGuard>,
    pub path_approval_required: bool,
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

impl PathGuard {
    const NO_RELAY: Self = Self {
        policy: PathPolicy::DirectOnly,
        relay: None,
        peer_relay: None,
        peer_relay_fingerprint: None,
    };

    fn expands(&self, previous: &Self) -> bool {
        let adds_relay = self.relay.is_some() && self.relay != previous.relay;
        let enables_direct =
            previous.policy == PathPolicy::RelayOnly && self.policy != PathPolicy::RelayOnly;
        let enables_adaptive =
            self.policy == PathPolicy::Adaptive && previous.policy != PathPolicy::Adaptive;
        let expands_peer_relay = self.peer_relay.as_ref().is_some_and(|peer| {
            previous.peer_relay.as_ref().is_none_or(|old| {
                old.node != peer.node
                    || old.bytes_per_second < peer.bytes_per_second
                    || self.peer_relay_fingerprint != previous.peer_relay_fingerprint
            })
        });
        adds_relay || enables_direct || enables_adaptive || expands_peer_relay
    }
}

impl Record {
    // Legacy-only enrollments retain the existing v3 behavior. Once a
    // versioned policy reaches this node the baseline survives downgrades.
    fn tracks_paths(&self, cfg: &Config) -> bool {
        self.path_guard.is_some() || cfg.payload_version.is_some()
    }

    pub(crate) fn path_approved(&self, cfg: &Config) -> bool {
        if self.tracks_paths(cfg) {
            return self.path_guard == Some(cfg.path_guard());
        }
        // A missing marker is legitimate only on a legacy checkpoint.
        self.previous_path(cfg).is_ok()
    }

    fn previous_path(&self, cfg: &Config) -> Result<Option<PathGuard>> {
        if self.path_guard.is_some() {
            return Ok(self.path_guard.clone());
        }
        let Some(old) = &self.accepted else {
            return Ok(None);
        };
        let prior = Config::parse(&old.snapshot.manifest.payload)?;
        ensure!(
            prior.payload_version.is_none(),
            "local path baseline is missing"
        );
        if cfg.payload_version.is_none() {
            return Ok(None);
        }
        // A refused v3 ACL expansion may have checkpointed a relay that
        // was never in use. Do not silently migrate that relay as approved.
        Ok(Some(if self.guard.as_ref() == Some(&prior.network) {
            prior.path_guard()
        } else {
            PathGuard::NO_RELAY
        }))
    }
}

fn report(
    old: Option<&Network>,
    net: &Network,
    local: Option<&str>,
    accepted: Option<&Accepted>,
    config: Option<&Config>,
    previous_path: Option<PathGuard>,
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
    let path_approval_required = config
        .zip(previous_path.as_ref())
        .is_some_and(|(cfg, old)| cfg.path_guard().expands(old));
    let approval_required = local.is_some()
        && !initial
        && (path_approval_required || changes.iter().any(|c| c.granted));
    // Bind the authorization to both baselines and the whole signed
    // manifest, even when only the route changed. Preserve legacy digests.
    let manifest = accepted.map(|a| &a.mark.manifest_hash);
    let transcript = if let Some(previous) = &previous_path {
        let domain =
            if previous.peer_relay.is_some() || config.is_some_and(|c| c.peer_relay.is_some()) {
                "nagiori/v5/local-access-review"
            } else {
                "nagiori/v4/local-access-review"
            };
        serde_json::to_vec(&(domain, local, old, previous, net, manifest))?
    } else {
        serde_json::to_vec(&("mesh-vpn/v3/local-access-review", local, old, net, manifest))?
    };
    let digest = hex::encode(Sha256::digest(transcript));
    let identities = net
        .nodes
        .iter()
        .map(|n| Identity {
            id: n.id.clone(),
            ip: n.ip,
            endpoint: n.endpoint,
            fingerprint: identity_fingerprint(n),
        })
        .collect();
    Ok(Report {
        digest,
        changes,
        initial,
        approval_required,
        identities,
        node: local.map(str::to_owned),
        generation: accepted.map(|a| a.mark.generation),
        rekey_seconds: config.map(|c| c.rekey_seconds),
        payload_version: config.and_then(|c| c.payload_version),
        path_policy: config.and_then(|c| c.path_policy),
        peer_relay: config.and_then(|c| c.peer_relay.clone()),
        previous_path,
        path_approval_required,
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
        report(old.as_ref(), net, None, None, None, None)
    }
    pub fn preview_node(&self, a: &Accepted, net: &Network) -> Result<Report> {
        ensure!(
            self.data.auto() && self.data.role == Role::Node,
            "expected auto node state"
        );
        let cfg = Config::parse(&a.snapshot.manifest.payload)?;
        self.node_report(a, net, &cfg)
    }

    fn node_report(&self, a: &Accepted, net: &Network, cfg: &Config) -> Result<Report> {
        ensure!(
            self.data.guard.is_some() || self.data.accepted.is_none(),
            "local access baseline is missing"
        );
        let mut result = report(
            self.data.guard.as_ref(),
            net,
            Some(self.local(net)?),
            Some(a),
            Some(cfg),
            self.data.previous_path(cfg)?,
        )?;
        if let Some(join) = self.data.enrollment.as_ref().filter(|_| result.initial) {
            ensure!(
                join.verified
                    .as_ref()
                    .is_some_and(|m| m.generation == a.mark.generation
                        && m.manifest_hash == a.mark.manifest_hash),
                "fetch the approved snapshot with join-status first"
            );
            result.approval_required = true;
        }
        Ok(result)
    }

    pub fn check_guard(&self, a: &Accepted, net: &Network) -> Result<()> {
        if self.data.auto() {
            let cfg = Config::parse(&a.snapshot.manifest.payload)?;
            self.check_access(a, net, &cfg)?;
        }
        Ok(())
    }

    fn check_access(&self, a: &Accepted, net: &Network, cfg: &Config) -> Result<()> {
        if self.data.guard.as_ref() != Some(net) || !self.data.path_approved(cfg) {
            let r = self.node_report(a, net, cfg)?;
            ensure!(!r.approval_required, "new access requires local review and approval; run nagiori review with the signed snapshot");
        }
        Ok(())
    }

    pub fn admit(&mut self, a: Accepted, net: &Network, digest: Option<&str>) -> Result<()> {
        if !self.data.auto() {
            ensure!(digest.is_none(), "expected auto node state");
            return self.commit(a, net);
        }
        ensure!(self.data.role == Role::Node, "expected auto node state");
        let cfg = Config::parse(&a.snapshot.manifest.payload)?;
        if let Some(expected) = digest {
            let r = self.node_report(&a, net, &cfg)?;
            ensure!(expected == r.digest, "review digest mismatch");
            ensure!(r.approval_required, "no new permissions require approval");
        } else if let Err(reason) = self.check_access(&a, net, &cfg) {
            // An applicant has no approved baseline yet. Do not turn
            // a failed initial accept into a normal enrolled checkpoint.
            if self.data.enrollment.is_some() && self.data.accepted.is_none() {
                return Err(reason);
            }
            // Freeze the old relay decision before overwriting a legacy
            // checkpoint. Retrying the same signed generation is not consent.
            let previous = self.data.previous_path(&cfg)?;
            if self.data.tracks_paths(&cfg) {
                // A first snapshot that excludes this node grants no relay.
                self.data.path_guard = Some(previous.unwrap_or(PathGuard::NO_RELAY));
            }
            if self.local(net).is_err() {
                let mut empty = net.clone();
                empty.policy.rules.clear();
                self.data.guard = Some(empty);
            }
            self.commit(a, net).context("persist denied generation")?;
            return Err(reason);
        }
        self.data.guard = Some(net.clone());
        if self.data.tracks_paths(&cfg) {
            self.data.path_guard = Some(cfg.path_guard());
        }
        self.commit(a, net)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_approval_tracks_capabilities_and_the_exact_relay() -> Result<()> {
        use PathPolicy::{Adaptive, RelayAllowed, RelayOnly};
        let relay = Some("192.0.2.1:52200".parse()?);
        let direct = PathGuard::NO_RELAY;
        let allowed = PathGuard {
            policy: RelayAllowed,
            relay,
            ..PathGuard::NO_RELAY
        };
        let private = PathGuard {
            policy: RelayOnly,
            relay,
            ..PathGuard::NO_RELAY
        };
        let adaptive = PathGuard {
            policy: Adaptive,
            relay,
            ..PathGuard::NO_RELAY
        };
        for next in [&allowed, &private, &adaptive] {
            assert!(next.expands(&direct));
            assert!(!next.expands(next));
            let moved = PathGuard {
                relay: Some("192.0.2.1:52201".parse()?),
                ..next.clone()
            };
            assert!(moved.expands(next));
        }
        assert!(direct.expands(&private));
        assert!(allowed.expands(&private));
        assert!(adaptive.expands(&allowed));
        assert!(!private.expands(&allowed));
        assert!(!allowed.expands(&adaptive));
        assert!(!direct.expands(&allowed));
        Ok(())
    }
}
