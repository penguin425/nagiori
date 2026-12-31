//! v3 auto: the signed configuration fixes both long-lived node keys and the
//! maximum rekey interval. Per-peer TLS keys are generated online, never stored.
use crate::{pq::PQ_SECRET, store::Store};
use anyhow::{ensure, Context, Result};
use nagiori_policy::{Network, Node};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::net::SocketAddrV4;
use zeroize::Zeroizing;
mod direct;
pub(crate) use direct::Direct;
mod rotate;
mod tls;
pub use rotate::Rotator;
pub use tls::check_available;

const SUITE: &str = "mesh-vpn/v3/tls13-secp384r1mlkem1024-ed25519-mldsa87";

// Version the signed payload independently of the v3 cryptographic envelope.
// Earlier nodes reject these additional fields via deny_unknown_fields.
const PATH_PAYLOAD_VERSION: u8 = 4;
const PEER_RELAY_VERSION: u8 = 5;
pub const PEER_RELAY_RATE: std::ops::RangeInclusive<i64> = 8192..=16_777_216;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerRelay {
    pub node: String,
    pub bytes_per_second: u32,
}

impl PeerRelay {
    pub fn check(&self, net: &Network, policy: Option<PathPolicy>) -> Result<()> {
        ensure!(
            matches!(
                policy,
                Some(PathPolicy::RelayAllowed | PathPolicy::Adaptive)
            ),
            "peer relay requires --path-policy relay-allowed or adaptive"
        );
        ensure!(
            (3..=16).contains(&net.nodes.len()),
            "peer relay requires 3..=16 nodes"
        );
        net.node(&self.node)
            .context("peer relay must be a member of this network")?;
        ensure!(
            PEER_RELAY_RATE.contains(&i64::from(self.bytes_per_second)),
            "invalid peer relay bandwidth limit"
        );
        Ok(())
    }
}

// Keep the public identity fingerprint identical across review, the console
// and the local path checkpoint, including when the network ACL is unchanged.
pub fn identity_fingerprint(node: &Node) -> String {
    let keys = serde_json::json!([node.public_key, node.auth_key, node.kem_key]);
    hex::encode(Sha256::digest(keys.to_string()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PathPolicy {
    DirectOnly,
    RelayAllowed,
    RelayOnly,
    Adaptive,
}

impl PathPolicy {
    pub fn check_relay(self, relay: Option<SocketAddrV4>) -> Result<()> {
        match self {
            Self::DirectOnly => ensure!(
                relay.is_none(),
                "direct-only forbids a relay, including for key exchange"
            ),
            _ => ensure!(relay.is_some(), "this path policy requires --relay"),
        }
        Ok(())
    }

    // Local settings may only restrict a signed policy. The CLI rejects
    // relay options on networks without a signed relay before activation.
    pub fn effective(self, relay_only: bool, compare_only: bool) -> Self {
        match self {
            Self::DirectOnly => Self::DirectOnly,
            _ if relay_only => Self::RelayOnly,
            Self::Adaptive if compare_only => Self::RelayAllowed,
            policy => policy,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathGuard {
    pub policy: PathPolicy,
    pub relay: Option<SocketAddrV4>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_relay: Option<PeerRelay>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_relay_fingerprint: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    suite: String,
    pub network: Network,
    pub rekey_seconds: u64,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub relay: Option<SocketAddrV4>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub payload_version: Option<u8>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub path_policy: Option<PathPolicy>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub peer_relay: Option<PeerRelay>,
}

// Missing fields mean legacy format. Explicit null must never select a default.
fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}
impl Config {
    pub fn path_guard(&self) -> PathGuard {
        let legacy = if self.relay.is_some() {
            PathPolicy::RelayAllowed
        } else {
            PathPolicy::DirectOnly
        };
        PathGuard {
            policy: self.path_policy.unwrap_or(legacy),
            relay: self.relay,
            peer_relay: self.peer_relay.clone(),
            peer_relay_fingerprint: self
                .peer_relay
                .as_ref()
                .and_then(|p| self.network.nodes.iter().find(|n| n.id == p.node))
                .map(identity_fingerprint),
        }
    }

    fn check(&self) -> Result<()> {
        ensure!(
            self.suite == SUITE && (5..=3600).contains(&self.rekey_seconds),
            "wrong suite or rekey interval outside 5..=3600"
        );
        match (self.payload_version, self.path_policy, &self.peer_relay) {
            (None, None, None) => {}
            (Some(PATH_PAYLOAD_VERSION), Some(policy), None) => policy.check_relay(self.relay)?,
            (Some(PEER_RELAY_VERSION), Some(policy), Some(peer)) => {
                policy.check_relay(self.relay)?;
                peer.check(&self.network, self.path_policy)?;
            }
            _ => anyhow::bail!("unknown or incomplete signed path policy"),
        }
        self.network.validate()?;
        if let Some(relay) = self.relay {
            crate::relay::validate(&self.network, relay)?;
        }
        ensure!(
            self.network.nodes.iter().all(|n| n.auth_key.is_some()),
            "v3 requires every node auth_key"
        );
        Ok(())
    }
    pub fn encode(
        network: &Network,
        rekey_seconds: u64,
        relay: Option<SocketAddrV4>,
        path_policy: Option<PathPolicy>,
        peer_relay: Option<PeerRelay>,
    ) -> Result<String> {
        let config = Self {
            suite: SUITE.into(),
            network: network.clone(),
            rekey_seconds,
            relay,
            payload_version: if peer_relay.is_some() {
                Some(PEER_RELAY_VERSION)
            } else {
                path_policy.map(|_| PATH_PAYLOAD_VERSION)
            },
            path_policy,
            peer_relay,
        };
        config.check()?;
        Ok(serde_json::to_string(&config)?)
    }
    pub fn parse(payload: &str) -> Result<Self> {
        let c: Self = serde_json::from_str(payload)?;
        c.check()?;
        Ok(c)
    }
}
pub fn auth_public(seed: &[u8; 64]) -> Result<String> {
    Ok(format!(
        "{}{}",
        hex::encode(nagiori_trust::public((&seed[..32]).try_into()?)),
        nagiori_trust::pq87_public((&seed[32..]).try_into()?)
    ))
}
impl Store {
    pub fn auth_seed(&self, net: &Network) -> Result<Zeroizing<[u8; 64]>> {
        ensure!(self.data.auto(), "auto node required");
        let node = net.node(self.local(net)?)?;
        let seed = self.private::<64>(PQ_SECRET)?;
        ensure!(
            &auth_public(&seed)? == node.auth_key.as_ref().context("missing v3 auth key")?,
            "v3 secret mismatch"
        );
        Ok(seed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn peer_relay_requires_an_explicit_v5_grant() {
        let mut net: Network =
            serde_json::from_str(include_str!("../crates/policy/examples/network.json")).unwrap();
        net.mtu = 1280;
        for (i, node) in net.nodes.iter_mut().enumerate() {
            node.auth_key = Some(auth_public(&[i as u8 + 1; 64]).unwrap());
        }
        let relay = Some("192.0.2.1:52200".parse().unwrap());
        let host = PeerRelay {
            node: "admin".into(),
            bytes_per_second: 8192,
        };
        let policy = Some(PathPolicy::RelayAllowed);
        let signed = Config::encode(&net, 60, relay, policy, Some(host.clone())).unwrap();
        let parsed = Config::parse(&signed).unwrap();
        assert_eq!(parsed.peer_relay.as_ref(), Some(&host));
        assert_eq!(parsed.payload_version, Some(5));
        let valid: serde_json::Value = serde_json::from_str(&signed).unwrap();
        for fields in [
            json!({"payload_version": 4}),
            json!({"payload_version": 6}),
            json!({"path_policy": "relay-only"}),
            json!({"path_policy": "direct-only"}),
            json!({"peer_relay":null}),
            json!({"peer_relay":{"node":"admin"}}),
            json!({"peer_relay":{"node":"absent","bytes_per_second":8192}}),
            json!({"peer_relay":{"node":"admin","bytes_per_second":8191}}),
            json!({"peer_relay":{"node":"admin","bytes_per_second":16777217}}),
            json!({"peer_relay":{"node":"admin","bytes_per_second":8192,"addr":"192.0.2.2"}}),
        ] {
            let mut bad = valid.clone();
            bad.as_object_mut()
                .unwrap()
                .extend(fields.as_object().unwrap().clone());
            assert!(Config::parse(&bad.to_string()).is_err(), "{fields}");
        }
        for field in ["peer_relay", "relay", "payload_version", "path_policy"] {
            let mut bad = valid.clone();
            bad.as_object_mut().unwrap().remove(field);
            assert!(Config::parse(&bad.to_string()).is_err(), "{field}");
        }
        let forged = signed.replace(
            "\"bytes_per_second\":8192",
            "\"bytes_per_second\":8192,\"bytes_per_second\":8192",
        );
        assert!(Config::parse(&forged).is_err());
        let mut two = net.clone();
        two.nodes.remove(1);
        assert!(host.check(&two, policy).is_err());
        assert!(Config::encode(
            &net,
            60,
            relay,
            Some(PathPolicy::Adaptive),
            Some(PeerRelay {
                bytes_per_second: 16_777_216,
                ..host
            })
        )
        .is_ok());
    }

    #[test]
    fn incomplete_or_null_path_fields_never_select_legacy_defaults() {
        let mut net: Network =
            serde_json::from_str(include_str!("../crates/policy/examples/network.json")).unwrap();
        for (i, node) in net.nodes.iter_mut().enumerate() {
            node.auth_key = Some(auth_public(&[i as u8 + 1; 64]).unwrap());
        }
        let legacy = Config::encode(&net, 60, None, None, None).unwrap();
        assert_eq!(
            Config::parse(&legacy).unwrap().path_guard().policy,
            PathPolicy::DirectOnly
        );
        for fields in [
            json!({"path_policy":null}),
            json!({"payload_version":null}),
            json!({"path_policy":"direct-only"}),
            json!({"payload_version":4}),
            json!({"payload_version":3,"path_policy":"direct-only"}),
            json!({"payload_version":4,"path_policy":"unknown"}),
            json!({"payload_version":4,"path_policy":"direct-only","relay":null}),
            json!({"payload_version":4,"path_policy":"relay-only"}),
        ] {
            let mut payload: serde_json::Value = serde_json::from_str(&legacy).unwrap();
            payload
                .as_object_mut()
                .unwrap()
                .extend(fields.as_object().unwrap().clone());
            assert!(Config::parse(&payload.to_string()).is_err(), "{fields}");
        }
    }
}
