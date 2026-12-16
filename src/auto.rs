//! v3 auto: the signed configuration fixes both long-lived node keys and the
//! maximum rekey interval. Per-peer TLS keys are generated online, never stored.
use crate::{pq::PQ_SECRET, store::Store};
use anyhow::{ensure, Context, Result};
use nagiori_policy::Network;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;
mod rotate;
mod tls;
pub use rotate::Rotator;
pub use tls::check_available;

const SUITE: &str = "mesh-vpn/v3/tls13-secp384r1mlkem1024-ed25519-mldsa87";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    suite: String,
    pub network: Network,
    pub rekey_seconds: u64,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "read_relay"
    )]
    pub relay: Option<std::net::SocketAddrV4>,
}

fn read_relay<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<std::net::SocketAddrV4>, D::Error> {
    std::net::SocketAddrV4::deserialize(d).map(Some)
}
impl Config {
    fn check(&self) -> Result<()> {
        ensure!(
            self.suite == SUITE && (5..=3600).contains(&self.rekey_seconds),
            "wrong suite or rekey interval outside 5..=3600"
        );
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
        relay: Option<std::net::SocketAddrV4>,
    ) -> Result<String> {
        let config = Self {
            suite: SUITE.into(),
            network: network.clone(),
            rekey_seconds,
            relay,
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
