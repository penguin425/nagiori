//! Offline ML-KEM provisioning. No changes to WireGuard packets or handshake.
//! Only use a batch after matching an out-of-band pin (owner) or after verifying
//! the owner + renewal signatures (node). KEM encapsulation alone is anonymous.
use crate::store::{self, decode, Record, Role, Store};
use anyhow::{anyhow, ensure, Context, Result};
use clap::ValueEnum;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ml_kem::{
    ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey},
    Decapsulate, Encapsulate, KeyExport,
};
use nagiori_policy::{Network, Node};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, path::Path};
use zeroize::Zeroizing;

type Secret = Zeroizing<[u8; 32]>;
pub type Keys = BTreeMap<String, Secret>;
pub const PQ_SECRET: &str = "pq-secret";
const LIMIT: usize = 24;
const SUITE: &str = "mesh-vpn/v2/ml-kem-768/required";

#[derive(Clone, Copy, Debug, ValueEnum, PartialEq, Eq)]
pub enum Mode {
    /// v1 compatibility (no post-quantum exchange).
    Disabled,
    /// v2 with offline ML-KEM-768 offers.
    Required,
    /// v3 with mandatory online hybrid rekeying and local ACL approval.
    Auto,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub auto: bool,
    pub owner_key: String,
    pub public_key: String,
    pub pins: BTreeMap<String, Pin>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pin {
    pub epoch: u64,
    pub digest: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pair {
    to: String,
    ciphertext: String,
    context: String,
    confirmation: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Batch {
    epoch: u64,
    from: String,
    pairs: Vec<Pair>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Payload {
    suite: String,
    network: Network,
    batches: Vec<Batch>,
}

fn digest<T: Serialize>(object: &T) -> Result<String> {
    Ok(hex::encode(Sha256::digest(serde_json::to_vec(object)?)))
}

pub fn public(seed: &[u8; 64]) -> String {
    let key = DecapsulationKey::from_seed((*seed).into());
    hex::encode(key.encapsulation_key().to_bytes())
}

fn encaps_key(node: &Node) -> Result<EncapsulationKey> {
    let mut raw = [0u8; 1184];
    hex::decode_to_slice(
        node.kem_key.as_ref().context("missing ML-KEM key")?,
        &mut raw,
    )?;
    EncapsulationKey::new(&raw.into()).map_err(|_| anyhow!("invalid ML-KEM-768 public key"))
}

fn ordered(net: &Network) -> Result<Vec<&Node>> {
    ensure!(
        (2..=LIMIT).contains(&net.nodes.len()),
        "required profile supports 2..={LIMIT} nodes"
    );
    net.validate()?;
    let mut nodes: Vec<_> = net.nodes.iter().collect();
    nodes.sort_unstable_by_key(|n| &n.id);
    for node in &nodes {
        encaps_key(node)?;
    }
    Ok(nodes)
}

// Context excludes mutable ACL rules and transport addresses. A new set of
// identities or virtual IPs requires freshly provisioned offers.
fn context(data: &Record, epoch: u64, src: &Node, dst: &Node, ct: &str) -> Result<String> {
    let profile = data.pq.as_ref().context("required profile missing")?;
    digest(&(
        SUITE,
        &data.network,
        &data.owner_pub,
        &profile.owner_key,
        epoch,
        (&src.id, src.ip, &src.public_key, &src.kem_key),
        (&dst.id, dst.ip, &dst.public_key, &dst.kem_key),
        ct,
    ))
}

fn extract(shared: &[u8], ctx: &str) -> Result<Secret> {
    let (prk, _) = Hkdf::<Sha256>::extract(Some(&decode(ctx)?), shared);
    Ok(Zeroizing::new(prk.into()))
}

fn expand(prk: &Secret, label: &[u8]) -> Result<Secret> {
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::from_prk(prk.as_ref())
        .map_err(|_| anyhow!("HKDF PRK length"))?
        .expand(label, key.as_mut())
        .map_err(|_| anyhow!("HKDF output length"))?;
    Ok(key)
}

fn confirm(prk: &Secret, ctx: &str) -> Result<Hmac<Sha256>> {
    let key = expand(prk, b"mesh-vpn/v2/offer-confirmation")?;
    let mut mac =
        Hmac::<Sha256>::new_from_slice(key.as_ref()).map_err(|_| anyhow!("MAC key length"))?;
    mac.update(&decode(ctx)?);
    Ok(mac)
}

impl Store {
    fn local_kem(&self) -> Result<DecapsulationKey> {
        let seed = self.private::<64>(PQ_SECRET)?;
        let dk = DecapsulationKey::from_seed((*seed).into());
        let profile = self
            .data
            .pq
            .as_ref()
            .context("node requires --pq required")?;
        ensure!(
            profile.public_key == hex::encode(dk.encapsulation_key().to_bytes()),
            "ML-KEM private key mismatch"
        );
        Ok(dk)
    }

    pub fn offer(&self, net: &Network, epoch: u64, out: &Path) -> Result<String> {
        ensure!(
            self.data.role == Role::Node && epoch > 0,
            "expected node and positive epoch"
        );
        ensure!(!self.data.auto(), "automatic networks do not use offers");
        let nodes = ordered(net)?;
        let local = self.local(net)?;
        let src = net.node(local)?;
        self.local_kem()?;
        self.secret(Role::Node)?;
        let mut pairs = Vec::new();
        for dst in nodes.into_iter().filter(|n| n.id.as_str() > local) {
            let (ct, shared) = encaps_key(dst)?.encapsulate();
            let shared = Zeroizing::new(shared);
            let ciphertext = hex::encode(ct);
            let ctx = context(&self.data, epoch, src, dst, &ciphertext)?;
            let prk = extract(shared.as_slice(), &ctx)?;
            let confirmation = hex::encode(confirm(&prk, &ctx)?.finalize().into_bytes());
            // Never put the shared key, PRK, or PSK in the offer or snapshot.
            self.store_pair(&ctx, &prk)?;
            pairs.push(Pair {
                to: dst.id.clone(),
                ciphertext,
                context: ctx,
                confirmation,
            });
        }
        ensure!(
            !pairs.is_empty(),
            "last node in ASCII order has no outgoing offers"
        );
        let batch = Batch {
            epoch,
            from: local.to_owned(),
            pairs,
        };
        store::publish(out, &batch)?;
        digest(&batch)
    }

    pub fn pin(&mut self, node: &str, epoch: u64, hash: &str) -> Result<()> {
        ensure!(
            self.data.role == Role::Owner && !self.data.auto(),
            "only v2 owners pin offers"
        );
        ensure!(
            epoch > 0
                && !node.is_empty()
                && node.len() <= 63
                && node.as_bytes()[0].is_ascii_alphanumeric()
                && node
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
            "invalid epoch or sender"
        );
        ensure!(hex::encode(decode(hash)?) == hash, "invalid offer digest");
        let profile = self
            .data
            .pq
            .as_mut()
            .context("owner requires --pq required")?;
        if let Some(p) = profile.pins.get(node) {
            ensure!(
                epoch > p.epoch || (epoch == p.epoch && p.digest == hash),
                "stale or conflicting offer pin"
            );
        }
        profile.pins.insert(
            node.into(),
            Pin {
                epoch,
                digest: hash.into(),
            },
        );
        self.save()
    }

    pub fn collect_offers(&self, net: &Network, dir: &Path) -> Result<String> {
        let profile = self.data.pq.as_ref().context("missing PQ anchor")?;
        ensure!(!self.data.auto(), "automatic networks do not use offers");
        let nodes = ordered(net)?;
        let mut batches = Vec::new();
        for src in nodes.iter().take(nodes.len() - 1) {
            let pin = profile
                .pins
                .get(&src.id)
                .context("missing out-of-band offer pin")?;
            let batch: Batch = store::read_json(&dir.join(format!("{}.json", src.id)))?;
            ensure!(
                batch.epoch == pin.epoch && digest(&batch)? == pin.digest,
                "offer pin mismatch"
            );
            batches.push(batch);
        }
        let p = Payload {
            suite: SUITE.into(),
            network: net.clone(),
            batches,
        };
        p.validate(
            &self.data,
            self.data.issued.as_ref().map(|m| m.payload.as_str()),
        )?;
        Ok(serde_json::to_string(&p)?)
    }

    // Called only after the two authority signatures on each document passed.
    pub fn validate_payload(&self, text: &str) -> Result<Network> {
        if self.data.auto() {
            Ok(crate::auto::Config::parse(text)?.network)
        } else if self.data.pq.is_some() {
            let p: Payload = serde_json::from_str(text)?;
            p.validate(
                &self.data,
                self.data
                    .accepted
                    .as_ref()
                    .map(|a| a.snapshot.manifest.payload.as_str()),
            )?;
            Ok(p.network)
        } else {
            let net: Network = serde_json::from_str(text)?;
            net.validate()?;
            ensure!(
                net.nodes
                    .iter()
                    .all(|n| n.kem_key.is_none() && n.auth_key.is_none()),
                "unexpected PQ keys in v1"
            );
            Ok(net)
        }
    }

    /// Only take keys from a previously verified payload. A sender must still
    /// hold its local PRK. A recipient derives it from the signed ciphertext.
    pub fn pair_keys(&self, net: &Network, text: &str) -> Result<Option<Keys>> {
        let local = self.local(net)?;
        ensure!(!self.data.auto(), "v3 requires automatic key exchange");
        if self.data.pq.is_none() {
            return Ok(None);
        }
        let p: Payload = serde_json::from_str(text)?;
        ensure!(&p.network == net, "wrong network payload");
        let dk = self.local_kem()?;
        let mut keys = Keys::new();
        for batch in &p.batches {
            for pair in &batch.pairs {
                let (remote, prk) = if batch.from == local {
                    // Never use externally supplied text as a path component.
                    let ctx = hex::encode(decode(&pair.context)?);
                    let prk = self
                        .private::<32>(&format!("pair-{ctx}"))
                        .context("missing local pair secret")?;
                    (&pair.to, prk)
                } else if pair.to == local {
                    let mut ct = [0u8; 1088];
                    hex::decode_to_slice(&pair.ciphertext, &mut ct)?;
                    let ss = Zeroizing::new(dk.decapsulate(&Ciphertext::from(ct)));
                    (&batch.from, extract(ss.as_slice(), &pair.context)?)
                } else {
                    continue;
                };
                confirm(&prk, &pair.context)?
                    .verify_slice(&decode(&pair.confirmation)?)
                    .map_err(|_| anyhow!("pair key confirmation failed"))?;
                let psk = expand(&prk, b"mesh-vpn/v2/wireguard-psk")?;
                ensure!(keys.insert(remote.clone(), psk).is_none(), "duplicate peer");
            }
        }
        ensure!(keys.len() + 1 == net.nodes.len(), "incomplete peer set");
        Ok(Some(keys))
    }
}

impl Payload {
    fn validate(&self, data: &Record, previous: Option<&str>) -> Result<()> {
        ensure!(self.suite == SUITE, "unknown PQ profile");
        let nodes = ordered(&self.network)?;
        ensure!(
            self.batches.len() == nodes.len() - 1,
            "expected one batch per sender"
        );
        let epoch = self.batches[0].epoch;
        ensure!(epoch != 0, "invalid key epoch");
        for (i, batch) in self.batches.iter().enumerate() {
            let src = nodes[i];
            let recipients = &nodes[i + 1..];
            ensure!(
                batch.from == src.id
                    && batch.epoch == epoch
                    && batch.pairs.len() == recipients.len(),
                "wrong offer sender, epoch or pair count"
            );
            for (dst, pair) in recipients.iter().zip(&batch.pairs) {
                ensure!(
                    pair.to == dst.id
                        && pair.ciphertext.len() == 2176
                        && pair
                            .ciphertext
                            .bytes()
                            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
                        && hex::encode(decode(&pair.confirmation)?) == pair.confirmation
                        && pair.context == context(data, epoch, src, dst, &pair.ciphertext)?,
                    "invalid pair binding"
                );
            }
        }
        if let Some(text) = previous {
            let old: Payload = serde_json::from_str(text)?;
            let old_epoch = old.batches.first().context("missing previous epoch")?.epoch;
            ensure!(
                epoch > old_epoch
                    || (epoch == old_epoch && digest(&self.batches)? == digest(&old.batches)?),
                "stale or conflicting PQ key epoch"
            );
        }
        Ok(())
    }
}

pub fn stored_network(m: &nagiori_trust::Manifest) -> Result<Network> {
    if m.version == 3 {
        Ok(crate::auto::Config::parse(&m.payload)?.network)
    } else if m.version == 2 {
        Ok(serde_json::from_str::<Payload>(&m.payload)?.network)
    } else {
        Ok(serde_json::from_str(&m.payload)?)
    }
}
