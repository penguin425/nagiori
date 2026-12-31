//! Owner-authorized configurations and short-lived, independently signed leases.
//!
//! Times are Unix seconds. Validity intervals include the start and exclude the
//! end. Callers bound input size before decoding, validate the opaque payload,
//! supply a trusted clock, enforce a suspend-aware deadline, and durably commit
//! the returned high-water mark with the accepted snapshot before use.
//!
//! The API selected by the caller fixes the accepted profile. Never retry
//! verification using the legacy API after a hybrid verification failure.
#![forbid(unsafe_code)]

mod pq;
use pq::Suite;
pub use pq::{pq87_public, pq_public, sign87, verify87};

use anyhow::{ensure, Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const LEGACY: u8 = 1;
const HYBRID: u8 = 2;
const AUTO: u8 = 3;
const MAX_PAYLOAD: usize = 1024 * 1024;
const DAY: u64 = 86_400;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub version: u8,
    pub network: String,
    pub generation: u64,
    pub issued: u64,
    pub expires: u64,
    pub renew_pub: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_string"
    )]
    pub renew_pq: Option<String>,
    pub payload: String,
    pub signature: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_string"
    )]
    pub pq_signature: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lease {
    pub version: u8,
    pub network: String,
    pub generation: u64,
    pub manifest_hash: String,
    pub issued: u64,
    pub expires: u64,
    pub signature: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_string"
    )]
    pub pq_signature: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub manifest: Manifest,
    pub lease: Lease,
}

/// Trusted local state. Never take a high-water mark from the distributor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HighWater {
    pub network: String,
    pub owner_pub: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_string"
    )]
    pub owner_pq: Option<String>,
    pub generation: u64,
    pub manifest_hash: String,
    pub issued: u64,
    pub expires: u64,
    pub verified_at: u64,
}

// Missing fields identify legacy documents. An explicit null is not missing.
fn present_string<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Option<String>, D::Error> {
    String::deserialize(de).map(Some)
}

// The wire objects are JSON, but signatures cover these exact ordered JSON
// arrays. No map ordering, untrusted algorithm selection, or signature field
// participates in the input. The payload's original string is significant.
impl Manifest {
    fn message(&self) -> Result<Vec<u8>> {
        if self.version != LEGACY {
            return Ok(serde_json::to_vec(&(
                match self.version {
                    HYBRID => "mesh-vpn/manifest/ed25519+ml-dsa-65",
                    AUTO => "mesh-vpn/manifest/ed25519+ml-dsa-87",
                    _ => anyhow::bail!("unsupported manifest profile"),
                },
                self.version,
                &self.network,
                self.generation,
                self.issued,
                self.expires,
                &self.renew_pub,
                self.renew_pq
                    .as_deref()
                    .context("missing ML-DSA renewal key")?,
                &self.payload,
            ))?);
        }
        ensure!(self.renew_pq.is_none(), "invalid manifest profile");
        Ok(serde_json::to_vec(&(
            "mesh-vpn/manifest",
            self.version,
            &self.network,
            self.generation,
            self.issued,
            self.expires,
            &self.renew_pub,
            &self.payload,
        ))?)
    }
}

impl Lease {
    fn message(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&(
            match self.version {
                LEGACY => "mesh-vpn/lease",
                HYBRID => "mesh-vpn/lease/ed25519+ml-dsa-65",
                AUTO => "mesh-vpn/lease/ed25519+ml-dsa-87",
                _ => anyhow::bail!("unsupported lease profile"),
            },
            self.version,
            &self.network,
            self.generation,
            &self.manifest_hash,
            self.issued,
            self.expires,
        ))?)
    }
}

pub fn public(secret: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(secret).verifying_key().to_bytes()
}

fn decode<const N: usize>(s: &str) -> Result<[u8; N]> {
    ensure!(
        s.len() == N * 2 && !s.bytes().any(|b| b.is_ascii_uppercase()),
        "expected fixed-length lowercase hex"
    );
    let mut bytes = [0u8; N];
    hex::decode_to_slice(s, &mut bytes).context("invalid hex")?;
    Ok(bytes)
}

fn key(bytes: &[u8; 32]) -> Result<VerifyingKey> {
    let k = VerifyingKey::from_bytes(bytes).context("invalid Ed25519 public key")?;
    ensure!(!k.is_weak(), "weak Ed25519 public key");
    Ok(k)
}

fn check_signature(pubkey: &VerifyingKey, bytes: &[u8], sig: &str) -> Result<()> {
    let signature = Signature::from_bytes(&decode(sig)?);
    pubkey
        .verify_strict(bytes, &signature)
        .context("invalid Ed25519 signature")
}

// The locally pinned owner key set, never the untrusted document, selects
// which signature checks are mandatory.
#[derive(Clone, Copy)]
struct Pin<'a> {
    suite: Suite,
    key: &'a str,
}

#[derive(Clone, Copy)]
struct HybridKeys<'a> {
    suite: Suite,
    other_public: &'a str,
    seed: &'a [u8; 32],
}

impl HybridKeys<'_> {
    fn check_independent(self, ed_seed: &[u8; 32], other_ed: &[u8; 32]) -> Result<()> {
        // Reject accidental seed reuse across algorithms or roles.
        // Compare only public values.
        let pq_seed_ed = public(self.seed);
        ensure!(
            public(ed_seed) != pq_seed_ed
                && other_ed != &pq_seed_ed
                && self.suite.signer(ed_seed).public() != self.other_public,
            "owner and renewal keys require independent seeds"
        );
        Ok(())
    }
}

fn profile(pin: Option<Pin<'_>>) -> u8 {
    pin.map_or(LEGACY, |p| p.suite.version())
}

fn check_signatures(
    ed: &VerifyingKey,
    pq: Option<Pin<'_>>,
    message: &[u8],
    signature: &str,
    pq_signature: Option<&str>,
) -> Result<()> {
    check_signature(ed, message, signature)?;
    match (pq, pq_signature) {
        (None, None) => Ok(()),
        (Some(pin), Some(sig)) => pin.suite.verify(pin.key, message, sig),
        _ => anyhow::bail!("missing or unexpected ML-DSA signature"),
    }
}

fn check_manifest_fields(
    m: &Manifest,
    owner_pub: &[u8; 32],
    owner_pq: Option<Pin<'_>>,
    now: u64,
) -> Result<VerifyingKey> {
    ensure!(m.version == profile(owner_pq), "manifest profile mismatch");
    match (owner_pq, m.renew_pq.as_deref()) {
        (None, None) => (),
        (Some(owner), Some(renewal)) => {
            owner.suite.check_key(owner.key)?;
            owner.suite.check_key(renewal)?;
            ensure!(
                owner.key != renewal,
                "ML-DSA owner and renewal keys must differ"
            );
        }
        _ => anyhow::bail!("missing or unexpected ML-DSA renewal key"),
    }
    ensure!(
        (1..=255).contains(&m.network.len())
            && m.network.trim() == m.network
            && !m.network.chars().any(char::is_control),
        "invalid network ID"
    );
    ensure!(m.generation > 0, "generation must start at one or higher");
    ensure!(
        (1..=MAX_PAYLOAD).contains(&m.payload.len()),
        "invalid payload size"
    );
    ensure!(
        m.issued <= now && now < m.expires,
        "manifest outside validity period"
    );
    ensure!(m.expires - m.issued <= 30 * DAY, "manifest exceeds 30 days");
    let renew_pub = decode::<32>(&m.renew_pub)?;
    ensure!(
        &renew_pub != owner_pub,
        "owner and renewal keys must differ"
    );
    key(&renew_pub)
}

/// Sign an already validated configuration using the offline owner's seed.
pub fn sign(
    payload: String,
    network: &str,
    generation: u64,
    now: u64,
    ttl: u64,
    renew_pub: &[u8; 32],
    owner: &[u8; 32],
) -> Result<Manifest> {
    sign_inner(
        payload, network, generation, now, ttl, renew_pub, owner, None,
    )
}

/// Authorize both renewal keys using both independent offline owner keys.
#[allow(clippy::too_many_arguments)]
pub fn sign_pq(
    payload: String,
    network: &str,
    generation: u64,
    now: u64,
    ttl: u64,
    renew_pub: &[u8; 32],
    owner: &[u8; 32],
    renew_pq: &str,
    owner_pq_seed: &[u8; 32],
) -> Result<Manifest> {
    sign_inner(
        payload,
        network,
        generation,
        now,
        ttl,
        renew_pub,
        owner,
        Some(HybridKeys {
            suite: Suite::Dsa65,
            other_public: renew_pq,
            seed: owner_pq_seed,
        }),
    )
}

/// Create a v3 manifest with Ed25519 and ML-DSA-87 signatures.
#[allow(clippy::too_many_arguments)]
pub fn sign_auto(
    payload: String,
    network: &str,
    generation: u64,
    now: u64,
    ttl: u64,
    renew_pub: &[u8; 32],
    owner: &[u8; 32],
    renew_pq: &str,
    owner_pq_seed: &[u8; 32],
) -> Result<Manifest> {
    sign_inner(
        payload,
        network,
        generation,
        now,
        ttl,
        renew_pub,
        owner,
        Some(HybridKeys {
            suite: Suite::Dsa87,
            other_public: renew_pq,
            seed: owner_pq_seed,
        }),
    )
}

#[allow(clippy::too_many_arguments)]
fn sign_inner(
    payload: String,
    network: &str,
    generation: u64,
    now: u64,
    ttl: u64,
    renew_pub: &[u8; 32],
    owner: &[u8; 32],
    hybrid: Option<HybridKeys<'_>>,
) -> Result<Manifest> {
    if let Some(keys) = hybrid {
        keys.check_independent(owner, renew_pub)?;
    }
    let owner = SigningKey::from_bytes(owner);
    let pq_signer = hybrid.map(|keys| keys.suite.signer(keys.seed));
    let owner_key = pq_signer.as_ref().map(pq::Key::public);
    let owner_pq = hybrid.zip(owner_key.as_deref()).map(|(keys, key)| Pin {
        suite: keys.suite,
        key,
    });
    let mut m = Manifest {
        version: profile(owner_pq),
        network: network.into(),
        generation,
        issued: now,
        expires: now.checked_add(ttl).context("manifest expiry overflow")?,
        renew_pub: hex::encode(renew_pub),
        renew_pq: hybrid.map(|keys| keys.other_public.to_owned()),
        payload,
        signature: String::new(),
        pq_signature: None,
    };
    check_manifest_fields(&m, owner.verifying_key().as_bytes(), owner_pq, now)?;
    let message = m.message()?;
    m.signature = hex::encode(owner.sign(&message).to_bytes());
    m.pq_signature = pq_signer.as_ref().map(|sk| sk.sign(&message)).transpose()?;
    Ok(m)
}

/// Only the owner-authorized renewal key and digest of the verified message
/// may be used to check or issue a lease.
fn authenticate(
    m: &Manifest,
    network: &str,
    owner_pub: &[u8; 32],
    now: u64,
    owner_pq: Option<Pin<'_>>,
) -> Result<(VerifyingKey, String)> {
    ensure!(m.network == network, "manifest for another network");
    let renewal_key = check_manifest_fields(m, owner_pub, owner_pq, now)?;
    let message = m.message()?;
    check_signatures(
        &key(owner_pub)?,
        owner_pq,
        &message,
        &m.signature,
        m.pq_signature.as_deref(),
    )
    .context("manifest rejected")?;
    Ok((renewal_key, hex::encode(Sha256::digest(&message))))
}

/// Authenticate the current v3 manifest before deriving an enrollment
/// binding. This does not verify or issue a lease.
pub fn verified_auto_hash(
    m: &Manifest,
    network: &str,
    owner_pub: &[u8; 32],
    now: u64,
    owner_pq: &str,
) -> Result<String> {
    let (_, digest) = authenticate(
        m,
        network,
        owner_pub,
        now,
        Some(Pin {
            suite: Suite::Dsa87,
            key: owner_pq,
        }),
    )?;
    Ok(digest)
}

/// Issue at most one day of validity, clipped to the remaining delegation.
/// The issuer must independently restrict issuance to its latest generation.
/// Never release a lease until verification and durable state update succeed.
pub fn renew(
    m: &Manifest,
    network: &str,
    owner_pub: &[u8; 32],
    renew_key: &[u8; 32],
    now: u64,
    ttl: u64,
) -> Result<Lease> {
    renew_inner(m, network, owner_pub, renew_key, now, ttl, None)
}

/// Authenticate the configured hybrid owner, then issue a dual-signed lease.
#[allow(clippy::too_many_arguments)]
pub fn renew_pq(
    m: &Manifest,
    network: &str,
    owner_pub: &[u8; 32],
    renew_key: &[u8; 32],
    now: u64,
    ttl: u64,
    owner_pq: &str,
    renew_pq_seed: &[u8; 32],
) -> Result<Lease> {
    renew_inner(
        m,
        network,
        owner_pub,
        renew_key,
        now,
        ttl,
        Some(HybridKeys {
            suite: Suite::Dsa65,
            other_public: owner_pq,
            seed: renew_pq_seed,
        }),
    )
}

/// Renew a v3 manifest using both authorized v3 keys.
#[allow(clippy::too_many_arguments)]
pub fn renew_auto(
    m: &Manifest,
    network: &str,
    owner_pub: &[u8; 32],
    renew_key: &[u8; 32],
    now: u64,
    ttl: u64,
    owner_pq: &str,
    renew_pq_seed: &[u8; 32],
) -> Result<Lease> {
    renew_inner(
        m,
        network,
        owner_pub,
        renew_key,
        now,
        ttl,
        Some(HybridKeys {
            suite: Suite::Dsa87,
            other_public: owner_pq,
            seed: renew_pq_seed,
        }),
    )
}

fn renew_inner(
    m: &Manifest,
    network: &str,
    owner_pub: &[u8; 32],
    renew_key: &[u8; 32],
    now: u64,
    ttl: u64,
    hybrid: Option<HybridKeys<'_>>,
) -> Result<Lease> {
    ensure!((1..=DAY).contains(&ttl), "lease TTL must be 1..=86400");
    let pin = hybrid.map(|keys| Pin {
        suite: keys.suite,
        key: keys.other_public,
    });
    let (authorized, manifest_hash) = authenticate(m, network, owner_pub, now, pin)?;
    if let Some(keys) = hybrid {
        keys.check_independent(renew_key, owner_pub)?;
    }
    let signer = SigningKey::from_bytes(renew_key);
    ensure!(
        signer.verifying_key() == authorized,
        "unauthorized renewal key"
    );
    let pq_signer = hybrid.map(|keys| keys.suite.signer(keys.seed));
    if let Some(sk) = &pq_signer {
        ensure!(
            m.renew_pq.as_ref() == Some(&sk.public()),
            "unauthorized ML-DSA renewal key"
        );
    }
    let mut l = Lease {
        version: m.version,
        network: m.network.clone(),
        generation: m.generation,
        manifest_hash,
        issued: now,
        expires: now + ttl.min(m.expires - now),
        signature: String::new(),
        pq_signature: None,
    };
    let message = l.message()?;
    l.signature = hex::encode(signer.sign(&message).to_bytes());
    l.pq_signature = pq_signer.as_ref().map(|sk| sk.sign(&message)).transpose()?;
    Ok(l)
}

/// Verify both signatures, authority, document binding, time and freshness.
/// Use None only for a deliberately initialized, trusted first enrollment.
pub fn verify(
    s: &Snapshot,
    network: &str,
    owner_pub: &[u8; 32],
    now: u64,
    prior: Option<&HighWater>,
) -> Result<HighWater> {
    verify_inner(s, network, owner_pub, now, prior, None)
}

/// Require both trusted owner signatures and both delegated lease signatures.
/// Pin owner_pq independently of the distributor. Profile changes require
/// explicit re-enrollment and cannot reuse an old high-water mark.
pub fn verify_pq(
    s: &Snapshot,
    network: &str,
    owner_pub: &[u8; 32],
    now: u64,
    prior: Option<&HighWater>,
    owner_pq: &str,
) -> Result<HighWater> {
    verify_inner(
        s,
        network,
        owner_pub,
        now,
        prior,
        Some(Pin {
            suite: Suite::Dsa65,
            key: owner_pq,
        }),
    )
}

/// Require v3 with a locally pinned Ed25519 and ML-DSA-87 owner key pair.
/// This entry point never negotiates a profile from the supplied snapshot.
pub fn verify_auto(
    s: &Snapshot,
    network: &str,
    owner_pub: &[u8; 32],
    now: u64,
    prior: Option<&HighWater>,
    owner_pq: &str,
) -> Result<HighWater> {
    verify_inner(
        s,
        network,
        owner_pub,
        now,
        prior,
        Some(Pin {
            suite: Suite::Dsa87,
            key: owner_pq,
        }),
    )
}

fn verify_inner(
    s: &Snapshot,
    network: &str,
    owner_pub: &[u8; 32],
    now: u64,
    prior: Option<&HighWater>,
    owner_pq: Option<Pin<'_>>,
) -> Result<HighWater> {
    let m = &s.manifest;
    let l = &s.lease;
    let (authorized, manifest_hash) = authenticate(m, network, owner_pub, now, owner_pq)?;
    ensure!(l.version == m.version, "lease profile mismatch");
    ensure!(l.network == network, "lease for another network");
    ensure!(l.generation == m.generation, "lease generation mismatch");
    ensure!(
        l.manifest_hash == manifest_hash,
        "lease manifest digest mismatch"
    );
    ensure!(
        m.issued <= l.issued && l.issued <= now && now < l.expires && l.expires <= m.expires,
        "lease outside validity period"
    );
    ensure!(l.expires - l.issued <= DAY, "lease exceeds one day");
    let renewal_pin = owner_pq
        .map(|pin| {
            let key = m.renew_pq.as_deref().context("missing renewal key")?;
            Ok::<_, anyhow::Error>(Pin {
                suite: pin.suite,
                key,
            })
        })
        .transpose()?;
    check_signatures(
        &authorized,
        renewal_pin,
        &l.message()?,
        &l.signature,
        l.pq_signature.as_deref(),
    )
    .context("lease rejected")?;

    let owner_pub = hex::encode(owner_pub);
    let owner_pq = owner_pq.map(|pin| pin.key);
    if let Some(p) = prior {
        ensure!(
            p.network == network && p.owner_pub == owner_pub && p.owner_pq.as_deref() == owner_pq,
            "trust anchor mismatch"
        );
        ensure!(p.verified_at <= now, "clock rollback");
        ensure!(m.generation >= p.generation, "generation rollback");
        if m.generation == p.generation {
            ensure!(manifest_hash == p.manifest_hash, "conflicting manifest");
            ensure!(l.issued >= p.issued, "lease rollback");
            ensure!(
                l.issued != p.issued || l.expires == p.expires,
                "conflicting lease"
            );
        }
    }
    Ok(HighWater {
        network: m.network.clone(),
        owner_pub,
        owner_pq: owner_pq.map(str::to_owned),
        generation: m.generation,
        manifest_hash,
        issued: l.issued,
        expires: l.expires,
        verified_at: now,
    })
}

#[cfg(test)]
mod tests;
