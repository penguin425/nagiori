//! Local profile selection fixes both the FIPS 204 parameter set and sizes.
//! The wire key length can never select an algorithm.
use anyhow::{anyhow, ensure, Context, Result};
use ml_dsa::{MlDsa65, MlDsa87, Signature, Signer, SigningKey, Verifier, VerifyingKey};

#[derive(Clone, Copy)]
pub(super) enum Suite {
    Dsa65,
    Dsa87,
}

pub(super) enum Key {
    Dsa65(SigningKey<MlDsa65>),
    Dsa87(SigningKey<MlDsa87>),
}

const PUBLIC65: usize = 1952;
const SIGNATURE65: usize = 3309;
const PUBLIC87: usize = 2592;
const SIGNATURE87: usize = 4627;

fn decode_key<const N: usize>(text: &str) -> Result<[u8; N]> {
    let bytes = super::decode(text).context("invalid ML-DSA public key encoding")?;
    ensure!(bytes != [0; N], "zero ML-DSA public key");
    Ok(bytes)
}

impl Suite {
    pub(super) fn version(self) -> u8 {
        match self {
            Self::Dsa65 => super::HYBRID,
            Self::Dsa87 => super::AUTO,
        }
    }

    pub(super) fn signer(self, seed: &[u8; 32]) -> Key {
        match self {
            Self::Dsa65 => Key::Dsa65(SigningKey::from_seed(seed.into())),
            Self::Dsa87 => Key::Dsa87(SigningKey::from_seed(seed.into())),
        }
    }

    pub(super) fn check_key(self, text: &str) -> Result<()> {
        match self {
            Self::Dsa65 => decode_key::<PUBLIC65>(text).map(drop),
            Self::Dsa87 => decode_key::<PUBLIC87>(text).map(drop),
        }
    }

    pub(super) fn verify(self, pubkey: &str, msg: &[u8], signature: &str) -> Result<()> {
        match self {
            Self::Dsa65 => {
                let raw = super::decode::<SIGNATURE65>(signature)?;
                let sig = Signature::<MlDsa65>::try_from(&raw[..])
                    .map_err(|_| anyhow!("invalid ML-DSA-65 signature encoding"))?;
                let key = VerifyingKey::decode(&decode_key::<PUBLIC65>(pubkey)?.into());
                key.verify(msg, &sig)
                    .map_err(|_| anyhow!("invalid ML-DSA-65 signature"))
            }
            Self::Dsa87 => verify87(pubkey, msg, &super::decode::<SIGNATURE87>(signature)?),
        }
    }
}

impl Key {
    pub(super) fn public(&self) -> String {
        match self {
            Self::Dsa65(key) => hex::encode(key.as_ref().encode()),
            Self::Dsa87(key) => hex::encode(key.as_ref().encode()),
        }
    }

    pub(super) fn sign(&self, msg: &[u8]) -> Result<String> {
        match self {
            Self::Dsa65(key) => key.try_sign(msg).map(|sig| hex::encode(sig.encode())),
            Self::Dsa87(key) => key.try_sign(msg).map(|sig| hex::encode(sig.encode())),
        }
        .map_err(|_| anyhow!("ML-DSA signing failed"))
    }
}

/// Encode an ML-DSA-65 verifying key as canonical lowercase hex.
pub fn pq_public(seed: &[u8; 32]) -> String {
    Suite::Dsa65.signer(seed).public()
}

/// Encode an ML-DSA-87 verifying key as 5184 lowercase hex characters.
pub fn pq87_public(seed: &[u8; 32]) -> String {
    Suite::Dsa87.signer(seed).public()
}

/// Sign the exact bytes of a domain-separated node proof with a dedicated
/// node key. Callers must bind the context, participants and fresh challenge.
pub fn sign87(seed: &[u8; 32], message: &[u8]) -> Result<Vec<u8>> {
    SigningKey::<MlDsa87>::from_seed(seed.into())
        .try_sign(message)
        .map(|sig| sig.encode().to_vec())
        .map_err(|_| anyhow!("ML-DSA-87 signing failed"))
}

/// Verify a raw 4627-byte signature over the caller's exact proof transcript.
pub fn verify87(pubkey: &str, message: &[u8], signature: &[u8]) -> Result<()> {
    ensure!(
        signature.len() == SIGNATURE87,
        "invalid ML-DSA-87 signature size"
    );
    let sig = Signature::<MlDsa87>::try_from(signature)
        .map_err(|_| anyhow!("invalid ML-DSA-87 signature encoding"))?;
    let key = VerifyingKey::decode(&decode_key::<PUBLIC87>(pubkey)?.into());
    key.verify(message, &sig)
        .map_err(|_| anyhow!("invalid ML-DSA-87 signature"))
}
