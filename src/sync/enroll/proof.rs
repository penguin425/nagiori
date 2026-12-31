//! Ordered, domain-separated transcripts shared with the Worker. A grant
//! authorizes exactly one application on one verified manifest.
use super::*;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use nagiori_trust::Manifest;
use sha2::{Digest, Sha256};

pub(super) fn hash(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub(super) fn lower(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

pub(super) fn nonce<const N: usize>() -> Result<String> {
    use rand_core::{OsRng, RngCore};
    let mut buf = Zeroizing::new([0u8; N]);
    OsRng
        .try_fill_bytes(buf.as_mut())
        .map_err(|_| anyhow::anyhow!("entropy unavailable"))?;
    ensure!(*buf != [0; N], "invalid random value");
    Ok(hex::encode(buf.as_slice()))
}

fn sign(message: &[u8], ed: &[u8; 32], pq: &[u8; 32]) -> Result<(String, String)> {
    let sig = SigningKey::from_bytes(ed).sign(message);
    Ok((
        hex::encode(sig.to_bytes()),
        hex::encode(nagiori_trust::sign87(pq, message)?),
    ))
}

fn owner_sign(owner: &Store, message: &[u8]) -> Result<(String, String)> {
    ensure!(owner.data.auto(), "expected v3 owner");
    sign(
        message,
        &*owner.secret(Role::Owner)?,
        &*owner.pq_signing_seed()?,
    )
}

fn verify(message: &[u8], ed: &str, pq: &str, signature: &str, pq_signature: &str) -> Result<()> {
    ensure!(
        lower(ed, 64) && lower(pq, 5184) && lower(signature, 128) && lower(pq_signature, 9254),
        "invalid enrollment proof encoding"
    );
    let key = VerifyingKey::from_bytes(&store::decode(ed)?)?;
    ensure!(!key.is_weak(), "invalid enrollment verification key");
    key.verify_strict(message, &Signature::from_slice(&hex::decode(signature)?)?)
        .context("invalid enrollment signature")?;
    nagiori_trust::verify87(pq, message, &hex::decode(pq_signature)?)
        .context("invalid enrollment ML-DSA proof")
}

pub(super) fn owner_pq(state: &Store) -> Result<&str> {
    Ok(&state
        .data
        .pq
        .as_ref()
        .filter(|p| p.auto)
        .context("expected v3 state")?
        .owner_key)
}

pub(super) fn manifest_hash(owner: &Store, m: &Manifest) -> Result<String> {
    nagiori_trust::verified_auto_hash(
        m,
        &owner.data.network,
        &store::decode(&owner.data.owner_pub)?,
        store::now()?,
        owner_pq(owner)?,
    )
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Invite {
    pub network: String,
    pub origin: String,
    pub node: String,
    pub generation: u64,
    pub manifest_hash: String,
    pub issued: u64,
    pub expires: u64,
    pub digest: String,
    signature: String,
    pq_signature: String,
}

impl Invite {
    fn message(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&(
            "nagiori/v3/invite/1",
            &self.network,
            &self.origin,
            &self.node,
            self.generation,
            &self.manifest_hash,
            self.issued,
            self.expires,
            &self.digest,
        ))?)
    }

    pub(super) fn new(
        owner: &Store,
        node: String,
        origin: String,
        ttl: u64,
        token: &str,
    ) -> Result<Self> {
        let m = owner
            .data
            .issued
            .as_ref()
            .context("sign an initial v3 network first")?;
        let issued = store::now()?;
        let mut invite = Self {
            network: m.network.clone(),
            node,
            origin,
            generation: m.generation,
            manifest_hash: manifest_hash(owner, m)?,
            issued,
            expires: (issued + ttl).min(m.expires),
            digest: hash(token.as_bytes()),
            signature: String::new(),
            pq_signature: String::new(),
        };
        (invite.signature, invite.pq_signature) = owner_sign(owner, &invite.message()?)?;
        invite.verify(&owner.data.owner_pub, owner_pq(owner)?, true)?;
        Ok(invite)
    }

    pub(super) fn pin(&self, ed: &str, pq: &str) -> Result<String> {
        Ok(hash(&serde_json::to_vec(&(
            "nagiori/v3/owner/1",
            &self.network,
            &self.origin,
            ed,
            pq,
        ))?))
    }

    pub(super) fn verify(&self, ed: &str, pq: &str, submitting: bool) -> Result<()> {
        let now = store::now()?;
        super::super::management::check_origin(&self.origin)?;
        store::check_node_id(&self.node)?;
        ensure!(
            self.generation > 0
                && self.generation < 9_007_199_254_740_991
                && lower(&self.manifest_hash, 64)
                && lower(&self.digest, 64),
            "invalid invitation context"
        );
        ensure!(
            self.issued <= now
                && self.expires > self.issued
                && self.expires - self.issued <= 600
                && now
                    < self
                        .expires
                        .saturating_add(if submitting { 0 } else { 86400 }),
            "invitation expired or outside its validity window"
        );
        verify(
            &self.message()?,
            ed,
            pq,
            &self.signature,
            &self.pq_signature,
        )
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Application {
    pub invite: Invite,
    pub request_id: String,
    pub public_key: String,
    pub auth_key: String,
    pub certificate: String,
    signature: String,
    pq_signature: String,
}

impl Application {
    fn message(&self) -> Result<Vec<u8>> {
        let i = &self.invite;
        Ok(serde_json::to_vec(&(
            "nagiori/v3/join/1",
            &i.digest,
            &i.network,
            &i.origin,
            &i.node,
            i.generation,
            &i.manifest_hash,
            &self.request_id,
            &self.public_key,
            &self.auth_key,
            &self.certificate,
        ))?)
    }

    pub(super) fn fingerprint(&self) -> Result<String> {
        Ok(hash(&self.message()?))
    }

    pub(super) fn new(node: &Store, invite: Invite) -> Result<Self> {
        let pending = node
            .data
            .enrollment
            .as_ref()
            .context("expected an application")?;
        node.secret(Role::Node)?;
        let seed = node.private::<64>(crate::pq::PQ_SECRET)?;
        let auth_key = crate::auto::auth_public(&seed)?;
        ensure!(
            node.data
                .pq
                .as_ref()
                .is_some_and(|p| p.public_key == auth_key),
            "node identity mismatch"
        );
        let mut app = Self {
            invite,
            request_id: pending.request_id.clone(),
            public_key: node.data.public_key.clone(),
            auth_key,
            certificate: pending.certificate.clone(),
            signature: String::new(),
            pq_signature: String::new(),
        };
        (app.signature, app.pq_signature) = sign(
            &app.message()?,
            (&seed[..32]).try_into()?,
            (&seed[32..]).try_into()?,
        )?;
        Ok(app)
    }

    pub(super) fn verify(&self) -> Result<()> {
        ensure!(
            lower(&self.auth_key, 5248)
                && lower(&self.certificate, 64)
                && lower(&self.request_id, 32)
                && lower(&self.public_key, 64),
            "invalid application fields"
        );
        let (ed, pq) = self.auth_key.split_at(64);
        verify(
            &self.message()?,
            ed,
            pq,
            &self.signature,
            &self.pq_signature,
        )
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Grant {
    network: String,
    pub(crate) request_id: String,
    pub(crate) fingerprint: String,
    generation: u64,
    manifest_hash: String,
    signature: String,
    pq_signature: String,
}

impl Grant {
    fn message(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&(
            "nagiori/v3/enroll/1",
            &self.network,
            &self.request_id,
            &self.fingerprint,
            self.generation,
            &self.manifest_hash,
        ))?)
    }

    pub(crate) fn issue(owner: &Store, m: &Manifest, id: &str, fingerprint: &str) -> Result<Self> {
        let mut grant = Self {
            network: m.network.clone(),
            request_id: id.into(),
            fingerprint: fingerprint.into(),
            generation: m.generation,
            manifest_hash: manifest_hash(owner, m)?,
            signature: String::new(),
            pq_signature: String::new(),
        };
        (grant.signature, grant.pq_signature) = owner_sign(owner, &grant.message()?)?;
        Ok(grant)
    }

    pub(crate) fn verify(&self, issuer: &Store, mark: &HighWater) -> Result<()> {
        self.verify_binding(issuer, &mark.network, mark.generation, &mark.manifest_hash)
    }

    /// Preflight before issuing a lease. Supply the digest returned by
    /// verified_auto_hash for this exact manifest and pinned owner.
    pub(crate) fn verify_manifest(&self, issuer: &Store, m: &Manifest, digest: &str) -> Result<()> {
        self.verify_binding(issuer, &m.network, m.generation, digest)
    }

    fn verify_binding(
        &self,
        issuer: &Store,
        network: &str,
        generation: u64,
        digest: &str,
    ) -> Result<()> {
        ensure!(
            self.network == issuer.data.network
                && self.network == network
                && self.generation == generation
                && self.manifest_hash == digest
                && lower(&self.request_id, 32)
                && lower(&self.fingerprint, 64),
            "enrollment grant does not match this snapshot"
        );
        verify(
            &self.message()?,
            &issuer.data.owner_pub,
            owner_pq(issuer)?,
            &self.signature,
            &self.pq_signature,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ED: [u8; 32] = [1; 32];
    const PQ: [u8; 32] = [2; 32];

    fn invitation(issued: u64, expires: u64, origin: &str) -> Result<Invite> {
        let mut item = Invite {
            network: "test".to_owned(),
            origin: origin.to_owned(),
            node: "tablet".to_owned(),
            generation: 7,
            manifest_hash: "a".repeat(64),
            issued,
            expires,
            digest: "b".repeat(64),
            signature: String::new(),
            pq_signature: String::new(),
        };
        (item.signature, item.pq_signature) = sign(&item.message()?, &ED, &PQ)?;
        Ok(item)
    }

    #[test]
    fn submission_checks_time_and_canonical_origin_even_when_signed() -> Result<()> {
        let ed = hex::encode(nagiori_trust::public(&ED));
        let pq = nagiori_trust::pq87_public(&PQ);
        let now = store::now()?;
        let origin = "https://example.invalid";
        let valid = invitation(now, now + 600, origin)?;
        valid.verify(&ed, &pq, true)?;
        let expired = invitation(now - 10, now, origin)?;
        assert!(expired.verify(&ed, &pq, true).is_err());
        // Timely submissions may still be reviewed after the token expires.
        expired.verify(&ed, &pq, false)?;
        assert!(invitation(now - 86410, now - 86400, origin)?
            .verify(&ed, &pq, false)
            .is_err());
        for (start, end, url) in [
            (now, now + 601, origin),
            (now + 300, now + 400, origin),
            (now, now + 60, "http://example.invalid"),
            (now, now + 60, "https://user@example.invalid"),
            (now, now + 60, "https://example.invalid/"),
            (now, now + 60, "https://example.invalid:443"),
        ] {
            assert!(invitation(start, end, url)?.verify(&ed, &pq, true).is_err());
        }
        Ok(())
    }

    #[test]
    fn both_device_proofs_bind_the_invitation_certificate_and_traffic_key() -> Result<()> {
        let now = store::now()?;
        let invite = invitation(now, now + 600, "https://example.invalid")?;
        let mut app = Application {
            invite,
            request_id: "1".repeat(32),
            public_key: "2".repeat(64),
            auth_key: format!(
                "{}{}",
                hex::encode(nagiori_trust::public(&ED)),
                nagiori_trust::pq87_public(&PQ)
            ),
            certificate: "3".repeat(64),
            signature: String::new(),
            pq_signature: String::new(),
        };
        (app.signature, app.pq_signature) = sign(&app.message()?, &ED, &PQ)?;
        app.verify()?;
        let fp = app.fingerprint()?;
        let serialize = serde_json::to_value(&app)?;
        for key in [
            "request_id",
            "public_key",
            "certificate",
            "auth_key",
            "signature",
            "pq_signature",
        ] {
            let mut changed = serialize.clone();
            let mut value = changed[key].as_str().unwrap().to_owned();
            value.replace_range(..1, if value.starts_with('0') { "1" } else { "0" });
            changed[key] = value.into();
            let modified: Application = serde_json::from_value(changed)?;
            assert!(modified.verify().is_err());
            if !key.ends_with("signature") {
                assert_ne!(modified.fingerprint()?, fp);
            }
        }
        app.invite.generation += 1;
        assert!(app.verify().is_err());
        assert_ne!(app.fingerprint()?, fp);
        Ok(())
    }
}
