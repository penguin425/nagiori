//! Local trust anchors and durable checkpoints. Parent directories are trusted.
use crate::pq::{self, Mode, Profile, PQ_SECRET};
use anyhow::{ensure, Context, Result};
use clap::ValueEnum;
use nagiori_policy::Network;
use nagiori_trust::{HighWater, Manifest, Snapshot};
use rand_core::{OsRng, RngCore};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    net::Ipv4Addr,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

#[cfg(unix)]
#[path = "store/unix.rs"]
mod platform;
#[cfg(windows)]
#[path = "store/windows.rs"]
mod platform;
#[cfg(test)]
mod tests;

const MAX_DOCUMENT: usize = 1024 * 1024;
const MAX_RECORD: usize = 8 * MAX_DOCUMENT;
const NOTIFICATION_LOGS: [&str; 2] = ["notifications.dat", "notifications-backup.dat"];

pub fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

pub fn decode(value: &str) -> Result<[u8; 32]> {
    let mut key = [0; 32];
    hex::decode_to_slice(value, &mut key).context("expected 32-byte hexadecimal public key")?;
    Ok(key)
}

#[derive(Clone, Copy, Debug, ValueEnum, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Owner,
    Renew,
    Node,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Accepted {
    pub mark: HighWater,
    pub snapshot: Snapshot,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub role: Role,
    pub network: String,
    pub owner_pub: String,
    pub public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq: Option<Profile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard: Option<Network>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_guard: Option<crate::auto::PathGuard>,
    pub node: Option<String>,
    pub accepted: Option<Accepted>,
    pub issued: Option<Manifest>,
    /// Previous membership while the publisher is delivering a committed lease.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publication_base: Option<Manifest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrollment: Option<crate::sync::enroll::Enrollment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issued_grant: Option<crate::sync::enroll::Grant>,
    ip_owners: BTreeMap<Ipv4Addr, String>,
}

impl Record {
    pub fn auto(&self) -> bool {
        self.pq.as_ref().is_some_and(|p| p.auto)
    }
}

fn read_file(path: &Path, private: bool, limit: usize) -> Result<Vec<u8>> {
    let file = platform::open_input(path, private)?;
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= limit, "input size limit exceeded");
    Ok(bytes)
}

pub fn read_bytes(path: &Path) -> Result<Vec<u8>> {
    read_file(path, false, MAX_DOCUMENT)
}

pub fn read_secret_file(path: &Path) -> Result<Vec<u8>> {
    read_file(path, true, MAX_DOCUMENT)
}

pub fn new_secret_file(path: &Path, bytes: &[u8]) -> Result<()> {
    ensure!(bytes.len() <= MAX_DOCUMENT, "secret file exceeds 1 MiB");
    atomic(path, bytes, WriteMode::NewSecret)
}

pub fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    serde_json::from_slice(&read_bytes(path)?).context("invalid JSON document")
}

enum WriteMode {
    Public,
    Private,
    NewPrivate,
    NewSecret,
}

fn atomic(path: &Path, data: &[u8], mode: WriteMode) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    // On Windows, a standalone secret (e.g. a relay ticket) may be issued
    // outside a state directory. Do not inherit a broad ACL even temporarily.
    #[cfg(windows)]
    let staging = {
        platform::local_path(path)?;
        if matches!(mode, WriteMode::NewSecret) {
            Some(platform::Staging::new(parent)?)
        } else {
            None
        }
    };
    #[cfg(windows)]
    let temp_parent = staging.as_ref().map_or(parent, |s| s.path());
    #[cfg(unix)]
    let temp_parent = parent;
    let mut tmp = tempfile::NamedTempFile::new_in(temp_parent)?;
    if !matches!(mode, WriteMode::Public) {
        platform::protect_temp(&tmp)?;
    }
    tmp.write_all(data)?;
    tmp.as_file().sync_all()?;
    if matches!(mode, WriteMode::NewPrivate | WriteMode::NewSecret) {
        tmp.persist_noclobber(path)?;
    } else {
        tmp.persist(path)?;
    }
    platform::sync_parent(parent)
}

pub fn document(value: &impl Serialize) -> Result<Vec<u8>> {
    let mut buf = serde_json::to_vec(value)?;
    buf.push(b'\n');
    ensure!(buf.len() <= MAX_DOCUMENT, "output exceeds 1 MiB");
    Ok(buf)
}

pub(crate) fn check_publish_path(path: &Path) -> Result<()> {
    ensure!(
        path.extension().is_some_and(|s| s == "json")
            && path
                .file_name()
                .is_some_and(|s| !s.eq_ignore_ascii_case("state.json")),
        "publish to a .json file other than state.json"
    );
    match fs::symlink_metadata(path) {
        Ok(meta) => platform::check_output(path, &meta)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

pub fn publish(path: &Path, value: &impl Serialize) -> Result<()> {
    check_publish_path(path)?;
    atomic(path, &document(value)?, WriteMode::Public)
}

fn public(role: Role, secret: &[u8; 32]) -> [u8; 32] {
    match role {
        Role::Node => PublicKey::from(&StaticSecret::from(*secret)).to_bytes(),
        _ => nagiori_trust::public(secret),
    }
}

pub fn create_dir(dir: &Path) -> Result<()> {
    platform::create_dir(dir)
        .with_context(|| format!("create new private directory {}", dir.display()))
}

pub struct Identity {
    pub classical: String,
    pub pq: Option<String>,
}

pub(crate) fn check_node_id(id: &str) -> Result<()> {
    ensure!(
        !id.is_empty()
            && id.len() <= 63
            && id.as_bytes()[0].is_ascii_alphanumeric()
            && id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c)),
        "invalid node name"
    );
    Ok(())
}

pub fn init(
    dir: &Path,
    role: Role,
    network: &str,
    owner: Option<&str>,
    node: Option<String>,
    mode: Mode,
    owner_pq: Option<&str>,
) -> Result<Identity> {
    init_with_enrollment(dir, role, network, owner, node, mode, owner_pq, None)
}

// Create even the first checkpoint with the enrollment gate in place.
#[allow(clippy::too_many_arguments)]
pub(crate) fn init_with_enrollment(
    dir: &Path,
    role: Role,
    network: &str,
    owner: Option<&str>,
    node: Option<String>,
    mode: Mode,
    owner_pq: Option<&str>,
    enrollment: Option<crate::sync::enroll::Enrollment>,
) -> Result<Identity> {
    ensure!(
        !network.is_empty()
            && network.len() <= 64
            && network
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c)),
        "invalid network name"
    );
    ensure!(
        node.is_some() == (role == Role::Node),
        "only node initialization requires --node"
    );
    if let Some(id) = &node {
        check_node_id(id)?;
    }
    let mut secret = Zeroizing::new([0; 32]);
    OsRng
        .try_fill_bytes(secret.as_mut())
        .map_err(|_| anyhow::anyhow!("OS entropy unavailable"))?;
    let public_key = hex::encode(public(role, &secret));
    let owner_pub = match (role, owner) {
        (Role::Owner, None) => public_key.clone(),
        (Role::Node | Role::Renew, Some(key)) => {
            let bytes = decode(key)?;
            ensure!(
                !ed25519_dalek::VerifyingKey::from_bytes(&bytes)?.is_weak(),
                "invalid owner key"
            );
            hex::encode(bytes)
        }
        _ => anyhow::bail!("pin --owner-key only for renew and node roles"),
    };
    let mut pq_seed = Zeroizing::new([0u8; 64]);
    let seed_len = if role == Role::Node { 64 } else { 32 };
    let auto = mode == Mode::Auto;
    let profile = if mode != Mode::Disabled {
        OsRng
            .try_fill_bytes(&mut pq_seed[..seed_len])
            .map_err(|_| anyhow::anyhow!("OS entropy unavailable"))?;
        let pq_pub = if auto && role == Role::Node {
            crate::auto::auth_public(&pq_seed)?
        } else if auto {
            nagiori_trust::pq87_public((&pq_seed[..32]).try_into()?)
        } else if role == Role::Node {
            pq::public(&pq_seed)
        } else {
            nagiori_trust::pq_public((&pq_seed[..32]).try_into()?)
        };
        let owner_key = match (role, owner_pq) {
            (Role::Owner, None) => pq_pub.clone(),
            (Role::Node | Role::Renew, Some(k)) => {
                ensure!(
                    k.len() == (if auto { 5184 } else { 3904 })
                        && k.bytes()
                            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
                        && k.bytes().any(|c| c != b'0'),
                    "invalid ML-DSA owner key"
                );
                k.to_owned()
            }
            _ => anyhow::bail!("pin --owner-pq-key only for renew and node roles in hybrid modes"),
        };
        Some(Profile {
            auto,
            owner_key,
            public_key: pq_pub,
            pins: BTreeMap::new(),
        })
    } else {
        ensure!(
            owner_pq.is_none(),
            "--owner-pq-key requires --pq required or auto"
        );
        None
    };
    let data = Record {
        guard: None,
        path_guard: None,
        pq: profile,
        role,
        network: network.into(),
        owner_pub,
        public_key: public_key.clone(),
        node,
        accepted: None,
        issued: None,
        publication_base: None,
        enrollment,
        issued_grant: None,
        ip_owners: BTreeMap::new(),
    };
    create_dir(dir)?;
    atomic(&dir.join("secret"), secret.as_ref(), WriteMode::NewPrivate)?;
    if data.pq.is_some() {
        atomic(
            &dir.join(PQ_SECRET),
            &pq_seed[..seed_len],
            WriteMode::NewPrivate,
        )?;
    }
    atomic(
        &dir.join("state.json"),
        &serde_json::to_vec(&data)?,
        WriteMode::NewPrivate,
    )?;
    Ok(Identity {
        classical: public_key,
        pq: data.pq.map(|p| p.public_key),
    })
}

pub(crate) struct Membership<'a> {
    grant: Option<(&'a str, &'a str)>,
}

pub(crate) fn check_private_dir(path: &Path) -> Result<()> {
    platform::check_dir(path)
}

pub struct Store {
    dir: PathBuf,
    writer: Option<platform::Lock>,
    pub data: Record,
}

impl Store {
    pub fn open(dir: &Path) -> Result<Self> {
        Self::load(dir, Some(platform::lock(dir)?))
    }
    /// Inspect a single atomic checkpoint while a running engine holds the
    /// writer lock. Views cannot persist changes, export, or load secret keys.
    pub fn view(dir: &Path) -> Result<Self> {
        platform::check_dir(dir)?;
        Self::load(dir, None)
    }
    fn load(dir: &Path, writer: Option<platform::Lock>) -> Result<Self> {
        let data = Self::read_record(dir)?;
        ensure!(
            data.pq.is_some() == dir.join(PQ_SECRET).try_exists()?,
            "local security profile/key mismatch"
        );
        Ok(Self {
            dir: dir.to_owned(),
            writer,
            data,
        })
    }
    fn require_writer(&self) -> Result<()> {
        ensure!(self.writer.is_some(), "state view is read-only");
        Ok(())
    }
    pub fn read(dir: &Path) -> Result<Record> {
        platform::check_dir(dir)?;
        Self::read_record(dir)
    }
    fn read_record(dir: &Path) -> Result<Record> {
        Ok(serde_json::from_slice(&read_file(
            &dir.join("state.json"),
            true,
            MAX_RECORD,
        )?)?)
    }
    pub fn private<const N: usize>(&self, name: &str) -> Result<Zeroizing<[u8; N]>> {
        self.require_writer()?;
        let raw = Zeroizing::new(read_file(&self.dir.join(name), true, N)?);
        Ok(Zeroizing::new(<[u8; N]>::try_from(raw.as_slice())?))
    }
    pub fn store_pair(&self, ctx: &str, prk: &[u8; 32]) -> Result<()> {
        self.require_writer()?;
        let path = self.dir.join(format!("pair-{}", hex::encode(decode(ctx)?)));
        atomic(&path, prk, WriteMode::NewPrivate)
    }
    pub(crate) fn pq_signing_seed(&self) -> Result<Zeroizing<[u8; 32]>> {
        let seed = self.private::<32>(PQ_SECRET)?;
        let profile = self
            .data
            .pq
            .as_ref()
            .context("expected hybrid signing key")?;
        ensure!(
            profile.public_key
                == if profile.auto {
                    nagiori_trust::pq87_public(&seed)
                } else {
                    nagiori_trust::pq_public(&seed)
                },
            "ML-DSA key mismatch"
        );
        Ok(seed)
    }
    pub fn secret(&self, role: Role) -> Result<Zeroizing<[u8; 32]>> {
        ensure!(self.data.role == role, "wrong state role");
        let key = self.private::<32>("secret")?;
        ensure!(
            hex::encode(public(role, &key)) == self.data.public_key,
            "wrong key for this state"
        );
        Ok(key)
    }
    // Either private copy may have been lost or restored independently.
    // Only absence is recoverable here. Unsafe permissions, links and read
    // errors must not be interpreted as an empty replay window.
    pub(crate) fn read_notifications(&self) -> Result<[Option<Vec<u8>>; 2]> {
        self.require_writer()?;
        let mut logs = [None, None];
        for (slot, name) in logs.iter_mut().zip(NOTIFICATION_LOGS) {
            let path = self.dir.join(name);
            match fs::symlink_metadata(&path) {
                Ok(_) => *slot = Some(read_secret_file(&path)?),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                Err(e) => return Err(e.into()),
            }
        }
        Ok(logs)
    }

    pub(crate) fn save_notifications(&self, bytes: &[u8]) -> Result<()> {
        self.require_writer()?;
        ensure!(bytes.len() <= MAX_DOCUMENT, "notification history full");
        for name in NOTIFICATION_LOGS {
            atomic(&self.dir.join(name), bytes, WriteMode::Private)?;
        }
        Ok(())
    }

    pub fn save(&self) -> Result<()> {
        self.require_writer()?;
        let bytes = serde_json::to_vec(&self.data)?;
        ensure!(bytes.len() <= MAX_RECORD, "checkpoint full");
        atomic(&self.dir.join("state.json"), &bytes, WriteMode::Private)
    }
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        &mut self,
        net: &Network,
        generation: u64,
        renew_key: &str,
        ttl: u64,
        renew_pq: Option<&str>,
        offers: Option<&Path>,
        rekey_seconds: Option<u64>,
        relay: Option<std::net::SocketAddrV4>,
        path_policy: Option<crate::auto::PathPolicy>,
        peer_relay: Option<crate::auto::PeerRelay>,
        membership: Option<Membership<'_>>,
    ) -> Result<()> {
        net.validate()?;
        // The demonstration template intentionally has publicly known seeds.
        let example: Network =
            serde_json::from_str(include_str!("../crates/policy/examples/network.json"))?;
        ensure!(
            !net.nodes
                .iter()
                .any(|n| example.nodes.iter().any(|e| e.public_key == n.public_key)),
            "replace public example keys before signing"
        );
        let time = now()?;
        if let Some(prev) = &self.data.issued {
            ensure!(
                generation > prev.generation && time >= prev.issued,
                "signing requires a newer generation and a valid clock"
            );
        }
        let ttl = if membership.is_some() {
            let previous = self
                .data
                .issued
                .as_ref()
                .context("missing enrollment baseline")?;
            ensure!(time < previous.expires, "owner manifest expired");
            ttl.min(previous.expires - time)
        } else {
            ttl
        };
        let ed = self.secret(Role::Owner)?;
        let renewal = decode(renew_key)?;
        ensure!(
            self.data.auto() || rekey_seconds.is_none(),
            "rekey interval requires auto profile"
        );
        ensure!(
            self.data.auto() || relay.is_none(),
            "relay requires auto profile"
        );
        ensure!(
            self.data.auto() || (path_policy.is_none() && peer_relay.is_none()),
            "path policy requires auto profile"
        );
        let m = if self.data.auto() {
            ensure!(offers.is_none(), "v3 does not accept offline offers");
            let payload = crate::auto::Config::encode(
                net,
                rekey_seconds.unwrap_or(120),
                relay,
                path_policy,
                peer_relay,
            )?;
            nagiori_trust::sign_auto(
                payload,
                &self.data.network,
                generation,
                time,
                ttl,
                &renewal,
                &ed,
                renew_pq.context("missing --renew-pq-key")?,
                &*self.pq_signing_seed()?,
            )?
        } else if self.data.pq.is_some() {
            let payload = self.collect_offers(net, offers.context("missing --offers")?)?;
            nagiori_trust::sign_pq(
                payload,
                &self.data.network,
                generation,
                time,
                ttl,
                &renewal,
                &ed,
                renew_pq.context("missing --renew-pq-key")?,
                &*self.pq_signing_seed()?,
            )?
        } else {
            ensure!(
                offers.is_none()
                    && renew_pq.is_none()
                    && net
                        .nodes
                        .iter()
                        .all(|n| n.kem_key.is_none() && n.auth_key.is_none()),
                "PQ configuration requires a PQ owner"
            );
            nagiori_trust::sign(
                serde_json::to_string(net)?,
                &self.data.network,
                generation,
                time,
                ttl,
                &renewal,
                &ed,
            )?
        };
        // Reserve room for the lease before irreversibly consuming a generation.
        ensure!(
            document(&m)?.len() <= MAX_DOCUMENT - if self.data.auto() { 12288 } else { 8192 },
            "configuration too large to publish with a lease"
        );

        // Commit the exact grant and manifest together so interrupted
        // delivery can be resumed without repeating an approval.
        self.data.issued_grant = membership
            .and_then(|change| change.grant)
            .map(|(id, fingerprint)| crate::sync::enroll::Grant::issue(self, &m, id, fingerprint))
            .transpose()?;
        self.reserve(net)?;
        self.data.issued = Some(m);
        self.save()
    }

    // Invitation approval and removal both inherit the previous delegation.
    // Bound the TTL at the signing timestamp inside issue, even across suspend.
    pub(crate) fn issue_membership(
        &mut self,
        c: crate::auto::Config,
        enrollment: Option<(&str, &str)>,
    ) -> Result<()> {
        ensure!(
            self.data.role == Role::Owner && self.data.auto(),
            "expected v3 owner"
        );
        let prev = self
            .data
            .issued
            .as_ref()
            .context("missing signed baseline")?;
        ensure!(
            prev.generation < 9_007_199_254_740_991,
            "generation exhausted"
        );
        let generation = prev.generation + 1;
        let renewal = prev.renew_pub.clone();
        let pq = prev.renew_pq.clone();
        self.issue(
            &c.network,
            generation,
            &renewal,
            30 * 86400,
            pq.as_deref(),
            None,
            Some(c.rekey_seconds),
            c.relay,
            c.path_policy,
            c.peer_relay,
            Some(Membership { grant: enrollment }),
        )
    }

    fn reserve(&mut self, net: &Network) -> Result<()> {
        for node in &net.nodes {
            let binding = format!("{}:{}", node.id, node.public_key);
            let current = self
                .data
                .ip_owners
                .entry(node.ip)
                .or_insert_with(|| binding.clone());
            ensure!(
                *current == binding,
                "refusing address reuse for {}",
                node.ip
            );
        }
        Ok(())
    }
    pub fn validate(&self, snapshot: Snapshot) -> Result<(Accepted, Network)> {
        let prior = self
            .data
            .accepted
            .as_ref()
            .map(|a| &a.mark)
            .or_else(|| self.data.enrollment.as_ref()?.verified.as_ref());
        let owner = decode(&self.data.owner_pub)?;
        let mark = if let Some(pq) = &self.data.pq {
            let verify = if pq.auto {
                nagiori_trust::verify_auto
            } else {
                nagiori_trust::verify_pq
            };
            verify(
                &snapshot,
                &self.data.network,
                &owner,
                now()?,
                prior,
                &pq.owner_key,
            )?
        } else {
            nagiori_trust::verify(&snapshot, &self.data.network, &owner, now()?, prior)?
        };
        let net = self.validate_payload(&snapshot.manifest.payload)?;
        Ok((Accepted { mark, snapshot }, net))
    }

    pub fn commit(&mut self, a: Accepted, net: &Network) -> Result<()> {
        self.require_writer()?;
        self.reserve(net)?;
        self.data.accepted = Some(a);
        self.save()
    }

    pub fn renew(&mut self, m: Manifest, ttl: u64) -> Result<()> {
        self.renew_with_base(m, ttl, None)
    }

    pub(crate) fn renew_with_base(
        &mut self,
        m: Manifest,
        ttl: u64,
        base: Option<Manifest>,
    ) -> Result<()> {
        let owner = decode(&self.data.owner_pub)?;
        let ed = self.secret(Role::Renew)?;
        let lease = if let Some(pq) = &self.data.pq {
            let renew = if pq.auto {
                nagiori_trust::renew_auto
            } else {
                nagiori_trust::renew_pq
            };
            renew(
                &m,
                &self.data.network,
                &owner,
                &ed,
                now()?,
                ttl,
                &pq.owner_key,
                &*self.pq_signing_seed()?,
            )?
        } else {
            nagiori_trust::renew(&m, &self.data.network, &owner, &ed, now()?, ttl)?
        };
        let s = Snapshot { manifest: m, lease };
        document(&s)?;
        let (a, net) = self.validate(s)?;
        self.data.publication_base = base;
        self.commit(a, &net)
    }
    pub fn export(&self, out: &Path) -> Result<()> {
        self.require_writer()?;
        match self.data.role {
            Role::Owner => publish(out, self.data.issued.as_ref().context("no manifest yet")?),
            Role::Renew => publish(
                out,
                &self
                    .data
                    .accepted
                    .as_ref()
                    .context("no snapshot yet")?
                    .snapshot,
            ),
            Role::Node => anyhow::bail!("nodes do not publish"),
        }
    }

    pub fn local<'a>(&'a self, net: &Network) -> Result<&'a str> {
        let id = self.data.node.as_deref().context("expected node state")?;
        ensure!(
            net.node(id)?.public_key == self.data.public_key,
            "local public key is not authorized"
        );
        ensure!(
            (if self.data.auto() {
                &net.node(id)?.auth_key
            } else {
                &net.node(id)?.kem_key
            })
            .as_ref()
                == self.data.pq.as_ref().map(|p| &p.public_key),
            "local PQ profile or key mismatch"
        );
        Ok(id)
    }
}
