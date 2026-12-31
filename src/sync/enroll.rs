//! Enrollment for v3. An invitation lets an unregistered mTLS client
//! apply. Only an offline owner can authorize a change to membership.
pub(crate) mod owner;
mod proof;

use super::{transport::Client, Config};
use crate::store::{self, Role, Store};
use anyhow::{ensure, Context, Result};
use nagiori_trust::HighWater;
pub(crate) use owner::export_approval;
pub(crate) use proof::Grant;
use proof::{hash, lower, nonce, Application, Invite};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    io::Read,
    path::{Path, PathBuf},
};
use zeroize::{Zeroize, Zeroizing};

const LIMIT: usize = 32 * 1024;

#[derive(clap::Subcommand)]
pub(crate) enum Command {
    /// Create a single-use invitation offline for one new v3 node.
    Invite {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        origin: String,
        #[arg(long)]
        node: String,
        #[arg(long,default_value_t=600,value_parser=clap::value_parser!(u64).range(1..=600))]
        ttl: u64,
        /// New private file. The token is never printed.
        #[arg(long)]
        out: PathBuf,
    },
    /// Generate a separate TLS client key and a PKCS#10 request for the deployment CA.
    JoinCsr {
        #[arg(long)]
        node: String,
        /// New private key file to keep on the device.
        #[arg(long)]
        key: PathBuf,
        /// New public certificate request file.
        #[arg(long)]
        out: PathBuf,
    },
    /// Generate local keys and apply using a fresh client certificate.
    Join {
        #[arg(long)]
        state: PathBuf,
        /// Trusted sync configuration with a distinct mTLS identity.
        #[arg(long)]
        config: PathBuf,
        /// Private invitation file or - for standard input.
        #[arg(long)]
        invite_file: PathBuf,
        /// Owner and network fingerprint verified independently of the invitation.
        #[arg(long)]
        owner_fingerprint: String,
    },
    /// Check this client's application and optionally fetch an approved snapshot for review.
    JoinStatus {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        config: PathBuf,
        /// Write to a new file. This does not approve local access.
        #[arg(long)]
        snapshot: Option<PathBuf>,
    },
    /// Fetch one pending application using the publisher certificate.
    JoinFetch {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        request_id: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Reject an application using the publisher certificate. The token stays spent.
    JoinReject {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        request_id: String,
    },
    /// Owner: verify a request and preview changes to the signed network.
    JoinReview(owner::Plan),
    /// Owner: authorize a reviewed device and sign the next generation offline.
    JoinApprove {
        #[command(flatten)]
        plan: owner::Plan,
        /// Application fingerprint checked directly with the device.
        #[arg(long)]
        fingerprint: String,
        /// Exact review digest from join-review.
        #[arg(long)]
        digest: String,
        /// New manifest file for the renewal authority.
        #[arg(long)]
        out: PathBuf,
        /// New authorization file for publish --enrollment.
        #[arg(long)]
        grant: PathBuf,
    },
}

impl Command {
    pub(crate) fn run(self) -> Result<()> {
        match self {
            Self::Invite {
                state,
                origin,
                node,
                ttl,
                out,
            } => owner::invite(&state, origin, node, ttl, &out),
            Self::JoinCsr { node, key, out } => csr(&node, &key, &out),
            Self::Join {
                state,
                config,
                invite_file,
                owner_fingerprint,
            } => join(&state, &config, &invite_file, &owner_fingerprint),
            Self::JoinStatus {
                state,
                config,
                snapshot,
            } => status(&state, &config, snapshot.as_deref()),
            Self::JoinFetch {
                config,
                request_id,
                out,
            } => {
                ensure!(lower(&request_id, 32), "invalid request ID");
                let (cfg, client) = Config::open(&config)?;
                let app: Application = get(&client, &format!("/v1/joins/{request_id}"), LIMIT)?;
                ensure!(
                    app.request_id == request_id && app.invite.origin == cfg.origin,
                    "unexpected application"
                );
                app.verify()?;
                new_json(&out, &app)
            }
            Self::JoinReject { config, request_id } => {
                ensure!(lower(&request_id, 32), "invalid request ID");
                super::post(
                    &config,
                    "/v1/reject",
                    &store::document(&json!({"request_id":request_id}))?,
                )
            }
            Self::JoinReview(plan) => plan.review(),
            Self::JoinApprove {
                plan,
                fingerprint,
                digest,
                out,
                grant,
            } => plan.approve(&fingerprint, &digest, &out, &grant),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Enrollment {
    origin: String,
    certificate: String,
    digest: String,
    request_id: String,
    generation: u64,
    manifest_hash: String,
    fingerprint: Option<String>,
    pub(crate) verified: Option<HighWater>,
}

#[derive(Serialize, Deserialize)]
#[serde(transparent)]
struct Token(String);

impl Drop for Token {
    fn drop(&mut self) {
        self.0.zeroize()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Bundle {
    token: Token,
    invite: Invite,
    owner_pub: String,
    owner_pq: String,
}

#[derive(Serialize)]
struct Submission<'a> {
    token: &'a Token,
    application: &'a Application,
}

fn new_json(path: &Path, value: &impl Serialize) -> Result<()> {
    store::check_publish_path(path)?;
    store::new_secret_file(path, &store::document(value)?)
}

fn get<T: serde::de::DeserializeOwned>(client: &Client, path: &str, limit: usize) -> Result<T> {
    let response = client.request(path, None, None, limit)?;
    ensure!(
        response.status == 200,
        "control API returned HTTP {}",
        response.status
    );
    Ok(serde_json::from_slice(&response.body)?)
}

fn csr(node: &str, key: &Path, out: &Path) -> Result<()> {
    use openssl::{
        ec::{EcGroup, EcKey},
        hash::MessageDigest,
        nid::Nid,
        pkey::PKey,
        x509::{X509Name, X509Req},
    };
    store::check_node_id(node)?;
    ensure!(
        key != out && !key.try_exists()? && !out.try_exists()?,
        "use new files for TLS key and CSR"
    );
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let tls = PKey::from_ec_key(EcKey::generate(&group)?)?;
    let mut name = X509Name::builder()?;
    name.append_entry_by_text("CN", node)?;
    let mut req = X509Req::builder()?;
    req.set_version(0)?;
    req.set_subject_name(&name.build())?;
    req.set_pubkey(&tls)?;
    req.sign(&tls, MessageDigest::sha256())?;
    let pem = Zeroizing::new(tls.private_key_to_pem_pkcs8()?);
    store::new_secret_file(key, &pem)?;
    store::new_secret_file(out, &req.build().to_pem()?)?;
    Ok(())
}

fn read_invite(path: &Path) -> Result<Bundle> {
    let mut bytes = Zeroizing::new(Vec::new());
    if path == Path::new("-") {
        std::io::stdin()
            .lock()
            .take(LIMIT as u64 + 1)
            .read_to_end(&mut bytes)?;
    } else {
        *bytes = store::read_secret_file(path)?;
    }
    ensure!(bytes.len() <= LIMIT, "invitation too large");
    // Do not reflect malformed fields or any token bytes in diagnostics.
    serde_json::from_slice(&bytes).map_err(|_| anyhow::anyhow!("invalid invitation document"))
}

fn join(state: &Path, config: &Path, path: &Path, pin: &str) -> Result<()> {
    let Bundle {
        token,
        invite,
        owner_pub,
        owner_pq,
    } = read_invite(path)?;
    ensure!(
        invite.pin(&owner_pub, &owner_pq)? == pin,
        "owner fingerprint mismatch"
    );
    invite.verify(&owner_pub, &owner_pq, true)?;
    ensure!(
        lower(&token.0, 64) && hash(token.0.as_bytes()) == invite.digest,
        "invalid invitation token"
    );
    let (cfg, client) = Config::open(config)?;
    ensure!(invite.origin == cfg.origin, "invitation origin mismatch");
    if !state.try_exists()? {
        let pending = Enrollment {
            origin: cfg.origin.clone(),
            certificate: client.fingerprint.clone(),
            digest: invite.digest.clone(),
            request_id: nonce::<16>()?,
            generation: invite.generation,
            manifest_hash: invite.manifest_hash.clone(),
            fingerprint: None,
            verified: None,
        };
        store::init_with_enrollment(
            state,
            Role::Node,
            &invite.network,
            Some(&owner_pub),
            Some(invite.node.clone()),
            crate::pq::Mode::Auto,
            Some(&owner_pq),
            Some(pending),
        )?;
    }
    // A transport failure can be retried with the same state and invite.
    // A consumed invitation never creates another record on the server.
    let mut node = Store::open(state)?;
    let pending = node
        .data
        .enrollment
        .as_ref()
        .context("expected an application state")?;
    ensure!(
        node.data.accepted.is_none()
            && pending.verified.is_none()
            && node.data.node.as_deref() == Some(&invite.node)
            && node.data.network == invite.network
            && node.data.owner_pub == owner_pub
            && proof::owner_pq(&node)? == owner_pq
            && pending.origin == cfg.origin
            && pending.certificate == client.fingerprint
            && pending.generation == invite.generation
            && pending.manifest_hash == invite.manifest_hash
            && pending.digest == invite.digest,
        "existing state does not match this invitation"
    );
    let app = Application::new(&node, invite)?;
    let fingerprint = app.fingerprint()?;
    node.data
        .enrollment
        .as_mut()
        .context("missing application")?
        .fingerprint = Some(fingerprint.clone());
    node.save()?;
    let body = Zeroizing::new(store::document(&Submission {
        token: &token,
        application: &app,
    })?);
    ensure!(body.len() <= LIMIT, "application too large");
    let response = client
        .request("/v1/joins", Some(&body), None, 4096)
        .context("submission uncertain, check join-status before retrying")?;
    ensure!(
        response.status == 204,
        "control API returned HTTP {}, check join-status before retrying",
        response.status
    );
    println!(
        "{}",
        json!({"request_id":app.request_id,"fingerprint":fingerprint,"status":"pending"})
    );
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Status {
    request_id: String,
    status: String,
}

fn status(state: &Path, config: &Path, snapshot: Option<&Path>) -> Result<()> {
    let mut node = Store::open(state)?;
    let pending = node
        .data
        .enrollment
        .as_ref()
        .context("no application in this state")?;
    let (cfg, client) = Config::open(config)?;
    ensure!(
        cfg.origin == pending.origin && client.fingerprint == pending.certificate,
        "application client mismatch"
    );
    let status: Status = get(&client, "/v1/me", 1024)?;
    ensure!(
        status.request_id == pending.request_id
            && matches!(status.status.as_str(), "pending" | "approved" | "rejected"),
        "unexpected application status"
    );
    let fingerprint = pending
        .fingerprint
        .clone()
        .context("incomplete submission, retry join")?;
    if let Some(out) = snapshot {
        ensure!(status.status == "approved", "application is not approved");
        ensure!(node.data.accepted.is_none(), "already enrolled, use sync");
        let signed = get(&client, "/v1/snapshot", super::DOCUMENT_LIMIT)?;
        let (a, net) = node.validate(signed)?;
        ensure!(
            a.mark.generation > pending.generation,
            "expected a newer owner-approved generation"
        );
        node.local(&net)?;
        node.auth_seed(&net)?;
        node.secret(Role::Node)?;
        node.data
            .enrollment
            .as_mut()
            .context("missing application")?
            .verified = Some(a.mark);
        node.save()?;
        new_json(out, &a.snapshot)?;
    }
    println!(
        "{}",
        json!({"request_id":status.request_id,"fingerprint":fingerprint,"status":status.status})
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::{pkey::PKey, x509::X509Req};

    #[test]
    fn csr_keeps_the_client_key_private_and_refuses_replacement() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let key = dir.path().join("device.key");
        let out = dir.path().join("device.csr");
        assert!(csr("bad/id", &key, &out).is_err());
        csr("device", &key, &out)?;
        let bytes = Zeroizing::new(store::read_secret_file(&key)?);
        let private = PKey::private_key_from_pem(&bytes)?;
        let request = X509Req::from_pem(&store::read_bytes(&out)?)?;
        assert!(request.verify(&private)?);
        assert!(csr("device", &key, &out).is_err());
        assert!(store::read_secret_file(&key)? == *bytes);
        Ok(())
    }

    #[test]
    fn reject_untrusted_invite_input_without_printing_token() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("device.invite");
        let token = "a".repeat(64);
        let raw = format!("{{\"{token}\":false}}");
        store::new_secret_file(&path, raw.as_bytes())?;
        let err = read_invite(&path).err().context("accepted bad invite")?;
        assert!(!format!("{err:?}").contains(&token));
        let large = dir.path().join("large.invite");
        store::new_secret_file(&large, &vec![b' '; LIMIT + 1])?;
        assert!(read_invite(&large).is_err());
        Ok(())
    }
}
