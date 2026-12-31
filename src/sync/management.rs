//! Narrow mTLS operations available to the online consoles. The origin and
//! TLS credentials are selected once at startup, never by the browser.
use super::{
    enroll::{owner, Grant},
    transport, Config,
};
use crate::store::{self, Store};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::Path;

pub(crate) fn check_origin(origin: &str) -> Result<()> {
    let (_, host, port) = transport::origin_parts(origin)?;
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_ascii_lowercase()
    };
    let canonical = if port == 443 {
        format!("https://{host}")
    } else {
        format!("https://{host}:{port}")
    };
    ensure!(
        origin == canonical,
        "use canonical HTTPS origin without a trailing slash or default port"
    );
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OwnerKeys {
    public_key: String,
    pq_public_key: String,
}

impl OwnerKeys {
    pub fn from_state(state: &Store) -> Result<Self> {
        Ok(Self {
            public_key: state.data.owner_pub.clone(),
            pq_public_key: state
                .data
                .pq
                .as_ref()
                .context("missing PQ owner pin")?
                .owner_key
                .clone(),
        })
    }

    fn authority(&self) -> Result<String> {
        ensure!(
            hex(&self.public_key, 64) && hex(&self.pq_public_key, 5184),
            "invalid owner keys"
        );
        let keys = hex::decode(format!("{}{}", self.public_key, self.pq_public_key))?;
        let pin = openssl::base64::encode_block(&keys);
        Ok(hex::encode(Sha256::digest(pin.as_bytes())))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum TeamRole {
    Viewer,
    Operator,
    Administrator,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Member {
    pub fingerprint: String,
    pub role: TeamRole,
    pub active: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Audit {
    id: u64,
    created: u64,
    actor: String,
    role: String,
    action: String,
    target: String,
}

pub(crate) struct Publisher {
    pub origin: String,
    client: transport::Client,
    pub organization: Option<String>,
    authority: String,
    pub role: Option<TeamRole>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Pending {
    pub request_id: String,
    pub node: String,
    pub generation: u64,
    submitted: u64,
    expires: u64,
    pub fingerprint: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Credentials {
    pub node: String,
    active: u32,
    disabled: u32,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Receipt {
    node: String,
    generation: u64,
    reported: u64,
    lease_expires: u64,
    current: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Overview {
    #[serde(default)]
    pub receipts: Vec<Receipt>,
    pub network: String,
    organization: Option<String>,
    authority: Option<String>,
    pub actor: Option<String>,
    pub role: Option<String>,
    #[serde(default)]
    pub admins: Vec<Member>,
    #[serde(default)]
    pub audit: Vec<Audit>,
    pub generation: u64,
    pub manifest_hash: String,
    pub lease_expires: u64,
    pub pending: Vec<Pending>,
    pub credentials: Vec<Credentials>,
}

fn hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

impl Publisher {
    pub fn open(config: &Path, organization: Option<String>, keys: &OwnerKeys) -> Result<Self> {
        if let Some(org) = &organization {
            store::check_node_id(org)?;
        }
        let (cfg, client) = Config::open(config)?;
        check_origin(&cfg.origin)?;
        Ok(Self {
            origin: cfg.origin,
            client,
            organization,
            authority: keys.authority()?,
            role: None,
        })
    }
    pub fn open_team(config: &Path, org: String, network: &str, keys: &OwnerKeys) -> Result<Self> {
        store::check_node_id(network)?;
        let mut service = Self::open(config, Some(org), keys)?;
        let view = service.read_overview(network)?;
        service.role =
            Some(serde_json::from_value(json!(view.role)).context("expected a team certificate")?);
        Ok(service)
    }

    pub fn overview(&self, network: &str) -> Result<Overview> {
        let view = self.read_overview(network)?;
        if self.organization.is_some() {
            let expected = match self.role {
                Some(role) => json!(role),
                None => json!("publisher"),
            };
            ensure!(
                json!(view.role) == expected,
                "role changed, restart the console"
            );
        }
        Ok(view)
    }

    fn read_overview(&self, network: &str) -> Result<Overview> {
        let r = self.client.request("/v1/admin", None, None, 128 * 1024)?;
        ensure!(r.status == 200, "cannot query publisher API");
        let view: Overview = serde_json::from_slice(&r.body)?;
        ensure!(
            view.network == network
                && hex(&view.manifest_hash, 64)
                && view.generation > 0
                && view.pending.len() <= 64
                && view.credentials.len() <= 64
                && view.admins.len() <= 128
                && view.audit.len() <= 64
                && view.receipts.len() <= 64
                && view.organization == self.organization
                && view.lease_expires > store::now()?,
            "invalid management response"
        );
        if self.organization.is_some() {
            ensure!(
                view.authority.as_ref() == Some(&self.authority)
                    && view.actor.as_ref() == Some(&self.client.fingerprint)
                    && view.role.is_some(),
                "unexpected issuer or management certificate"
            );
        } else {
            ensure!(
                view.authority.is_none()
                    && view.role.is_none()
                    && view.actor.is_none()
                    && view.admins.is_empty()
                    && view.audit.is_empty()
                    && view.receipts.is_empty(),
                "unexpected team response"
            );
        }
        if !matches!(view.role.as_deref(), Some("publisher" | "administrator")) {
            ensure!(
                view.admins.is_empty() && view.audit.is_empty(),
                "unexpected administrative details"
            );
        }
        for receipt in &view.receipts {
            ensure!(
                view.credentials
                    .iter()
                    .any(|c| c.node == receipt.node && c.active > 0)
                    && receipt.generation <= view.generation
                    && receipt.reported < receipt.lease_expires
                    && (!receipt.current
                        || (receipt.generation == view.generation
                            && receipt.lease_expires == view.lease_expires)),
                "inconsistent device report"
            );
        }
        for member in &view.admins {
            ensure!(
                hex(&member.fingerprint, 64),
                "invalid management fingerprint"
            );
        }
        for event in &view.audit {
            ensure!(
                hex(&event.actor, 64)
                    && event.action.len() <= 64
                    && event.target.len() <= 64
                    && event.role.len() <= 32,
                "invalid audit record"
            );
        }
        for row in &view.pending {
            store::check_node_id(&row.node)?;
            ensure!(
                hex(&row.request_id, 32)
                    && hex(&row.fingerprint, 64)
                    && row.expires > row.submitted,
                "invalid application summary"
            );
        }
        for row in &view.credentials {
            store::check_node_id(&row.node)?;
        }
        Ok(view)
    }
    pub fn fetch(&self, state: &Store, id: &str) -> Result<Value> {
        owner::verify_application(state, &self.origin, id, &self.download(id)?)
    }

    pub fn team_fetch(&self, network: &str, keys: &OwnerKeys, row: &Pending) -> Result<Value> {
        owner::team_application(
            network,
            &self.origin,
            &self.download(&row.request_id)?,
            &keys.public_key,
            &keys.pq_public_key,
            row,
        )
    }

    fn download(&self, id: &str) -> Result<Vec<u8>> {
        ensure!(hex(id, 32), "invalid request ID");
        let r = self
            .client
            .request(&format!("/v1/joins/{id}"), None, None, 32 * 1024)?;
        ensure!(r.status == 200, "application unavailable");
        Ok(r.body)
    }
    fn post(&self, path: &str, data: &impl Serialize) -> Result<()> {
        let r = self
            .client
            .request(path, Some(&store::document(data)?), None, 4096)?;
        ensure!(r.status == 204, "management request denied");
        Ok(())
    }
    pub fn reject(&self, id: &str) -> Result<()> {
        self.post("/v1/reject", &json!({"request_id":id}))
    }
    pub fn disable(&self, network: &str, generation: u64, hash: &str, node: &str) -> Result<()> {
        self.post(
            "/v1/disable",
            &json!({"network":network,"generation":generation,"manifest_hash":hash,"node":node}),
        )
    }
    pub fn update_role(
        &self,
        view: &Overview,
        fingerprint: &str,
        previous: Option<TeamRole>,
        role: Option<TeamRole>,
    ) -> Result<()> {
        ensure!(
            self.role == Some(TeamRole::Administrator),
            "administrator required"
        );
        let mut data = json!({"network":view.network,"generation":view.generation,
            "manifest_hash":view.manifest_hash,"fingerprint":fingerprint,"previous":previous});
        if let Some(role) = role {
            data["role"] = json!(role);
            self.post("/v1/role", &data)
        } else {
            self.post("/v1/retire", &data)
        }
    }
    pub fn publish(&self, snapshot: &nagiori_trust::Snapshot) -> Result<()> {
        self.post("/v1/publish", snapshot)
    }
    pub fn activate(&self, grant: &Grant) -> Result<()> {
        self.post("/v1/enroll", grant)
    }
}
