//! Only the offline owner console can sign membership changes.
//! Online roles use a fixed mTLS origin and pinned identity.
use super::{Error, Http};
use crate::{
    auto,
    store::{self, Role, Store},
    sync::{
        enroll::{owner, Grant},
        management::{self, Publisher},
    },
};
use anyhow::{ensure, Context, Result};
use nagiori_policy::{access_changes, Network};
use nagiori_trust::Manifest;
use rand_core::{OsRng, RngCore};
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
pub(super) use team::Team;

const INVALID: &str = "422 Unprocessable Content";
const UNAVAILABLE: &str = "503 Service Unavailable";
const TIME_LIMIT: Duration = Duration::from_secs(30 * 60);
const SERVICE: Error = Error::Management(
    UNAVAILABLE,
    "Publisher API unavailable. Check mTLS, the published lease and the Worker version.",
);
const MISMATCH: Error = Error::Management(
    INVALID,
    "Check the application, addresses, groups, generation and device fingerprint.",
);
const PUBLICATION: Error = Error::Management(
    INVALID,
    "Choose the next signed membership change and its matching grant for an addition.",
);
const INVITATION: Error = Error::Management(
    INVALID,
    "Choose a new device ID and check the private outbox.",
);
const REMOVAL: Error = Error::Management(
    INVALID,
    "Removal would leave an invalid network or relay policy. Check the device ID and membership.",
);
const UPLOAD: Error = Error::Management(
    UNAVAILABLE,
    "Lease saved locally. Refresh and retry publication with the same signed files.",
);
const ACTIVATION: Error = Error::Management(
    UNAVAILABLE,
    "Snapshot published. Check device credentials. Retry with both files if activation is pending.",
);
const WRITE: Error = Error::Management(
    UNAVAILABLE,
    "The generation was signed. Check the private outbox and export the current files again.",
);
const BUSY: Error = Error::Management(
    "409 Conflict",
    "This state is in use. Retry after the other operation finishes.",
);

pub(super) struct Session {
    path: PathBuf,
    started: Instant,
    pin: [u8; 32],
    mode: Mode,
}
enum Mode {
    Owner { origin: String, outbox: PathBuf },
    Publisher(Publisher),
}

struct Baseline {
    network: Network,
    digest: String,
    generation: u64,
    expires: u64,
    policy: Option<auto::PathPolicy>,
}

fn pin(state: &Store) -> Result<[u8; 32]> {
    let d = &state.data;
    let pq =
        d.pq.as_ref()
            .filter(|p| p.auto)
            .context("expected v3 state")?;
    Ok(Sha256::digest(serde_json::to_vec(&(
        &d.network,
        &d.role,
        &d.owner_pub,
        &pq.owner_key,
        &d.public_key,
        &pq.public_key,
    ))?)
    .into())
}

fn verified_hash(state: &Store, m: &Manifest) -> Result<String> {
    nagiori_trust::verified_auto_hash(
        m,
        &state.data.network,
        &store::decode(&state.data.owner_pub)?,
        store::now()?,
        &state
            .data
            .pq
            .as_ref()
            .context("missing owner pin")?
            .owner_key,
    )
}

impl Baseline {
    fn read(state: &Store, role: Role) -> Result<Self> {
        ensure!(
            state.data.role == role && state.data.auto(),
            "incorrect v3 console role"
        );
        let (manifest, digest, expires) = match role {
            Role::Owner => {
                let m = state
                    .data
                    .issued
                    .as_ref()
                    .context("missing signed manifest")?;
                (m, verified_hash(state, m)?, m.expires)
            }
            Role::Renew => {
                let a = state
                    .data
                    .accepted
                    .as_ref()
                    .context("missing signed lease")?;
                let (checked, _) = state.validate(a.snapshot.clone())?;
                (
                    &a.snapshot.manifest,
                    checked.mark.manifest_hash,
                    checked.mark.expires,
                )
            }
            Role::Node => anyhow::bail!("node state cannot manage membership"),
        };
        let cfg = auto::Config::parse(&manifest.payload)?;
        Ok(Self {
            network: cfg.network,
            digest,
            generation: manifest.generation,
            expires,
            policy: cfg.path_policy,
        })
    }
}

fn parse<T: DeserializeOwned>(body: &[u8]) -> Http<T> {
    serde_json::from_slice(body).map_err(|_| Error::Bad)
}

macro_rules! body {
    ($name:ident { $($field:ident: $ty:ty),* $(,)? }) => {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct $name {
            base: String,
            $($field: $ty,)*
        }
        impl $name {
            fn read(input: &[u8], base: &str) -> Http<Self> {
                let v: Self = parse(input)?;
                if v.base != base {
                    return Err(Error::Stale);
                }
                Ok(v)
            }
        }
    }
}
mod team;
body!(Current {});
body!(Invite {
    node: String,
    ttl: u64
});
body!(JoinReview {
    assignment: owner::Assignment
});
body!(Approve {
    assignment: owner::Assignment,
    fingerprint: String,
    digest: String
});
body!(Device { node: String });
body!(Revoke {
    node: String,
    confirm: String,
    digest: String
});
body!(RequestId { request_id: String });
body!(Reject {
    request_id: String,
    confirm: String
});
body!(Disable {
    node: String,
    confirm: String
});
body!(Publication {
    manifest: String,
    grant: Option<String>,
    digest: Option<String>
});

fn unique() -> Result<String> {
    let mut bytes = [0; 16];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| anyhow::anyhow!("OS entropy unavailable"))?;
    Ok(hex::encode(bytes))
}

fn export(state: &Store, dir: &Path) -> Result<Value> {
    store::check_private_dir(dir)?;
    let m = state.data.issued.as_ref().context("no signed manifest")?;
    let suffix = format!("{}-{}.json", m.generation, unique()?);
    let manifest = format!("manifest-{suffix}");
    let grant = state
        .data
        .issued_grant
        .as_ref()
        .map(|_| format!("grant-{suffix}"));
    if let Some(file) = &grant {
        owner::export_approval(state, &dir.join(&manifest), &dir.join(file))?;
    } else {
        store::new_secret_file(&dir.join(&manifest), &store::document(m)?)?;
    }
    Ok(json!({"manifest":manifest,"grant":grant,"generation":m.generation}))
}

impl Session {
    pub(super) fn owner(path: &Path, origin: String, outbox: PathBuf) -> Result<Self> {
        let state = Store::view(path)?;
        Baseline::read(&state, Role::Owner)?;
        management::check_origin(&origin)?;
        if !outbox.try_exists()? {
            store::create_dir(&outbox)?;
        }
        store::check_private_dir(&outbox)?;
        let private = path.canonicalize()?;
        let dest = outbox.canonicalize()?;
        ensure!(
            !dest.starts_with(&private) && !private.starts_with(&dest),
            "outbox must be separate from owner state"
        );
        Ok(Self {
            started: Instant::now(),
            path: path.to_owned(),
            pin: pin(&state)?,
            mode: Mode::Owner { origin, outbox },
        })
    }

    pub(super) fn publisher(
        path: &Path,
        config: &Path,
        organization: Option<String>,
    ) -> Result<Self> {
        let state = Store::view(path)?;
        Baseline::read(&state, Role::Renew)?;
        let service = Publisher::open(
            config,
            organization,
            &management::OwnerKeys::from_state(&state)?,
        )?;
        if service.organization.is_some() {
            service.overview(&state.data.network)?;
        }
        Ok(Self {
            started: Instant::now(),
            path: path.to_owned(),
            pin: pin(&state)?,
            mode: Mode::Publisher(service),
        })
    }

    pub(super) fn request(&self, method: &str, url: &str, body: &[u8]) -> Http<Value> {
        let path = &self.path;
        if self.started.elapsed() >= TIME_LIMIT {
            return Err(Error::Unauthorized);
        }
        let (role, origin) = match &self.mode {
            Mode::Owner { origin, .. } => (Role::Owner, origin),
            Mode::Publisher(p) => (Role::Renew, &p.origin),
        };
        // The writer lock spans the second validation, signing and durable
        // commit. Concurrent tabs cannot both commit a stale review.
        let mut state = if method == "POST" {
            Store::open(path).map_err(|_| BUSY)?
        } else {
            Store::view(path).map_err(|_| Error::Unavailable)?
        };
        if pin(&state).map_err(|_| Error::Unavailable)? != self.pin {
            return Err(Error::Forbidden);
        }
        let b = Baseline::read(&state, role).map_err(|_| Error::Unavailable)?;
        if url == "/api/admin" && method == "GET" {
            let nodes: Vec<_> = b
                .network
                .nodes
                .iter()
                .map(|n| {
                    json!({
                        "id":n.id,"ip":n.ip,"groups":n.groups,"endpoint":n.endpoint,
                        "fingerprint":auto::identity_fingerprint(n)
                    })
                })
                .collect();
            let mut summary = json!({"role":if role==Role::Owner{"owner"}else{"publisher"},
                "organization":null,"receipts":[],"admins":[],"audit":[],"actor":null,
                "network":state.data.network,"generation":b.generation,"digest":b.digest,
                "expires":b.expires,"nodes":nodes,"origin":origin,"pending":[],"credentials":[],
                "path_policy":b.policy,"cidr":b.network.cidr,"remote":null,
                "remaining":(TIME_LIMIT.saturating_sub(self.started.elapsed())).as_secs()});
            if let Mode::Publisher(service) = &self.mode {
                summary["organization"] = json!(service.organization);
                if let Ok(remote) = service.overview(&state.data.network) {
                    summary["admins"] = json!(remote.admins);
                    summary["audit"] = json!(remote.audit);
                    summary["receipts"] = json!(remote.receipts);
                    summary["actor"] = json!(remote.actor);
                    summary["pending"] = json!(remote.pending);
                    summary["credentials"] = json!(remote.credentials);
                    summary["remote"] = json!({"generation":remote.generation,"expires":remote.lease_expires,
                        "current":remote.manifest_hash==b.digest && remote.generation==b.generation});
                }
            }
            return Ok(summary);
        }
        if method != "POST" {
            return Err(Error::Method);
        }
        let action = url.strip_prefix("/api/admin/").ok_or(Error::Unknown)?;
        if action == "permissions" {
            let d = Device::read(body, &b.digest)?;
            b.network.node(&d.node).map_err(|_| Error::Bad)?;
            let mut empty = b.network.clone();
            empty.policy.rules.clear();
            let mut changes = access_changes(&empty, &b.network).map_err(|_| Error::Invalid)?;
            changes.retain(|c| c.src == d.node || c.dst == d.node);
            return Ok(json!({"node":d.node,"changes":changes}));
        }
        match &self.mode {
            Mode::Owner { outbox, .. } => {
                owner_action(&mut state, &b, action, body, origin, outbox)
            }
            Mode::Publisher(service) => publisher_action(&mut state, &b, action, body, service),
        }
    }
}

fn owner_action(
    state: &mut Store,
    b: &Baseline,
    action: &str,
    body: &[u8],
    origin: &str,
    dir: &Path,
) -> Http<Value> {
    store::check_private_dir(dir).map_err(|_| Error::Unavailable)?;
    match action {
        "invite" => {
            let i = Invite::read(body, &b.digest)?;
            if !(1..=600).contains(&i.ttl) {
                return Err(Error::Bad);
            }
            let file = format!("{}.invite", unique().map_err(|_| Error::Unavailable)?);
            let mut result = owner::issue_invite(state, origin, &i.node, i.ttl, &dir.join(&file))
                .map_err(|_| INVITATION)?;
            result["file"] = json!(file);
            Ok(result)
        }
        "join-review" => JoinReview::read(body, &b.digest)?
            .assignment
            .preview(state, origin)
            .map_err(|_| MISMATCH),
        "approve" => {
            let a = Approve::read(body, &b.digest)?;
            a.assignment
                .commit(state, origin, &a.fingerprint, &a.digest)
                .map_err(|_| MISMATCH)?;
            export(state, dir).map_err(|_| WRITE)
        }
        "revoke-review" => {
            let d = Device::read(body, &b.digest)?;
            owner::revoke_preview(state, &d.node).map_err(|_| REMOVAL)
        }
        "revoke" => {
            let d = Revoke::read(body, &b.digest)?;
            if d.node != d.confirm {
                return Err(Error::Forbidden);
            }
            owner::revoke(state, &d.node, &d.digest).map_err(|_| Error::Stale)?;
            export(state, dir).map_err(|_| WRITE)
        }
        "export" => {
            Current::read(body, &b.digest)?;
            export(state, dir).map_err(|_| WRITE)
        }
        _ => Err(Error::Forbidden),
    }
}

fn publisher_action(
    state: &mut Store,
    b: &Baseline,
    action: &str,
    body: &[u8],
    p: &Publisher,
) -> Http<Value> {
    // Recheck the pinned scope before any management request, even if the
    // local UI hasn't refreshed since a Worker reconfiguration.
    if matches!(action, "fetch" | "reject" | "disable") {
        let current = p.overview(&state.data.network).map_err(|_| SERVICE)?;
        if current.manifest_hash != b.digest || current.generation != b.generation {
            return Err(Error::Stale);
        }
    }
    match action {
        "fetch" => {
            let d = RequestId::read(body, &b.digest)?;
            p.fetch(state, &d.request_id).map_err(|_| MISMATCH)
        }
        "reject" => {
            let d = Reject::read(body, &b.digest)?;
            let app = p.fetch(state, &d.request_id).map_err(|_| MISMATCH)?;
            if app["invite"]["node"] != d.confirm || b.network.node(&d.confirm).is_ok() {
                return Err(Error::Forbidden);
            }
            p.reject(&d.request_id).map_err(|_| SERVICE)?;
            Ok(json!({"status":"rejected"}))
        }
        "disable" => {
            let d = Disable::read(body, &b.digest)?;
            if d.node != d.confirm || b.network.node(&d.node).is_err() {
                return Err(Error::Forbidden);
            }
            p.disable(&state.data.network, b.generation, &b.digest, &d.node)
                .map_err(|_| SERVICE)?;
            Ok(json!({"status":"disabled"}))
        }
        "publish-review" | "publish" => {
            let input = Publication::read(body, &b.digest)?;
            let draft = Delivery::check(state, b, &input).map_err(|_| PUBLICATION)?;
            if action == "publish-review" {
                if input.digest.is_some() {
                    return Err(Error::Bad);
                }
                return Ok(draft.review);
            }
            if input.digest.as_deref() != Some(&draft.digest) {
                return Err(Error::Stale);
            }
            draft.publish(state, p)
        }
        _ => Err(Error::Forbidden),
    }
}

struct Delivery {
    manifest: Manifest,
    grant: Option<Grant>,
    digest: String,
    review: Value,
    retry: bool,
    node: String,
    previous: Manifest,
    previous_hash: String,
    ttl: u64,
}

impl Delivery {
    fn check(state: &Store, b: &Baseline, input: &Publication) -> Result<Self> {
        let manifest: Manifest = serde_json::from_str(&input.manifest)?;
        store::document(&manifest)?;
        let hash = verified_hash(state, &manifest)?;
        let prior = &state
            .data
            .accepted
            .as_ref()
            .context("missing signed lease")?
            .snapshot;
        let retry = manifest == prior.manifest;
        let previous = if retry {
            state
                .data
                .publication_base
                .as_ref()
                .context("no interrupted publication")?
        } else {
            &prior.manifest
        };
        let previous_hash = verified_hash(state, previous)?;
        let ttl = prior
            .lease
            .expires
            .checked_sub(prior.lease.issued)
            .context("invalid lease duration")?;
        let grant: Option<Grant> = input
            .grant
            .as_ref()
            .map(|text| serde_json::from_str(text))
            .transpose()?;
        if let Some(g) = &grant {
            g.verify_manifest(state, &manifest, &hash)?;
        }
        let mut expected = auto::Config::parse(&previous.payload)?;
        let cfg = auto::Config::parse(&manifest.payload)?;
        let mut removed_rules = Vec::new();
        let mut removed_peer_relay = false;
        ensure!(
            manifest.generation == previous.generation + 1
                && manifest.renew_pub == previous.renew_pub
                && manifest.renew_pq == previous.renew_pq
                && manifest.issued >= previous.issued
                && manifest.expires <= previous.expires,
            "invalid membership generation"
        );
        let changes = access_changes(&expected.network, &cfg.network)?;
        let (action, node) = if grant.is_some() {
            let new = cfg.network.nodes.last().context("missing applicant")?;
            expected.network.nodes.push(new.clone());
            ("add", new.clone())
        } else {
            let old = expected
                .network
                .nodes
                .iter()
                .find(|n| cfg.network.node(&n.id).is_err())
                .context("missing removal")?
                .clone();
            (removed_rules, removed_peer_relay) = owner::remove_member(&mut expected, &old.id)?;
            ("remove", old)
        };
        // Preserve every other signed field, including the path policy and
        // the order of all surviving first-match rules.
        ensure!(
            owner::payload(&expected)? == manifest.payload,
            "unexpected policy change"
        );

        let digest = hex::encode(Sha256::digest(serde_json::to_vec(&(
            "nagiori/v3/publication-review/1",
            &b.digest,
            b.expires,
            &previous_hash,
            &hash,
            &grant,
            ttl,
        ))?));
        let fingerprint = grant
            .as_ref()
            .map(|g| g.fingerprint.clone())
            .unwrap_or_else(|| auto::identity_fingerprint(&node));
        let review = json!({
            "generation":manifest.generation,"digest":digest,"action":action,
            "retry":retry,"lease_expires":retry.then_some(prior.lease.expires),
            "node":node.id,"ip":node.ip,"groups":node.groups,"endpoint":node.endpoint,
            "request_id":grant.as_ref().map(|g|&g.request_id),"fingerprint":fingerprint,
            "expires":manifest.expires,"lease_seconds":ttl,"removed_rules":removed_rules,
            "removed_peer_relay":removed_peer_relay,"changes":changes
        });
        Ok(Self {
            manifest,
            grant,
            digest,
            review,
            retry,
            node: node.id,
            previous: previous.clone(),
            previous_hash,
            ttl,
        })
    }

    fn publish(self, state: &mut Store, p: &Publisher) -> Http<Value> {
        let remote = p.overview(&state.data.network).map_err(|_| SERVICE)?;
        let current = &state.data.accepted.as_ref().ok_or(Error::Unavailable)?.mark;
        let already_published = self.retry
            && remote.generation == current.generation
            && remote.manifest_hash == current.manifest_hash;
        if !already_published
            && (remote.generation != self.previous.generation
                || remote.manifest_hash != self.previous_hash)
        {
            return Err(Error::Stale);
        }
        if let Some(g) = &self.grant {
            if !remote.pending.iter().any(|a| {
                a.request_id == g.request_id
                    && a.fingerprint == g.fingerprint
                    && a.generation == self.previous.generation
                    && self.node == a.node
            }) {
                return Err(Error::Management(
                    INVALID,
                    "Application no longer pending. Check active certificates and device status.",
                ));
            }
        }
        if !self.retry {
            state
                .renew_with_base(self.manifest, self.ttl, Some(self.previous))
                .map_err(|_| PUBLICATION)?;
        }
        // Keep the durable high-water mark even if the HTTPS response is
        // lost. Retrying the identical files sends the same signed lease.
        let a = state.data.accepted.as_ref().ok_or(Error::Unavailable)?;
        if !already_published {
            p.publish(&a.snapshot).map_err(|_| UPLOAD)?;
        }
        if let Some(g) = self.grant {
            p.activate(&g).map_err(|_| ACTIVATION)?;
        }
        let generation = a.mark.generation;
        state.data.publication_base = None;
        state.save().map_err(|_| {
            Error::Management(
                UNAVAILABLE,
                "Published. Could not clear local retry state. Check device status.",
            )
        })?;
        Ok(json!({"generation":generation}))
    }
}
