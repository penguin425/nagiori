//! Offline owner operations. Derive the new membership from the last
//! verified signed config, never from an applicant-supplied draft.
use super::*;
use crate::auto;
use nagiori_policy::Node;
use serde_json::Value;
use std::collections::BTreeSet;
use std::net::{Ipv4Addr, SocketAddrV4};

pub(super) fn invite(
    state: &Path,
    origin: String,
    node: String,
    ttl: u64,
    out: &Path,
) -> Result<()> {
    let receipt = issue_invite(&Store::open(state)?, &origin, &node, ttl, out)?;
    println!("{receipt}");
    Ok(())
}

/// Only a protected local output file receives the secret. The receipt
/// is suitable for either CLI output or the owner's authenticated UI.
pub(crate) fn issue_invite(
    owner: &Store,
    origin: &str,
    node: &str,
    ttl: u64,
    out: &Path,
) -> Result<Value> {
    ensure!(
        owner.data.role == Role::Owner && owner.data.auto(),
        "expected v3 owner state"
    );
    store::check_node_id(node)?;
    ensure!((1..=600).contains(&ttl), "invalid invitation lifetime");
    let m = owner
        .data
        .issued
        .as_ref()
        .context("sign the initial v3 manifest first")?;
    let net = auto::Config::parse(&m.payload)?.network;
    ensure!(
        net.nodes.iter().all(|n| n.id != node),
        "node already exists"
    );
    let token = Token(nonce::<32>()?);
    let invite = Invite::new(owner, node.to_owned(), origin.to_owned(), ttl, &token.0)?;
    let bundle = Bundle {
        token,
        invite,
        owner_pub: owner.data.owner_pub.clone(),
        owner_pq: proof::owner_pq(owner)?.into(),
    };
    let pin = bundle.invite.pin(&bundle.owner_pub, &bundle.owner_pq)?;
    let private = Zeroizing::new(store::document(&bundle)?);
    ensure!(private.len() <= LIMIT, "invitation too large");
    store::new_secret_file(out, &private)?;
    Ok(
        json!({"owner_fingerprint":pin,"network":bundle.invite.network,
        "node":bundle.invite.node,"expires":bundle.invite.expires}),
    )
}

#[derive(clap::Args)]
pub(crate) struct Plan {
    #[arg(long)]
    state: PathBuf,
    #[arg(long)]
    application: PathBuf,
    /// New virtual IPv4 address.
    #[arg(long)]
    ip: Ipv4Addr,
    /// Signed IPv4 endpoint, including port.
    #[arg(long)]
    endpoint: SocketAddrV4,
    /// Repeat for each group. Group membership can expand access.
    #[arg(long = "group")]
    groups: Vec<String>,
}

// A console request contains a document and an assignment, never a path
// from the user's browser. No application can select its own permissions.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Assignment {
    pub(crate) application: String,
    pub(crate) ip: Ipv4Addr,
    pub(crate) endpoint: SocketAddrV4,
    pub(crate) groups: Vec<String>,
}

fn application(state: &Store, origin: Option<&str>, data: &[u8]) -> Result<Application> {
    checked_application(
        &state.data.network,
        origin,
        data,
        &state.data.owner_pub,
        proof::owner_pq(state)?,
    )
}

fn checked_application(
    network: &str,
    origin: Option<&str>,
    data: &[u8],
    ed: &str,
    pq: &str,
) -> Result<Application> {
    ensure!(data.len() <= LIMIT, "application too large");
    let app: Application = serde_json::from_slice(data)?;
    let i = &app.invite;
    ensure!(
        i.network == network && origin.is_none_or(|o| o == i.origin),
        "application belongs to another network or origin"
    );
    i.verify(ed, pq, false)?;
    app.verify()?;
    Ok(app)
}

/// Verify before handing the public application to the offline owner.
/// Only the owner can choose a new assignment and authorize membership.
pub(crate) fn verify_application(
    issuer: &Store,
    origin: &str,
    request_id: &str,
    data: &[u8],
) -> Result<Value> {
    ensure!(
        issuer.data.role == Role::Renew && issuer.data.auto(),
        "expected v3 renewal state"
    );
    let app = application(issuer, Some(origin), data)?;
    ensure!(app.request_id == request_id, "unexpected application ID");
    Ok(serde_json::to_value(app)?)
}

/// A team console has the verified public owner keys, never renewal state.
pub(crate) fn team_application(
    network: &str,
    origin: &str,
    data: &[u8],
    ed: &str,
    pq: &str,
    row: &crate::sync::management::Pending,
) -> Result<Value> {
    let app = checked_application(network, Some(origin), data, ed, pq)?;
    ensure!(
        app.request_id == row.request_id
            && app.invite.node == row.node
            && app.invite.generation == row.generation
            && app.fingerprint()? == row.fingerprint,
        "application changed since review"
    );
    Ok(serde_json::to_value(app)?)
}

struct Addition {
    config: auto::Config,
    request_id: String,
    fingerprint: String,
    digest: String,
    generation: u64,
}

pub(crate) fn payload(config: &auto::Config) -> Result<String> {
    auto::Config::encode(
        &config.network,
        config.rekey_seconds,
        config.relay,
        config.path_policy,
        config.peer_relay.clone(),
    )
}

impl Assignment {
    fn checked(&self, owner: &Store, origin: Option<&str>) -> Result<Addition> {
        ensure!(
            owner.data.role == Role::Owner && owner.data.auto(),
            "expected v3 owner state"
        );
        let app = application(owner, origin, self.application.as_bytes())?;
        let m = owner.data.issued.as_ref().context("no owner manifest")?;
        ensure!(
            app.invite.generation == m.generation
                && app.invite.manifest_hash == proof::manifest_hash(owner, m)?,
            "application belongs to a superseded generation"
        );
        let fingerprint = app.fingerprint()?;
        let mut config = auto::Config::parse(&m.payload)?;
        config.network.nodes.push(Node {
            id: app.invite.node,
            ip: self.ip,
            endpoint: Some(self.endpoint),
            groups: self.groups.clone(),
            public_key: app.public_key,
            auth_key: Some(app.auth_key),
            kem_key: None,
        });
        // Mirror the signing path including relay constraints and peer limits.
        let generation = m.generation + 1;
        let digest = hash(&serde_json::to_vec(&(
            "nagiori/v3/enrollment-review/1",
            &fingerprint,
            generation,
            payload(&config)?,
        ))?);
        Ok(Addition {
            config,
            request_id: app.request_id,
            fingerprint,
            digest,
            generation,
        })
    }

    pub(crate) fn preview(&self, owner: &Store, origin: &str) -> Result<Value> {
        self.checked(owner, Some(origin))?.preview(owner)
    }

    pub(crate) fn commit(
        &self,
        owner: &mut Store,
        origin: &str,
        fingerprint: &str,
        digest: &str,
    ) -> Result<()> {
        self.checked(owner, Some(origin))?
            .commit(owner, fingerprint, digest)
    }
}

impl Addition {
    fn preview(&self, owner: &Store) -> Result<Value> {
        let net = &self.config.network;
        let report = owner.preview_config(net)?;
        let node = net.nodes.last().context("missing applicant")?;
        Ok(json!({
            "network":owner.data.network,"generation":self.generation,"request_id":self.request_id,
            "fingerprint":self.fingerprint,"digest":self.digest,
            "node":node.id,"ip":node.ip,"endpoint":node.endpoint,"groups":node.groups,
            "path_policy":self.config.path_policy,"relay":self.config.relay,
            "peer_relay":self.config.peer_relay,"rekey_seconds":self.config.rekey_seconds,
            "changes":report.changes
        }))
    }

    fn commit(self, owner: &mut Store, fingerprint: &str, digest: &str) -> Result<()> {
        ensure!(
            fingerprint == self.fingerprint,
            "application fingerprint mismatch"
        );
        ensure!(digest == self.digest, "enrollment review digest mismatch");
        owner.issue_membership(self.config, Some((&self.request_id, &self.fingerprint)))
    }
}

impl Plan {
    fn checked(&self, owner: &Store) -> Result<Addition> {
        Assignment {
            application: String::from_utf8(store::read_bytes(&self.application)?)?,
            ip: self.ip,
            endpoint: self.endpoint,
            groups: self.groups.clone(),
        }
        .checked(owner, None)
    }

    pub(super) fn review(&self) -> Result<()> {
        let owner = Store::view(&self.state)?;
        let preview = self.checked(&owner)?.preview(&owner)?;
        println!("{}", serde_json::to_string_pretty(&preview)?);
        Ok(())
    }

    pub(super) fn approve(
        &self,
        fingerprint: &str,
        digest: &str,
        out: &Path,
        grant: &Path,
    ) -> Result<()> {
        let mut owner = Store::open(&self.state)?;
        let draft = self.checked(&owner)?;
        check_outputs(out, grant)?;
        let receipt = json!({"generation":draft.generation,"request_id":draft.request_id});
        draft.commit(&mut owner, fingerprint, digest)?;
        export_approval(&owner, out, grant)
            .context("generation committed, recover with export --out and --grant")?;
        println!("{receipt}");
        Ok(())
    }
}

// The signed baseline is the only source for removals. Recompute the
// complete change on commit, including first-match ACL effects.
struct Removal {
    config: auto::Config,
    digest: String,
    preview: Value,
}

/// The publisher independently rebuilds the same payload from its trusted
/// baseline. Re-encode to derive the payload version from the remaining grants.
pub(crate) fn remove_member(config: &mut auto::Config, node: &str) -> Result<(Vec<String>, bool)> {
    let net = &mut config.network;
    net.node(node)?;
    ensure!(
        net.nodes.len() > 2,
        "v3 requires at least two remaining nodes"
    );
    net.nodes.retain(|n| n.id != node);
    // A selector whose group disappeared cannot match any surviving node.
    // Removing just those rules avoids retaining invalid group references.
    let groups: BTreeSet<_> = net
        .nodes
        .iter()
        .flat_map(|n| n.groups.iter().map(String::as_str))
        .collect();
    let orphan = |selector: &str| {
        selector
            .strip_prefix("group:")
            .is_some_and(|g| !groups.contains(g))
    };
    let mut removed_rules = Vec::new();
    net.policy.rules.retain(|rule| {
        if orphan(&rule.src) || orphan(&rule.dst) {
            removed_rules.push(rule.id.clone());
            false
        } else {
            true
        }
    });
    let removed_peer_relay = config
        .peer_relay
        .as_ref()
        .is_some_and(|p| p.node == node || net.nodes.len() < 3);
    if removed_peer_relay {
        config.peer_relay = None;
    }
    Ok((removed_rules, removed_peer_relay))
}

fn removal(owner: &Store, node: &str) -> Result<Removal> {
    ensure!(
        owner.data.role == Role::Owner && owner.data.auto(),
        "expected v3 owner state"
    );
    let m = owner.data.issued.as_ref().context("no owner manifest")?;
    let baseline = proof::manifest_hash(owner, m)?;
    ensure!(m.generation < 9_007_199_254_740_991, "generation exhausted");
    let mut config = auto::Config::parse(&m.payload)?;
    let removed = config.network.node(node)?.clone();
    let (removed_rules, removed_peer_relay) = remove_member(&mut config, node)?;
    let generation = m.generation + 1;
    let fingerprint = auto::identity_fingerprint(&removed);
    let digest = hash(&serde_json::to_vec(&(
        "nagiori/v3/revocation-review/1",
        &owner.data.network,
        &baseline,
        generation,
        node,
        &fingerprint,
        payload(&config)?,
    ))?);
    let changes = owner.preview_config(&config.network)?.changes;
    ensure!(
        changes
            .iter()
            .all(|c| !c.granted && (c.src == node || c.dst == node)),
        "unexpected permission change during revocation"
    );
    let preview = json!({
        "network":owner.data.network,"node":node,"fingerprint":fingerprint,
        "digest":digest,"generation":generation,"ip":removed.ip,
        "endpoint":removed.endpoint,"groups":removed.groups,
        "changes":changes,"removed_rules":removed_rules,"removed_peer_relay":removed_peer_relay,
        "relay":config.relay,"path_policy":config.path_policy,"peer_relay":config.peer_relay
    });
    Ok(Removal {
        config,
        digest,
        preview,
    })
}

pub(crate) fn revoke_preview(owner: &Store, node: &str) -> Result<Value> {
    Ok(removal(owner, node)?.preview)
}

pub(crate) fn revoke(owner: &mut Store, node: &str, digest: &str) -> Result<()> {
    let draft = removal(owner, node)?;
    ensure!(draft.digest == digest, "revocation review digest mismatch");
    owner.issue_membership(draft.config, None)
}

fn check_outputs(out: &Path, grant: &Path) -> Result<()> {
    for path in [out, grant] {
        store::check_publish_path(path)?;
        ensure!(
            !path.try_exists()?,
            "use new files for the manifest and grant"
        );
    }
    ensure!(
        out != grant,
        "manifest and grant require different output files"
    );
    Ok(())
}

pub(crate) fn export_approval(owner: &Store, out: &Path, grant: &Path) -> Result<()> {
    check_outputs(out, grant)?;
    ensure!(owner.data.role == Role::Owner, "expected owner state");
    let permit = owner
        .data
        .issued_grant
        .as_ref()
        .context("no enrollment grant for this generation")?;
    new_json(out, owner.data.issued.as_ref().context("no manifest")?)?;
    new_json(grant, permit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auto::{PathPolicy, PeerRelay};
    use crate::pq::Mode;

    #[test]
    fn approval_checks_origin_proofs_assignment_and_generation() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let lab = tmp.path().join("lab");
        crate::demo(&lab, None, Mode::Auto, None, None, None, None)?;
        let mut owner = Store::open(&lab.join("owner"))?;
        let publisher = Store::open(&lab.join("renew"))?;
        let stale = revoke_preview(&owner, "server")?;
        let origin = "https://example.invalid";
        let other = "https://other.invalid";
        let out = lab.join("invite");
        assert!(issue_invite(&publisher, origin, "tablet", 60, &out).is_err());
        assert!(issue_invite(&owner, origin, "tablet", u64::MAX, &out).is_err());
        assert!(issue_invite(&owner, origin, "laptop", 60, &out).is_err());
        let receipt = issue_invite(&owner, origin, "tablet", 600, &out)?;
        let Bundle {
            token,
            invite,
            owner_pub,
            owner_pq,
        } = read_invite(&out)?;
        assert!(!receipt.to_string().contains(&token.0));
        assert_eq!(
            receipt["owner_fingerprint"],
            invite.pin(&owner_pub, &owner_pq)?
        );
        let pending = Enrollment {
            origin: origin.into(),
            certificate: "3".repeat(64),
            digest: invite.digest.clone(),
            request_id: "a".repeat(32),
            generation: invite.generation,
            manifest_hash: invite.manifest_hash.clone(),
            fingerprint: None,
            verified: None,
        };
        let path = lab.join("tablet");
        store::init_with_enrollment(
            &path,
            Role::Node,
            &invite.network,
            Some(&owner_pub),
            Some(invite.node.clone()),
            Mode::Auto,
            Some(&owner_pq),
            Some(pending),
        )?;
        let app = Application::new(&Store::open(&path)?, invite)?;
        let id = &app.request_id;
        let fp = app.fingerprint()?;
        let bytes = store::document(&app)?;
        assert!(verify_application(&publisher, other, id, &bytes).is_err());
        assert!(verify_application(&publisher, origin, &"b".repeat(32), &bytes).is_err());
        let public = verify_application(&publisher, origin, id, &bytes)?;
        assert_eq!(public, serde_json::to_value(&app)?);
        let mut changed = public.clone();
        changed["certificate"] = "4".repeat(64).into();
        assert!(verify_application(&publisher, origin, id, &store::document(&changed)?).is_err());
        let mut assignment = Assignment {
            application: public.to_string(),
            ip: "10.250.0.6".parse()?,
            endpoint: "127.0.0.1:51104".parse()?,
            groups: vec!["users".into()],
        };
        assert!(assignment.preview(&owner, other).is_err());
        let review = assignment.preview(&owner, origin)?;
        let digest = review["digest"].as_str().unwrap();
        assert_eq!(review["request_id"], *id);
        assert_eq!(review["fingerprint"], fp);
        assert!(assignment
            .commit(&mut owner, origin, digest, digest)
            .is_err());
        assignment.groups = vec!["trusted".into()];
        assert!(assignment.commit(&mut owner, origin, &fp, digest).is_err());
        assignment.groups = vec!["users".into()];
        assignment.commit(&mut owner, origin, &fp, digest)?;
        assert!(assignment.commit(&mut owner, origin, &fp, digest).is_err());
        let grant = owner.data.issued_grant.as_ref().unwrap();
        let next = owner.data.issued.as_ref().unwrap();
        grant.verify_manifest(&publisher, next, &proof::manifest_hash(&publisher, next)?)?;
        assert!(grant.verify_manifest(&publisher, next, digest).is_err());
        assert!(revoke(&mut owner, "server", stale["digest"].as_str().unwrap()).is_err());
        let removal = revoke_preview(&owner, "tablet")?;
        assert_eq!(removal["removed_rules"], json!([]));
        revoke(&mut owner, "tablet", removal["digest"].as_str().unwrap())?;
        assert!(owner.data.issued_grant.is_none());
        Ok(())
    }

    #[test]
    fn removal_revokes_only_reviewed_node_and_orphan_rules() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let lab = tmp.path().join("lab");
        crate::demo(
            &lab,
            None,
            Mode::Auto,
            Some(30),
            None,
            Some(PathPolicy::DirectOnly),
            None,
        )?;
        let mut owner = Store::open(&lab.join("owner"))?;
        let mut publisher = Store::open(&lab.join("renew"))?;
        let original = owner.data.issued.clone().unwrap();
        assert!(revoke_preview(&publisher, "laptop").is_err());
        assert!(revoke_preview(&owner, "unknown").is_err());
        let laptop = revoke_preview(&owner, "laptop")?;
        assert_eq!(laptop["removed_rules"], json!(["udp-test"]));
        assert_eq!(laptop["ip"], "10.250.0.3");
        let changes = laptop["changes"].as_array().unwrap();
        assert!(!changes.is_empty());
        assert!(changes.iter().all(|c| c["granted"] == false));
        let digest = laptop["digest"].as_str().unwrap();
        assert!(revoke(&mut owner, "admin", digest).is_err());
        revoke(&mut owner, "laptop", digest)?;
        let current = owner.data.issued.as_ref().unwrap();
        assert_eq!(current.generation, original.generation + 1);
        assert_eq!(current.renew_pub, original.renew_pub);
        assert_eq!(current.renew_pq, original.renew_pq);
        assert_eq!(current.expires, original.expires);
        publisher.renew(current.clone(), 300)?;
        let config = auto::Config::parse(&current.payload)?;
        assert_eq!(config.path_policy, Some(PathPolicy::DirectOnly));
        assert_eq!(config.rekey_seconds, 30);
        assert!(config.network.node("laptop").is_err());
        assert_eq!(config.network.policy.rules.len(), 3);
        assert!(revoke_preview(&owner, "admin").is_err());
        // The old address remains bound to the removed device.
        let mut reused = auto::Config::parse(&original.payload)?;
        let laptop = reused
            .network
            .nodes
            .iter_mut()
            .find(|n| n.id == "laptop")
            .unwrap();
        laptop.id = "another".into();
        assert!(owner.issue_membership(reused, None).is_err());
        owner.data.issued = Some(original);
        owner.data.issued.as_mut().unwrap().signature = "0".repeat(128);
        assert!(revoke_preview(&owner, "laptop").is_err());
        Ok(())
    }

    #[test]
    fn removal_retires_peer_relay_without_changing_path_policy() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let lab = tmp.path().join("lab");
        let relay = Some("192.0.2.1:52200".parse()?);
        let policy = Some(PathPolicy::Adaptive);
        let host = PeerRelay {
            node: "admin".into(),
            bytes_per_second: 1048576,
        };
        crate::demo(
            &lab,
            Some("192.0.2.0".parse()?),
            Mode::Auto,
            None,
            relay,
            policy,
            Some(host),
        )?;
        let mut owner = Store::open(&lab.join("owner"))?;
        assert_eq!(
            revoke_preview(&owner, "laptop")?["removed_peer_relay"],
            true
        );
        let review = revoke_preview(&owner, "admin")?;
        assert_eq!(review["removed_peer_relay"], true);
        revoke(&mut owner, "admin", review["digest"].as_str().unwrap())?;
        let config = auto::Config::parse(&owner.data.issued.as_ref().unwrap().payload)?;
        assert_eq!(config.path_policy, policy);
        assert_eq!(config.relay, relay);
        assert_eq!(config.peer_relay, None);
        assert_eq!(config.payload_version, Some(4));
        assert!(revoke_preview(&owner, "server").is_err());
        Ok(())
    }
}
