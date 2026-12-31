//! Remote management uses a dedicated certificate and public owner pins.
//! This module never opens a state directory or a signing key.
use super::*;
use management::{Overview, OwnerKeys, TeamRole};

pub(in crate::console) struct Team {
    started: Instant,
    network: String,
    keys: OwnerKeys,
    service: Publisher,
}

body!(GrantRole {
    fingerprint:String,
    previous:Option<TeamRole>,
    role:TeamRole,
    confirm:String
});
body!(Retire {
    fingerprint: String,
    previous: TeamRole,
    confirm: String
});

impl Team {
    pub(in crate::console) fn open(
        config: &Path,
        organization: String,
        network: String,
        owner_keys: &Path,
    ) -> Result<Self> {
        let keys: OwnerKeys = store::read_json(owner_keys)?;
        let service = Publisher::open_team(config, organization, &network, &keys)?;
        Ok(Self {
            started: Instant::now(),
            network,
            keys,
            service,
        })
    }

    pub(in crate::console) fn request(&self, method: &str, url: &str, body: &[u8]) -> Http<Value> {
        if self.started.elapsed() >= TIME_LIMIT {
            return Err(Error::Unauthorized);
        }
        let p = &self.service;
        let role = p.role.ok_or(Error::Forbidden)?;
        let v = p.overview(&self.network).map_err(|_| Error::Forbidden)?;
        if url == "/api/admin" && method == "GET" {
            return Ok(json!({
                "organization":p.organization,"network":self.network,"origin":p.origin,"role":role,
                "actor":v.actor,"admins":v.admins,"audit":v.audit,"nodes":[],
                "generation":v.generation,"digest":v.manifest_hash,"expires":v.lease_expires,
                "pending":v.pending,"credentials":v.credentials,"receipts":v.receipts,
                "remote":{"generation":v.generation,"expires":v.lease_expires,"current":true},
                "remaining":TIME_LIMIT.saturating_sub(self.started.elapsed()).as_secs()
            }));
        }
        if method != "POST" {
            return Err(Error::Method);
        }
        if role == TeamRole::Viewer {
            return Err(Error::Forbidden);
        }
        let base = &v.manifest_hash;
        match url {
            "/api/admin/fetch" => {
                let d = RequestId::read(body, base)?;
                let row = v
                    .pending
                    .iter()
                    .find(|a| a.request_id == d.request_id)
                    .ok_or(Error::Stale)?;
                p.team_fetch(&self.network, &self.keys, row)
                    .map_err(|_| MISMATCH)
            }
            "/api/admin/reject" => {
                let d = Reject::read(body, base)?;
                let row = v
                    .pending
                    .iter()
                    .find(|a| a.request_id == d.request_id)
                    .ok_or(Error::Stale)?;
                if row.node != d.confirm || v.credentials.iter().any(|c| c.node == row.node) {
                    return Err(Error::Forbidden);
                }
                p.team_fetch(&self.network, &self.keys, row)
                    .map_err(|_| MISMATCH)?;
                p.reject(&d.request_id).map_err(|_| SERVICE)?;
                Ok(json!({"status":"rejected"}))
            }
            "/api/admin/disable" => {
                let d = Disable::read(body, base)?;
                if d.node != d.confirm || !v.credentials.iter().any(|c| c.node == d.node) {
                    return Err(Error::Forbidden);
                }
                p.disable(&self.network, v.generation, base, &d.node)
                    .map_err(|_| SERVICE)?;
                Ok(json!({"status":"disabled"}))
            }
            "/api/admin/role" if role == TeamRole::Administrator => {
                let d = GrantRole::read(body, base)?;
                self.change(&v, &d.fingerprint, &d.confirm, d.previous, Some(d.role))
            }
            "/api/admin/retire" if role == TeamRole::Administrator => {
                let d = Retire::read(body, base)?;
                self.change(&v, &d.fingerprint, &d.confirm, Some(d.previous), None)
            }
            _ => Err(Error::Forbidden),
        }
    }

    fn change(
        &self,
        view: &Overview,
        fingerprint: &str,
        confirm: &str,
        previous: Option<TeamRole>,
        next: Option<TeamRole>,
    ) -> Http<Value> {
        if fingerprint != confirm || view.actor.as_deref() == Some(fingerprint) {
            return Err(Error::Forbidden);
        }
        if fingerprint.len() != 64
            || !fingerprint
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
            || next == previous
        {
            return Err(Error::Bad);
        }
        let member = view.admins.iter().find(|m| m.fingerprint == fingerprint);
        if member.is_some_and(|m| !m.active) || member.map(|m| m.role) != previous {
            return Err(Error::Stale);
        }
        self.service
            .update_role(view, fingerprint, previous, next)
            .map_err(|_| SERVICE)?;
        Ok(json!({"status":if next.is_some(){"assigned"}else{"retired"}}))
    }
}
