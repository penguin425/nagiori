//! mTLS delivery for already-enrolled v3 nodes. A WS hint has no authority:
//! only a complete, independently verified snapshot can change the engine.
pub(crate) mod enroll;
pub(crate) mod management;
mod request;
mod transport;

use crate::store::{self, Accepted, Role, Store};
use anyhow::{bail, ensure, Context, Result};
use nagiori_policy::Network;
use rand_core::{OsRng, RngCore};
use serde::Deserialize;
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    sync::mpsc::{self, Receiver, SyncSender, TryRecvError},
    thread,
    time::{Duration, Instant},
};
use transport::{Client, Response};

const DOCUMENT_LIMIT: usize = 1024 * 1024;
const REQUESTS_LIMIT: usize = 270 * 1024;

#[derive(Deserialize, Default, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Notifications {
    #[default]
    Poll,
    Websocket,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    origin: String,
    ca: Option<PathBuf>,
    cert: PathBuf,
    key: PathBuf,
    #[serde(default)]
    notifications: Notifications,
    interval_seconds: Option<u64>,
    #[serde(default)]
    report_status: bool,
    admin_token_file: Option<PathBuf>,
}

impl Config {
    fn open(file: &Path) -> Result<(Self, Client)> {
        let cfg: Self = store::read_json(file)?;
        let interval = cfg.interval_seconds.unwrap_or(60);
        ensure!(
            (5..=120).contains(&interval),
            "interval_seconds must be 5..=120"
        );
        let dir = file.parent().context("invalid config filename")?;
        let mut client = Client::new(
            &cfg.origin,
            cfg.ca.as_ref().map(|p| dir.join(p)).as_deref(),
            &dir.join(&cfg.cert),
            &dir.join(&cfg.key),
        )?;
        client.admin_token_file = cfg.admin_token_file.as_ref().map(|file| dir.join(file));
        Ok((cfg, client))
    }
}

fn post(config: &Path, path: &str, body: &[u8]) -> Result<()> {
    let (_, client) = Config::open(config)?;
    let response = client.request(path, Some(body), None, 4096)?;
    ensure!(
        matches!(response.status, 200 | 204),
        "control API returned HTTP {}",
        response.status
    );
    Ok(())
}

pub fn publish(state: &Path, config: &Path, enrollment: Option<&Path>) -> Result<()> {
    let issuer = Store::view(state)?;
    ensure!(
        issuer.data.role == Role::Renew && issuer.data.auto(),
        "expected a v3 renewal state"
    );
    let snapshot = &issuer
        .data
        .accepted
        .as_ref()
        .context("run renew first")?
        .snapshot;
    let (accepted, _) = issuer.validate(snapshot.clone())?;
    let grant = enrollment
        .map(|path| {
            let grant: enroll::Grant = store::read_json(path)?;
            grant.verify(&issuer, &accepted.mark)?;
            store::document(&grant)
        })
        .transpose()?;
    post(config, "/v1/publish", &store::document(snapshot)?)?;
    eprintln!("published generation={}", snapshot.manifest.generation);
    if let Some(body) = grant {
        post(config, "/v1/enroll", &body)
            .context("snapshot published, enrollment activation failed")?;
        eprintln!("enrollment activated");
    }
    Ok(())
}

pub fn send(state: &Path, config: &Path, peer: &str, protocol: &str, port: u16) -> Result<()> {
    let signed = request::sign(state, peer, protocol, port)?;
    post(config, "/v1/requests", &signed)?;
    eprintln!("connection request submitted");
    Ok(())
}

// There is never a backlog of duplicates to drain. Reconnect also wakes the
// ordinary poller, because a change could have happened during the outage.
fn listen(client: Client, wake: SyncSender<()>) {
    let mut backoff = 1;
    loop {
        let started = Instant::now();
        let _ = client.events(|| {
            let _ = wake.try_send(());
        });
        if started.elapsed() >= Duration::from_secs(60) {
            backoff = 1;
        }
        eprintln!("notification stream unavailable; polling continues");
        thread::sleep(Duration::from_secs(backoff));
        backoff = (backoff * 2).min(60);
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Index {
    snapshot_etag: String,
    requests: Box<RawValue>,
}

pub(crate) enum Event {
    Update {
        snapshot: Option<Vec<u8>>,
        requests: Box<RawValue>,
        reply: SyncSender<bool>,
    },
    Denied,
    Unavailable,
}

#[derive(Default)]
struct Cache {
    index: Option<String>,
    snapshot: Option<String>,
    receipt_due: bool,
}

fn strong_value(tag: &str) -> &str {
    tag.strip_prefix("W/").unwrap_or(tag)
}

fn checked_etag(response: &Response) -> Result<String> {
    // Intermediaries may weaken an ETag. Require the original content digest.
    let digest = format!("\"{}\"", hex::encode(Sha256::digest(&response.body)));
    let tag = response.etag.as_deref().context("missing ETag")?;
    ensure!(strong_value(tag) == digest, "inconsistent ETag");
    Ok(digest)
}

// One conditional GET for an unchanged polling interval. A second one only
// when the signed document changed. A publication between GETs retries the
// pair, so a notification is never evaluated against the wrong generation.
fn poll(client: &Client, tx: &SyncSender<Event>, cache: &mut Cache) -> Result<bool> {
    let response = client.request("/v1/sync", None, cache.index.as_deref(), REQUESTS_LIMIT)?;
    match response.status {
        401 | 403 => return Ok(false),
        304 if cache.index.is_some()
            && response
                .etag
                .as_ref()
                .is_none_or(|e| Some(strong_value(e)) == cache.index.as_deref()) =>
        {
            return Ok(true)
        }
        200 => {}
        _ => bail!("failed to fetch sync index"),
    }
    let index_tag = checked_etag(&response)?;
    let index: Index = serde_json::from_slice(&response.body)?;
    let snapshot = if cache.snapshot.as_ref() != Some(&index.snapshot_etag) {
        let doc = client.request(
            "/v1/snapshot",
            None,
            cache.snapshot.as_deref(),
            DOCUMENT_LIMIT,
        )?;
        if matches!(doc.status, 401 | 403) {
            return Ok(false);
        }
        ensure!(
            doc.status == 200 && checked_etag(&doc)? == index.snapshot_etag,
            "snapshot changed during sync"
        );
        Some(doc.body)
    } else {
        None
    };
    // Cache neither ETag until the state owner has verified and applied it.
    let (reply, verified) = mpsc::sync_channel(1);
    tx.send(Event::Update {
        snapshot,
        requests: index.requests,
        reply,
    })?;
    ensure!(verified.recv()?, "rejected update");
    cache.receipt_due |= cache.snapshot.as_ref() != Some(&index.snapshot_etag);
    cache.snapshot = Some(index.snapshot_etag);
    cache.index = Some(index_tag);
    Ok(true)
}

// A report is opt-in and carries only the exact verified snapshot ETag.
// Keep one outstanding report across network errors. A newer snapshot
// supersedes it. A receipt never changes local authorization or expiry.
fn report(client: &Client, cache: &mut Cache) -> Result<bool> {
    if !cache.receipt_due {
        return Ok(true);
    }
    let tag = cache
        .snapshot
        .as_ref()
        .context("missing accepted snapshot")?;
    let body = serde_json::to_vec(&serde_json::json!({"snapshot_etag":tag}))?;
    match client
        .request("/v1/applied", Some(&body), None, 1024)?
        .status
    {
        204 => {
            cache.receipt_due = false;
            Ok(true)
        }
        401 | 403 => Ok(false),
        _ => bail!("device report not accepted"),
    }
}

fn run(client: Client, cfg: Config, once: bool, tx: SyncSender<Event>) -> bool {
    let (wake, hints) = mpsc::sync_channel(1);
    if !once && cfg.notifications == Notifications::Websocket {
        let listener = client.clone();
        let signal = wake.clone();
        thread::spawn(move || listen(listener, signal));
    }
    let interval = cfg.interval_seconds.unwrap_or(60);
    let mut cache = Cache::default();
    let mut backoff = 1;
    loop {
        let started = Instant::now();
        let result = poll(&client, &tx, &mut cache).and_then(|active| {
            if active && cfg.report_status {
                report(&client, &mut cache)
            } else {
                Ok(active)
            }
        });
        match result {
            Ok(false) => {
                let _ = tx.send(Event::Denied);
                return false;
            }
            Err(_) => {
                if tx.send(Event::Unavailable).is_err() || once {
                    return false;
                }
                // Hints cannot bypass a failed fetch's retry delay.
                thread::sleep(Duration::from_secs(backoff));
                backoff = (backoff * 2).min(interval);
                continue;
            }
            Ok(true) if once => return true,
            Ok(true) => backoff = 1,
        }
        let jitter = u64::from(OsRng.next_u32()) % (interval * 100);
        let wait = Duration::from_secs(interval) + Duration::from_millis(jitter);
        let _ = hints.recv_timeout(wait.saturating_sub(started.elapsed()));
        // A compromised notifier must not create unlimited API requests.
        thread::sleep(Duration::from_secs(1).saturating_sub(started.elapsed()));
    }
}

#[derive(Clone, Copy, PartialEq)]
pub enum Consumer {
    Once,
    Watch,
    Vpn,
}

/// The activation loop owns the state lock. Network threads never touch that
/// state, the snapshot path, TUN descriptors, or stdout (Linux TUN output).
pub struct Feed {
    rx: Receiver<Event>,
}

impl Feed {
    pub fn start(node: &mut Store, config: &Path, path: &Path, consumer: Consumer) -> Result<Self> {
        let once = consumer == Consumer::Once;
        ensure!(
            node.data.role == Role::Node && node.data.auto(),
            "sync requires a v3 node"
        );
        ensure!(
            node.data.guard.is_some() && node.data.accepted.is_some(),
            "review and accept the first snapshot locally before syncing"
        );
        store::check_publish_path(path)?;
        let (cfg, client) = Config::open(config)?;
        ensure!(
            cfg.admin_token_file.is_none(),
            "use a dedicated node configuration without administrative credentials"
        );
        if path.try_exists()? {
            let output = path.canonicalize()?;
            let dir = config.parent().context("invalid config filename")?;
            for input in [
                Some(config.to_owned()),
                Some(dir.join(&cfg.cert)),
                Some(dir.join(&cfg.key)),
                cfg.ca.as_ref().map(|p| dir.join(p)),
            ]
            .into_iter()
            .flatten()
            {
                ensure!(
                    input.canonicalize()? != output,
                    "snapshot would replace a sync input"
                );
            }
        }
        let (tx, rx) = mpsc::sync_channel(1);
        let wait_for_report = once && cfg.report_status;
        let fetch = thread::Builder::new()
            .name("sync-fetch".into())
            .spawn(move || run(client, cfg, once, tx))?;
        rx.recv()
            .context("sync service stopped")?
            .apply(node, path, true, consumer, adopt)?;
        if wait_for_report {
            ensure!(
                fetch.join().unwrap_or(false),
                "snapshot accepted locally but delivery report unconfirmed"
            );
        }
        Ok(Self { rx })
    }

    /// Never wait for network I/O on the VPN thread.
    pub fn next(&self) -> Result<Option<Event>> {
        match self.rx.try_recv() {
            Ok(event) => Ok(Some(event)),
            Err(TryRecvError::Empty) => Ok(None),
            Err(TryRecvError::Disconnected) => bail!("sync service stopped"),
        }
    }
}

impl Event {
    pub fn apply(
        self,
        node: &mut Store,
        path: &Path,
        initial: bool,
        consumer: Consumer,
        update: impl FnOnce(&mut Store, Accepted, Network) -> Result<()>,
    ) -> Result<()> {
        let (snapshot, requests, reply) = match self {
            Self::Denied => bail!("control API denied access (401/403); stopped"),
            Self::Unavailable => {
                ensure!(!initial, "initial sync unavailable");
                eprintln!("sync unavailable; retrying without extending lease");
                return Ok(());
            }
            Self::Update {
                snapshot,
                requests,
                reply,
            } => (snapshot, requests, reply),
        };
        ensure!(!initial || snapshot.is_some(), "missing initial snapshot");
        if let Some(bytes) = snapshot {
            let verified = serde_json::from_slice(&bytes)
                .map_err(anyhow::Error::from)
                .and_then(|doc| node.validate(doc));
            let (accepted, net) = match verified {
                Ok(update) => update,
                Err(e) if initial => return Err(e),
                Err(_) => {
                    eprintln!("snapshot rejected; current lease unchanged");
                    let _ = reply.send(false);
                    return Ok(());
                }
            };
            // Commit the high-water mark before writing the review copy. An
            // unwritable output must never undo a revocation. A signed grant
            // awaiting approval is also checkpointed by Store::admit.
            let result = update(node, accepted, net);
            let current = node.data.accepted.as_ref().context("missing checkpoint")?;
            store::publish(path, &current.snapshot)?;
            result?;
        }
        let lines = match request::receive(node, requests.get().as_bytes()) {
            Ok(lines) => lines,
            Err(e) if consumer == Consumer::Once => return Err(e),
            Err(_) => {
                eprintln!("request inbox rejected");
                let _ = reply.send(false);
                return Ok(());
            }
        };
        for line in lines {
            if consumer == Consumer::Vpn {
                // On Linux stdout is the TUN descriptor.
                eprintln!("connection request {line}");
            } else {
                println!("{line}");
            }
        }
        let _ = reply.send(true);
        Ok(())
    }
}

fn adopt(node: &mut Store, a: Accepted, net: Network) -> Result<()> {
    if node
        .data
        .accepted
        .as_ref()
        .is_none_or(|old| old.snapshot != a.snapshot)
        || node.data.guard.as_ref() != Some(&net)
        || !node
            .data
            .path_approved(&crate::auto::Config::parse(&a.snapshot.manifest.payload)?)
    {
        node.admit(a, &net, None)?;
    }
    node.local(&net)?;
    Ok(())
}

pub fn watch(state: &Path, config: &Path, path: &Path, once: bool) -> Result<()> {
    let mut node = Store::open(state)?;
    let consumer = if once {
        Consumer::Once
    } else {
        Consumer::Watch
    };
    let feed = Feed::start(&mut node, config, path, consumer)?;
    if once {
        return Ok(());
    }
    for event in feed.rx {
        event.apply(&mut node, path, false, consumer, adopt)?;
    }
    bail!("sync service stopped")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{auto::PathPolicy, pq::Mode};

    #[test]
    fn path_grant_blocks_sync_retries_and_requests_until_local_approval() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path().join("lab");
        let relay = Some("192.0.2.1:52200".parse()?);
        crate::demo(&dir, None, Mode::Auto, None, relay, None, None)?;
        let state = dir.join("admin");
        let mut owner = Store::open(&dir.join("owner"))?;
        let mut renew = Store::open(&dir.join("renew"))?;
        let mut node = Store::open(&state)?;
        let net = node.data.guard.clone().context("missing network")?;
        assert!(node.data.path_guard.is_none());
        let prior = node.data.accepted.as_ref().context("missing checkpoint")?;
        let legacy = crate::auto::Config::parse(&prior.snapshot.manifest.payload)?;
        assert!(node.data.path_approved(&legacy));

        owner.issue(
            &net,
            2,
            &renew.data.public_key,
            2592000,
            renew.data.pq.as_ref().map(|p| p.public_key.as_str()),
            None,
            None,
            relay,
            Some(PathPolicy::Adaptive),
            None,
            None,
        )?;
        renew.renew(owner.data.issued.take().context("missing manifest")?, 86400)?;
        let signed = renew
            .data
            .accepted
            .take()
            .context("missing lease")?
            .snapshot;
        let (a, net) = node.validate(signed.clone())?;
        let report = node.preview_node(&a, &net)?;
        assert!(report.changes.is_empty() && report.path_approval_required);
        assert_eq!(
            report
                .previous_path
                .context("missing relay baseline")?
                .policy,
            PathPolicy::RelayAllowed
        );
        assert!(adopt(&mut node, a, net).is_err());
        drop(node);

        let mut node = Store::open(&state)?;
        assert_eq!(
            node.data
                .accepted
                .as_ref()
                .context("missing checkpoint")?
                .mark
                .generation,
            2
        );
        let (a, net) = node.validate(signed.clone())?;
        assert!(node.data.guard.as_ref() == Some(&net));
        assert!(adopt(&mut node, a, net).is_err());
        assert!(request::sign(&state, "server", "tcp", 22).is_err());
        assert!(request::receive(&node, b"[{}]").is_err());
        let (a, net) = node.validate(signed)?;
        node.admit(a, &net, Some(&report.digest))?;
        request::sign(&state, "server", "tcp", 22)?;
        assert!(request::receive(&node, b"[{}]")?.is_empty());

        // Missing state on a versioned checkpoint must not reopen the
        // legacy path for a later unversioned generation.
        node.data.path_guard = None;
        assert!(!node.data.path_approved(&legacy));
        Ok(())
    }
}
