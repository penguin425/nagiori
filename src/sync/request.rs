//! Signed, short-lived hints. Receipt does not open a socket, initiate a
//! connection, change the local ACL or authorize a subsequent application.
use crate::store::{self, Role, Store};
use anyhow::{ensure, Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use nagiori_policy::Network;
use rand_core::{OsRng, RngCore};
use serde::{de, Deserialize, Deserializer, Serialize};
use serde_json::value::RawValue;
use std::{collections::BTreeMap, fmt, path::Path};
use zeroize::Zeroizing;

const DOMAIN: &str = "nagiori/v3/connection-request/ed25519+ml-dsa-87";
const TTL: u64 = 180;
const MAX_ITEM: usize = 16 * 1024;
const MAX_BODY: usize = 270 * 1024;
const MAX_ITEMS: usize = 16;
const MAX_SEEN: usize = 1024;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Request {
    network: String,
    generation: u64,
    manifest_hash: String,
    sender: String,
    recipient: String,
    protocol: String,
    port: u16,
    id: String,
    issued: u64,
    expires: u64,
    signature: String,
    pq_signature: String,
}

// Keep the envelope independent of the sender's object field order. The
// locally selected profile always requires both signatures on the same bytes.
impl Request {
    fn message(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&(
            DOMAIN,
            &self.network,
            self.generation,
            &self.manifest_hash,
            &self.sender,
            &self.recipient,
            &self.protocol,
            self.port,
            &self.id,
            self.issued,
            self.expires,
        ))?)
    }

    fn attach(&mut self, seed: &[u8; 64]) -> Result<()> {
        let bytes = self.message()?;
        let key = SigningKey::from_bytes((&seed[..32]).try_into()?);
        self.signature = hex::encode(key.sign(&bytes).to_bytes());
        self.pq_signature = hex::encode(nagiori_trust::sign87((&seed[32..]).try_into()?, &bytes)?);
        Ok(())
    }

    fn line(&self) -> Result<String> {
        // Use a positive list, so future private fields never reach stdout.
        Ok(serde_json::to_string(&serde_json::json!({
            "network": self.network,
            "generation": self.generation,
            "manifest_hash": self.manifest_hash,
            "sender": self.sender,
            "recipient": self.recipient,
            "protocol": self.protocol,
            "port": self.port,
            "id": self.id,
            "issued": self.issued,
            "expires": self.expires
        }))?)
    }

    fn verify(&self, active: &Active, now: u64) -> Result<()> {
        ensure!(
            self.network == active.network
                && self.generation == active.generation
                && self.manifest_hash == active.manifest_hash
                && self.recipient == active.local
                && lower_hex(&self.id, 32)
                && lower_hex(&self.signature, 128)
                && lower_hex(&self.pq_signature, 9254),
            "invalid request identity, configuration or encoding"
        );
        // A request can predate a same-generation renewal. It must still
        // expire within the lease the recipient is actually using.
        ensure!(
            active.start <= self.issued
                && self.issued <= now
                && now < self.expires
                && self.expires <= active.end
                && self.expires <= active.lease
                && self.expires - self.issued <= TTL,
            "invalid request lifetime"
        );
        let auth = active.authorize(&self.sender, &self.recipient, &self.protocol, self.port)?;
        // Network::validate has already checked the exact concatenated key
        // encoding, Ed25519 point, and distinct keys of the active generation.
        let (ed, pq) = auth.split_at(64);
        let ed = VerifyingKey::from_bytes(&store::decode(ed)?)?;
        let message = self.message()?;
        let signature = Signature::from_slice(&hex::decode(&self.signature)?)?;
        ed.verify_strict(&message, &signature)?;
        nagiori_trust::verify87(pq, &message, &hex::decode(&self.pq_signature)?)
    }
}

fn lower_hex(s: &str, length: usize) -> bool {
    s.len() == length
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

struct Active {
    net: Network,
    local: String,
    network: String,
    generation: u64,
    manifest_hash: String,
    start: u64,
    end: u64,
    lease: u64,
    checked_at: u64,
}

impl Active {
    fn current(store: &Store) -> Result<Self> {
        ensure!(
            store.data.auto() && store.data.role == Role::Node,
            "requests require an auto node"
        );
        let saved = store
            .data
            .accepted
            .as_ref()
            .context("no accepted network")?;
        let (checked, net) = store.validate(saved.snapshot.clone())?;
        let mut expected = saved.mark.clone();
        expected.verified_at = checked.mark.verified_at;
        ensure!(expected == checked.mark, "request checkpoint mismatch");
        // A rejected expansion can advance the checkpoint without approval.
        // Only a network that exactly matches the local baseline is active.
        ensure!(
            store.data.guard.as_ref() == Some(&net)
                && store.data.path_approved(&crate::auto::Config::parse(
                    &checked.snapshot.manifest.payload
                )?),
            "network pending local approval"
        );
        let local = store.local(&net)?.to_owned();
        Ok(Self {
            net,
            local,
            network: checked.mark.network,
            generation: checked.mark.generation,
            manifest_hash: checked.mark.manifest_hash,
            start: checked.snapshot.manifest.issued,
            end: checked.snapshot.manifest.expires,
            lease: checked.mark.expires,
            checked_at: checked.mark.verified_at,
        })
    }

    fn authorize(&self, sender: &str, recipient: &str, protocol: &str, port: u16) -> Result<&str> {
        let src = self.net.node(sender)?;
        let dst = self.net.node(recipient)?;
        self.net
            .decide(src, dst, protocol, port)
            .context("connection request denied by policy")?;
        src.auth_key.as_deref().context("missing sender identity")
    }
}

pub(super) fn sign(state: &Path, peer: &str, protocol: &str, port: u16) -> Result<Vec<u8>> {
    // A running VPN owns the writer lock. Read an atomic checkpoint, and
    // load only the immutable v3 node credential for this one signed message.
    // Store views still have no key or mutation methods available to them.
    let node = Store::view(state)?;
    let active = Active::current(&node)?;
    let auth = active.authorize(&active.local, peer, protocol, port)?;
    let secret = Zeroizing::new(store::read_secret_file(&state.join(crate::pq::PQ_SECRET))?);
    let seed: &[u8; 64] = secret.as_slice().try_into()?;
    ensure!(
        crate::auto::auth_public(seed)? == auth,
        "v3 secret mismatch"
    );
    let mut nonce = [0u8; 16];
    OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| anyhow::anyhow!("request entropy unavailable"))?;
    let issued = store::now()?;
    let expires = issued.saturating_add(TTL).min(active.lease);
    ensure!(
        issued >= active.checked_at && issued < expires,
        "request signing lease expired"
    );
    let mut request = Request {
        network: active.network,
        generation: active.generation,
        manifest_hash: active.manifest_hash,
        sender: active.local,
        recipient: peer.into(),
        protocol: protocol.into(),
        port,
        id: hex::encode(nonce),
        issued,
        expires,
        signature: String::new(),
        pq_signature: String::new(),
    };
    request.attach(seed)?;
    drop(secret);
    // A concurrent renewal or ACL update invalidates this attempt. Later
    // races are bounded by the exact manifest binding at API and recipient.
    let current = Store::read(state)?;
    ensure!(
        current.guard == node.data.guard
            && current.path_guard == node.data.path_guard
            && current.accepted.as_ref().map(|a| &a.mark)
                == node.data.accepted.as_ref().map(|a| &a.mark),
        "state changed while signing, retry request"
    );
    let now = store::now()?;
    ensure!(
        issued <= now && now < expires,
        "request signing clock or expiry changed"
    );
    let body = serde_json::to_vec(&request)?;
    ensure!(body.len() <= MAX_ITEM, "request too large");
    Ok(body)
}

// Borrow each JSON element verbatim, keeping duplicate keys detectable by
// the typed parser. Neither a malformed item nor its position hides siblings.
struct Batch;

impl<'de> de::Visitor<'de> for Batch {
    type Value = Vec<&'de RawValue>;

    fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("an array of at most 16 requests")
    }

    fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut result = Vec::with_capacity(MAX_ITEMS);
        while let Some(item) = seq.next_element::<&'de RawValue>()? {
            if result.len() >= MAX_ITEMS {
                return Err(de::Error::custom("too many requests"));
            }
            result.push(item);
        }
        Ok(result)
    }
}

fn parse(body: &[u8]) -> Result<Vec<&RawValue>> {
    ensure!(body.len() <= MAX_BODY, "request batch too large");
    let mut decoder = serde_json::Deserializer::from_slice(body);
    let batch = decoder.deserialize_seq(Batch)?;
    decoder.end()?;
    Ok(batch)
}

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct History {
    saved_at: u64,
    // A nonce is unique per sender in this recipient's private state.
    seen: BTreeMap<String, u64>,
}

impl History {
    fn load(store: &Store, now: u64) -> Result<(Self, bool)> {
        let [primary, backup] = store.read_notifications()?;
        let mut repair = primary != backup;
        let mut merged = Self::default();
        // The two atomic replacements can straddle a crash. Never choose a
        // winner by timestamp alone, since several batches can share a second.
        for bytes in [primary, backup].into_iter().flatten() {
            let history: Self = serde_json::from_slice(&bytes)?;
            ensure!(
                history.saved_at <= now && history.seen.len() <= MAX_SEEN,
                "invalid notification history or clock rollback"
            );
            for (key, expires) in history.seen {
                ensure!(
                    expires <= history.saved_at.saturating_add(TTL)
                        && key.split_once(':').is_some_and(|(sender, id)| {
                            (1..=63).contains(&sender.len()) && lower_hex(id, 32)
                        }),
                    "invalid notification history entry"
                );
                if expires <= now {
                    repair = true;
                    continue;
                }
                let until = merged.seen.entry(key).or_default();
                *until = (*until).max(expires);
            }
        }
        ensure!(merged.seen.len() <= MAX_SEEN, "notification history full");
        Ok((merged, repair))
    }

    fn add(&mut self, request: &Request, active: &Active, now: u64) -> Option<String> {
        // Never evict a live entry to make space for an untrusted sender.
        if self.seen.len() >= MAX_SEEN || request.sender.len() > 63 || request.id.len() != 32 {
            return None;
        }
        let key = format!("{}:{}", request.sender, request.id);
        if self.seen.contains_key(&key) || request.verify(active, now).is_err() {
            return None;
        }
        let line = request.line().ok()?;
        self.seen.insert(key, request.expires);
        Some(line)
    }
}

pub(super) fn receive(store: &Store, body: &[u8]) -> Result<Vec<String>> {
    let batch = parse(body)?;
    if batch.is_empty() {
        return Ok(vec![]);
    }
    let active = Active::current(store)?;
    let now = store::now()?;
    ensure!(
        active.checked_at <= now && now < active.lease,
        "request clock or lease changed"
    );
    let (mut history, repair) = History::load(store, now)?;
    let mut output = Vec::new();
    for raw in batch {
        let text = raw.get();
        if text.len() > MAX_ITEM || !text.starts_with('{') {
            continue;
        }
        let Ok(request) = serde_json::from_str::<Request>(text) else {
            continue;
        };
        if let Some(line) = history.add(&request, &active, now) {
            output.push((line, request.expires));
        }
    }
    if output.is_empty() && !repair {
        return Ok(vec![]);
    }
    let finished = store::now()?;
    ensure!(
        now <= finished && finished < active.lease,
        "request clock or lease changed"
    );
    history.saved_at = finished;
    // Require both durable writes before release. A crash may lose a hint.
    // Restoring the entire state directory still requires external recovery.
    store.save_notifications(&serde_json::to_vec(&history)?)?;
    let released = store::now()?;
    ensure!(
        finished <= released && released < active.lease,
        "request clock or lease changed"
    );
    Ok(output
        .into_iter()
        .filter_map(|(line, expires)| (released < expires).then_some(line))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pq::Mode;

    #[test]
    fn bounds_the_batch_and_preserves_individual_item_bytes() -> Result<()> {
        assert!(parse(b"{}").is_err());
        assert!(parse(b"[] 0").is_err());
        assert!(parse(&vec![b' '; MAX_BODY + 1]).is_err());
        let full = format!("[{}]", vec!["null"; MAX_ITEMS].join(","));
        assert_eq!(parse(full.as_bytes())?.len(), MAX_ITEMS);
        let too_many = format!("[{}]", vec!["null"; MAX_ITEMS + 1].join(","));
        assert!(parse(too_many.as_bytes()).is_err());
        let duplicate = r#"[{"id":"a","id":"b"},42]"#;
        assert_eq!(
            parse(duplicate.as_bytes())?[0].get(),
            r#"{"id":"a","id":"b"}"#
        );
        Ok(())
    }

    #[test]
    fn replay_copies_merge_live_entries_and_reject_uncertain_state() -> Result<()> {
        let base = tempfile::tempdir()?;
        let dir = base.path().join("history");
        store::init(&dir, Role::Owner, "lab", None, None, Mode::Disabled, None)?;
        let node = Store::open(&dir)?;
        let key = |i: usize| format!("alice:{i:032x}");
        let history = |seen| {
            serde_json::to_vec(&History {
                saved_at: 100,
                seen,
            })
        };
        let primary = dir.join("notifications.dat");
        let backup = dir.join("notifications-backup.dat");
        let old = history([(key(1), 140), (key(2), 120)].into())?;
        // Existing single-file histories remain readable after an upgrade.
        store::new_secret_file(&primary, &old)?;
        let (migrated, repair) = History::load(&node, 110)?;
        assert!(repair);
        assert_eq!(migrated.seen.len(), 2);
        store::new_secret_file(&backup, &history([(key(1), 150), (key(3), 160)].into())?)?;
        let (merged, repair) = History::load(&node, 120)?;
        assert!(repair);
        assert_eq!(merged.seen, [(key(1), 150), (key(3), 160)].into());
        assert!(History::load(&node, 99).is_err());
        std::fs::write(&backup, b"{}")?;
        assert!(History::load(&node, 120).is_err());
        std::fs::write(&backup, history([(key(1), 100 + TTL + 1)].into())?)?;
        assert!(History::load(&node, 120).is_err());
        let full = (3..3 + MAX_SEEN).map(|i| (key(i), 150)).collect();
        std::fs::write(&backup, history(full)?)?;
        assert!(History::load(&node, 120).is_err());
        // An expired entry can be pruned without dropping any current entry.
        assert_eq!(History::load(&node, 140)?.0.seen.len(), MAX_SEEN);
        Ok(())
    }

    #[test]
    fn auto_request_requires_current_access_and_survives_restart() -> Result<()> {
        let base = tempfile::tempdir()?;
        let dir = base.path().join("request-lab");
        crate::demo(&dir, None, Mode::Auto, None, None, None, None)?;
        let mut admin = Store::open(&dir.join("admin"))?;
        let laptop = Store::open(&dir.join("laptop"))?;
        let mut receiver = Store::open(&dir.join("server"))?;
        let mut active = Active::current(&receiver)?;

        assert!(sign(&dir.join("laptop"), "server", "tcp", 22).is_err());
        assert!(sign(&dir.join("admin"), "server", "TCP", 22).is_err());
        assert!(sign(&dir.join("admin"), "server", "tcp", 0).is_err());
        assert!(sign(&dir.join("admin"), "admin", "tcp", 22).is_err());
        let valid = String::from_utf8(sign(&dir.join("admin"), "server", "tcp", 22)?)?;
        let udp = String::from_utf8(sign(&dir.join("laptop"), "server", "udp", 5300)?)?;
        let hint: Request = serde_json::from_str(&valid)?;
        assert!(hint.expires - hint.issued <= TTL);
        assert!(hint.verify(&active, hint.expires).is_err());
        assert!(hint.verify(&active, hint.issued - 1).is_err());
        let lease = active.lease;
        active.lease = hint.expires - 1;
        assert!(hint.verify(&active, hint.issued).is_err());
        active.lease = hint.expires;
        hint.verify(&active, hint.issued)?;
        active.lease = lease;
        assert!(hint
            .verify(&Active::current(&laptop)?, hint.issued)
            .is_err());
        let seed = admin.auth_seed(&active.net)?;
        let mut denied: Request = serde_json::from_str(&valid)?;
        denied.port = 23;
        denied.attach(&seed)?;
        assert!(denied.verify(&active, denied.issued).is_err());
        denied.port = 22;
        denied.expires = denied.issued + TTL + 1;
        denied.attach(&seed)?;
        assert!(denied.verify(&active, denied.issued).is_err());

        // Independently break each signature; neither forgery may consume
        // the legitimate request's nonce or discard another array member.
        let bad_ed = valid.replace(&hint.signature, &"00".repeat(64));
        let bad_pq = valid.replace(&hint.pq_signature, &"00".repeat(4627));
        let duplicate = valid.replacen('{', r#"{"port":22,"#, 1);
        let extra = valid.replacen('{', r#"{"extra":true,"#, 1);
        let oversized = format!(r#""{}""#, "a".repeat(MAX_ITEM));
        let junk = format!("[{bad_ed},{bad_pq},{duplicate},{extra},{oversized},false,[],null]");
        assert!(receive(&receiver, junk.as_bytes())?.is_empty());
        let mixed = format!("[{bad_ed},{valid},{duplicate},{valid},null,{udp},{bad_pq}]");
        let lines = receive(&receiver, mixed.as_bytes())?;
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0], hint.line()?);
        assert!(!lines[0].contains("signature"));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&lines[1])?["protocol"],
            "udp"
        );
        drop(receiver);
        receiver = Store::open(&dir.join("server"))?;
        assert!(receive(&receiver, mixed.as_bytes())?.is_empty());
        let primary = dir.join("server/notifications.dat");
        let backup = dir.join("server/notifications-backup.dat");
        let original = std::fs::read(&primary)?;
        assert_eq!(std::fs::read(&backup)?, original);
        for path in [&primary, &backup] {
            std::fs::remove_file(path)?;
            assert!(receive(&receiver, mixed.as_bytes())?.is_empty());
            assert_eq!(std::fs::read(&primary)?, std::fs::read(&backup)?);
        }
        let fresh = String::from_utf8(sign(&dir.join("admin"), "server", "tcp", 22)?)?;
        let batch = format!("[{valid},{fresh}]");
        assert_eq!(receive(&receiver, batch.as_bytes())?.len(), 1);
        std::fs::write(&primary, original)?;
        drop(receiver);
        receiver = Store::open(&dir.join("server"))?;
        assert!(receive(&receiver, batch.as_bytes())?.is_empty());
        assert_eq!(std::fs::read(&primary)?, std::fs::read(&backup)?);

        let mut stale: Request = serde_json::from_str(&valid)?;
        stale.generation += 1;
        stale.attach(&seed)?;
        assert!(stale.verify(&active, stale.issued).is_err());
        stale.generation -= 1;
        stale.manifest_hash = "aa".repeat(32);
        stale.attach(&seed)?;
        assert!(stale.verify(&active, stale.issued).is_err());

        // A locally refused network never authorizes hints, even with a
        // well-signed snapshot and an otherwise permitted destination.
        receiver
            .data
            .guard
            .as_mut()
            .context("guard")?
            .policy
            .rules
            .clear();
        assert!(receive(&receiver, mixed.as_bytes()).is_err());
        admin.data.guard = None;
        admin.save()?;
        assert!(sign(&dir.join("admin"), "server", "tcp", 22).is_err());
        Ok(())
    }
}
