//! One pinned direct-only path. A bounded UDP byte stream carries the existing
//! v3 TLS handshake. WireGuard datagrams never enter that stream.
mod confirm;
mod stream;

use super::{
    tls::{Key, Negotiated, Session},
    Config, PathPolicy,
};
use crate::{
    runtime::boot,
    store::{self, Store},
    traversal::Candidate,
};
use anyhow::{ensure, Context, Result};
use confirm::Confirm;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use nagiori_policy::Network;
use nagiori_wire::Engine;
use std::{
    net::{SocketAddrV4 as Addr, UdpSocket},
    sync::Arc,
    thread::{self, JoinHandle},
    time::Duration,
};

const MAGIC: &[u8; 4] = b"NGK1";
const DOMAIN: &[u8] = b"nagiori/g09/tls-fragment/v1\0";
const HEADER: usize = 13;
const SIG: usize = 64;
const TIMEOUT: Duration = Duration::from_secs(4);
const RETRY: Duration = Duration::from_secs(1);
const VERIFY_INTERVAL: Duration = Duration::from_millis(120);

// Sign only the TLS transport. Final path checks use an independent TLS
// exporter. Direction, the two fresh G08 offers and epoch prevent reflection
// or splicing packets between paths or generations.
fn segment(key: &SigningKey, binding: &[u8; 32], client: bool, epoch: u64, data: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(HEADER + data.len() + SIG);
    b.extend_from_slice(MAGIC);
    b.extend_from_slice(&epoch.to_be_bytes());
    b.push(1);
    b.extend_from_slice(data);
    let signature = key.sign(&[DOMAIN, binding, &[u8::from(client)], &b].concat());
    b.extend_from_slice(&signature.to_bytes());
    b
}

fn verified<'a>(
    key: &VerifyingKey,
    binding: &[u8; 32],
    client: bool,
    b: &'a [u8],
) -> Option<&'a [u8]> {
    if !(HEADER + SIG + 2..=HEADER + SIG + 1000).contains(&b.len())
        || &b[..4] != MAGIC
        || b[12] != 1
    {
        return None;
    }
    let (body, signature) = b.split_at(b.len() - SIG);
    let sig = Signature::from_slice(signature).ok()?;
    key.verify_strict(&[DOMAIN, binding, &[u8::from(client)], body].concat(), &sig)
        .ok()?;
    Some(&body[HEADER..])
}

struct Job {
    epoch: u64,
    started: Duration,
    deadline: Duration,
    worker: Option<JoinHandle<Result<Negotiated>>>,
    stream: stream::Stream,
    confirm: Option<Confirm>,
    psk: Option<Key>,
    installed: bool,
    grace: u8,
    next_check: Duration,
    next_frame: Duration,
    sent: u16,
}

#[derive(Default)]
struct Budget {
    second: u64,
    received: u16,
}

impl Budget {
    fn allow(&mut self, now: Duration) -> bool {
        if self.second != now.as_secs() {
            self.second = now.as_secs();
            self.received = 0;
        }
        if self.received >= 256 {
            return false;
        }
        self.received += 1;
        true
    }
}

pub(crate) struct Direct {
    peer: String,
    generation: u64,
    logical: Addr,
    remote: Addr,
    binding: [u8; 32],
    client: bool,
    local_key: SigningKey,
    peer_key: VerifyingKey,
    session: Arc<Session>,
    interval: Duration,
    size: usize,
    consent_end: u64,
    first_deadline: Duration,
    budget: Budget,
    epoch: u64,
    job: Option<Job>,
    due: Duration,
    serial: u64,
    send_errors: u64,
    expiry: Option<Duration>,
}

impl Direct {
    pub(crate) fn new(store: &Store, net: &Network, path: Candidate) -> Result<Self> {
        let saved = store
            .data
            .accepted
            .as_ref()
            .context("missing active snapshot")?;
        let cfg = Config::parse(&saved.snapshot.manifest.payload)?;
        ensure!(
            cfg.path_policy == Some(PathPolicy::DirectOnly)
                && cfg.relay.is_none()
                && cfg.network == *net
                && net.mtu <= 1440,
            "direct-only policy required"
        );
        let local = store.local(net)?;
        let node = net.node(&path.peer)?;
        let logical = node.endpoint.context("missing fixed logical endpoint")?;
        let peer_key = crate::traversal::node_key(node)?;
        let seed = store.auth_seed(net)?;
        let session = Session::new(net, local, &seed, path.binding)?;
        let remaining = Duration::from_secs(path.expires)
            .checked_sub(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?)
            .context("NAT consent expired before key exchange")?;
        Ok(Self {
            client: local < path.peer.as_str(),
            logical,
            remote: path.remote,
            binding: path.binding,
            peer: path.peer,
            generation: saved.mark.generation,
            local_key: SigningKey::from_bytes((&seed[..32]).try_into()?),
            peer_key,
            session: Arc::new(session),
            interval: Duration::from_secs(cfg.rekey_seconds),
            size: nagiori_packet::mtu::required_outer(net.mtu, 0) as usize - 28,
            consent_end: path.expires,
            first_deadline: boot() + remaining,
            epoch: 0,
            job: None,
            due: Duration::ZERO,
            serial: 0,
            send_errors: 0,
            expiry: None,
            budget: Budget::default(),
        })
    }

    fn start(&mut self, epoch: u64, now: Duration) -> Result<()> {
        ensure!(
            epoch > self.epoch && self.job.is_none(),
            "invalid direct key epoch"
        );
        let deadline = if self.serial == 0 {
            (now + TIMEOUT).min(self.first_deadline)
        } else {
            now + TIMEOUT
        };
        let (pipe, stream) = stream::pair(deadline, self.size - HEADER - SIG - 2);
        let session = self.session.clone();
        let target = self.peer.clone();
        let logical = self.logical;
        let client = self.client;
        // The physical source must pass the exact address check below.
        // TLS pins the signed logical endpoint and the target identity too.
        let worker = thread::Builder::new()
            .spawn(move || session.negotiate_direct(pipe, *logical.ip(), client, &target, epoch))?;
        self.epoch = epoch;
        self.job = Some(Job {
            epoch,
            started: now,
            deadline,
            worker: Some(worker),
            stream,
            confirm: None,
            psk: None,
            installed: false,
            grace: 0,
            next_check: now,
            next_frame: now,
            sent: 0,
        });
        Ok(())
    }

    pub(crate) fn send_data(&mut self, socket: &UdpSocket, logical: Addr, data: &[u8]) {
        if logical == self.logical && self.expiry.is_some_and(|t| boot() < t) {
            self.transmit(socket, data);
        }
    }

    // A failed local write still consumes its scheduled send. Report it
    // separately from missed replies, without an unbounded stream of logs.
    fn transmit(&mut self, socket: &UdpSocket, data: &[u8]) {
        if !socket
            .send_to(data, self.remote)
            .is_ok_and(|n| n == data.len())
        {
            self.send_errors = self.send_errors.saturating_add(1);
            if self.send_errors.is_power_of_two() {
                eprintln!(
                    "direct-udp peer={} generation={} send_errors={}",
                    self.peer, self.generation, self.send_errors
                );
            }
        }
    }

    // The packet loop is the sole reader of the socket and the only code
    // allowed to install PSKs. No source migration and no raw fallback.
    pub(crate) fn receive(
        &mut self,
        source: Addr,
        b: &[u8],
        now: Duration,
    ) -> Result<Option<Addr>> {
        if source != self.remote || b.len() > self.size {
            return Ok(None);
        }
        if !b.starts_with(MAGIC) {
            return Ok((self.expiry.is_some_and(|t| now < t)
                && matches!(b.get(..4), Some([1..=4, 0, 0, 0])))
            .then_some(self.logical));
        }
        if b.len() < HEADER || !self.budget.allow(now) {
            return Ok(None);
        }
        let epoch = u64::from_be_bytes(b[4..12].try_into()?);
        if epoch == 0 || epoch < self.epoch {
            return Ok(None);
        }
        if b[12] == 1 {
            let Some(data) = verified(&self.peer_key, &self.binding, !self.client, b) else {
                return Ok(None);
            };
            // Only the designated TLS client can open a trial, and only
            // with a signed first segment. Replayed epochs stay retired.
            if epoch > self.epoch
                && !self.client
                && self.job.is_none()
                && now >= self.due
                && data.starts_with(&[1, 0])
                && data.len() > 2
            {
                self.start(epoch, now)?;
            }
            if let Some(job) = self
                .job
                .as_mut()
                .filter(|j| j.epoch == epoch && now < j.deadline)
            {
                if job.stream.receive(data).is_err() {
                    job.deadline = now;
                }
            }
        } else if b[12] == 2 {
            if let Some(proof) = self
                .job
                .as_mut()
                .filter(|j| j.epoch == epoch && now < j.deadline)
                .and_then(|j| j.confirm.as_mut())
            {
                proof.receive(b);
            }
        }
        Ok(None)
    }

    fn advance(
        &mut self,
        job: &mut Job,
        socket: &UdpSocket,
        engine: &mut Engine,
        now: Duration,
    ) -> Result<bool> {
        ensure!(
            now < job.deadline && job.sent < 256,
            "direct exchange budget exhausted"
        );
        if job.worker.as_ref().is_some_and(|w| w.is_finished()) {
            let worker = job.worker.take().context("missing worker")?;
            let negotiated = worker
                .join()
                .map_err(|_| anyhow::anyhow!("TLS worker stopped"))??;
            ensure!(
                negotiated.id == self.peer
                    && negotiated.key != negotiated.probe
                    && *negotiated.key != [0; 32],
                "invalid direct key material"
            );
            job.confirm = Some(Confirm::new(
                negotiated.probe,
                self.binding,
                job.epoch,
                self.client,
                self.size,
            )?);
            job.psk = Some(negotiated.key);
        }
        // Drain TLS output even after the worker returns. The final TLS
        // acknowledgement may still be in flight or need retransmission.
        if now >= job.next_frame {
            if let Some(data) = job.stream.poll(now)? {
                let b = segment(
                    &self.local_key,
                    &self.binding,
                    self.client,
                    job.epoch,
                    &data,
                );
                self.transmit(socket, &b);
                job.sent += 1;
                job.next_frame = now + Duration::from_millis(4);
            }
        }
        let Some(proof) = &mut job.confirm else {
            return Ok(false);
        };
        if proof.complete() && !job.installed {
            let at = boot();
            let expiry = job.started + self.interval * 3;
            ensure!(at < job.deadline && at < expiry, "late direct key result");
            self.consent(at)?;
            engine.expire(at);
            engine.install_direct_psk(
                &self.peer,
                job.psk.take().context("missing PSK")?,
                expiry,
            )?;
            job.installed = true;
            self.serial += 1;
            self.expiry = Some(expiry);
            self.due = if self.client {
                at + self.interval
            } else {
                at + RETRY
            };
            eprintln!(
                "auto-key peer={} generation={} serial={} path=direct-udp",
                self.peer, self.generation, self.serial
            );
        }
        if now >= job.next_check && job.sent < 256 {
            let packet = proof.next()?;
            self.transmit(socket, &packet);
            job.sent += 1;
            job.next_check = now + VERIFY_INTERVAL;
            if job.installed && proof.peer_complete() {
                job.grace += 1;
            }
        }
        Ok(job.grace >= 4)
    }

    fn consent(&self, now: Duration) -> Result<()> {
        ensure!(
            self.serial > 0 || (now < self.first_deadline && store::now()? < self.consent_end),
            "initial NAT authorization expired, repeat discovery on both nodes"
        );
        Ok(())
    }

    #[cfg(any(target_os = "macos", target_os = "windows"))]
    pub(crate) fn remote_ip(&self) -> std::net::Ipv4Addr {
        *self.remote.ip()
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn busy(&self) -> bool {
        self.job.is_some()
    }

    pub(crate) fn poll(&mut self, socket: &UdpSocket, engine: &mut Engine) -> Result<()> {
        let now = boot();
        self.consent(now)?;
        engine.expire(now);
        if self.expiry.is_some_and(|t| now >= t) {
            self.expiry = None;
            eprintln!(
                "auto-key expired peer={} generation={}",
                self.peer, self.generation
            );
        }
        if self.client && self.job.is_none() && now >= self.due {
            self.start(
                self.epoch
                    .checked_add(1)
                    .context("direct key epoch exhausted")?,
                now,
            )?;
        }
        if let Some(mut job) = self.job.take() {
            match self.advance(&mut job, socket, engine, now) {
                Ok(false) => self.job = Some(job),
                // If the peer missed our final proofs the local key may
                // already be installed. Retry promptly without extending it.
                Err(_)
                    if !job.installed
                        || !job.confirm.as_ref().is_some_and(Confirm::peer_complete) =>
                {
                    self.due = now + RETRY;
                    eprintln!(
                        "auto-key retry peer={} generation={} path=direct-udp",
                        self.peer, self.generation
                    );
                }
                _ => (),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_segments_bind_the_path_role_epoch_and_ack() {
        let key = SigningKey::from_bytes(&[1; 32]);
        let other = SigningKey::from_bytes(&[2; 32]);
        let pin = key.verifying_key();
        let binding = [3; 32];
        let data = [1, 0, 42];
        let pkt = segment(&key, &binding, true, 9, &data);
        assert_eq!(verified(&pin, &binding, true, &pkt), Some(data.as_slice()));
        assert!(verified(&other.verifying_key(), &binding, true, &pkt).is_none());
        assert!(verified(&pin, &[4; 32], true, &pkt).is_none());
        assert!(verified(&pin, &binding, false, &pkt).is_none());
        for i in [0, 11, 12, HEADER, HEADER + 1, HEADER + 2, pkt.len() - 1] {
            let mut invalid = pkt.clone();
            invalid[i] ^= 1;
            assert!(verified(&pin, &binding, true, &invalid).is_none());
        }
        for n in 0..HEADER + SIG + 2 {
            assert!(verified(&pin, &binding, true, &pkt[..n]).is_none());
        }
        let long = segment(&key, &binding, true, 9, &[42; 1001]);
        assert!(verified(&pin, &binding, true, &long).is_none());
    }

    #[test]
    fn control_budget_resets_at_the_next_second() {
        let mut budget = Budget::default();
        for _ in 0..256 {
            assert!(budget.allow(Duration::ZERO));
        }
        assert!(!budget.allow(Duration::from_millis(999)));
        assert!(budget.allow(Duration::from_secs(1)));
    }
}
