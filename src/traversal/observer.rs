//! One bounded candidate slot per provisioned node. Return one same-sized
//! response only to the source of an admitted request. Never forward data.
use super::{external, identity, node_key, random, stun, wire, Addr, Id, Network, Observer, Tx};
use crate::store;
use anyhow::{ensure, Result};
use ed25519_dalek::{SigningKey, VerifyingKey};
use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, SocketAddr, UdpSocket},
};
use zeroize::Zeroizing;

#[derive(Default)]
struct Rate {
    second: u64,
    count: u16,
}
impl Rate {
    fn admit(&mut self, now: u64, cap: u16) -> bool {
        if now > self.second {
            self.second = now;
            self.count = 0;
        }
        if self.count >= cap || now < self.second {
            return false;
        }
        self.count += 1;
        true
    }
}

struct Member {
    key: VerifyingKey,
    signed: Addr,
    limit: Rate,
    active: Option<wire::Signed>,
    retired: Vec<(Tx, u64)>,
}

impl Member {
    fn admit(&mut self, message: wire::Signed, now: u64, target: Option<Tx>) -> Option<()> {
        let incoming = &message.offer;
        if incoming.lan.is_some_and(|a| a != self.signed)
            || !message.valid(&self.key)
            || !self.limit.admit(now, 8)
        {
            return None;
        }
        self.retired.retain(|(_, end)| *end > now);
        if self.retired.iter().any(|(tx, _)| *tx == incoming.tx) {
            return None;
        }
        if let Some(old) = &self.active {
            if old.offer.tx == incoming.tx {
                if incoming != &old.offer
                    || message.seq <= old.seq
                    || old.seen.is_some_and(|tx| {
                        Some(tx) != message.seen
                            && (message.seen.is_none() || message.seen != target)
                    })
                {
                    return None;
                }
            } else if old.offer.live(now) {
                if self.retired.len() >= 8 || incoming.issued < old.offer.issued {
                    return None;
                }
                self.retired.push((old.offer.tx, old.offer.expires));
            }
        }
        self.active = Some(message);
        Some(())
    }
}

struct Directory {
    net: Network,
    lab: bool,
    secret: Zeroizing<[u8; 32]>,
    signer: SigningKey,
    members: BTreeMap<Id, Member>,
    total: Rate,
    sources: BTreeMap<Ipv4Addr, Rate>,
}

impl Directory {
    fn new(net: Network, lab: bool) -> Result<Self> {
        net.validate()?;
        let mut members = BTreeMap::new();
        for node in &net.nodes {
            let member = Member {
                key: node_key(node)?,
                signed: node
                    .endpoint
                    .ok_or_else(|| anyhow::anyhow!("missing endpoint"))?,
                active: None,
                limit: Rate::default(),
                retired: vec![],
            };
            ensure!(
                members.insert(identity(&node.id), member).is_none(),
                "identity collision"
            );
        }
        Ok(Self {
            net,
            lab,
            members,
            secret: Zeroizing::new(random()?),
            signer: SigningKey::from_bytes(&Zeroizing::new(random()?)),
            total: Rate::default(),
            sources: BTreeMap::new(),
        })
    }

    fn process(&mut self, source: Addr, b: &[u8], now: u64) -> Option<Vec<u8>> {
        if !matches!(b.len(), stun::SIZE | wire::SIZE)
            || !external(&self.net, source, self.lab)
            || !self.total.admit(now, 512)
        {
            return None;
        }
        if self.sources.len() >= 512 {
            self.sources.retain(|_, v| v.second >= now);
        }
        if !self.sources.entry(*source.ip()).or_default().admit(now, 32) {
            return None;
        }
        if b.len() == stun::SIZE {
            return Some(stun::respond(b, source, &self.secret, now)?.to_vec());
        }
        let msg = wire::Signed::parse_poll(b, now)?;
        let offer = &msg.offer;
        let (src, dst) = (offer.src, offer.dst);
        if offer.mapped != source
            || !self.members.contains_key(&dst)
            || !stun::valid_cookie(&self.secret, source, offer.tx, &offer.cookie, now)
        {
            return None;
        }
        // An unpaired attempt may learn of a fresh peer transaction on
        // a quick retry. Only allow a changed acknowledgement for that ID.
        let target = self
            .members
            .get(&dst)?
            .active
            .as_ref()
            .filter(|other| {
                other.offer.live(now)
                    && other.offer.dst == src
                    && other.offer.context == offer.context
            })
            .map(|other| other.offer.tx);
        self.members.get_mut(&src)?.admit(msg, now, target)?;
        let own = self.members.get(&src)?.active.as_ref()?;
        let peer = self.members.get(&dst)?.active.as_ref()?;
        if !peer.offer.live(now)
            || peer.offer.context != own.offer.context
            || peer.offer.dst != src
            || peer.seen.is_some_and(|v| v != own.offer.tx)
        {
            return None;
        }
        Some(peer.receipt(b, &self.signer).to_vec())
    }
}

pub(crate) fn serve(options: Observer) -> Result<()> {
    let mut directory = Directory::new(store::read_json(&options.config)?, options.lab)?;
    let listen = options.listen;
    ensure!(
        super::allowed_port(listen.port())
            && !directory.net.cidr.contains(listen.ip())
            && (external(&directory.net, listen, options.lab)
                || !options.lab && listen.ip().is_private()),
        "invalid observer address"
    );
    let socket = UdpSocket::bind(listen)?;
    eprintln!(
        "observer-key {}",
        hex::encode(directory.signer.verifying_key().to_bytes())
    );
    let mut buf = [0; 65536];
    loop {
        let (n, peer) = match socket.recv_from(&mut buf) {
            Ok(event) => event,
            Err(e) if super::transient(&e) => continue,
            Err(e) => return Err(e.into()),
        };
        if let SocketAddr::V4(peer) = peer {
            if peer.ip() == listen.ip() {
                continue;
            }
            if let Some(reply) = directory.process(peer, &buf[..n], store::now()?) {
                let _ = socket.send_to(&reply, peer);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use wire::{Offer, Signed};

    const NOW: u64 = 1_000;
    fn directory() -> Directory {
        let mut net: Network =
            serde_json::from_str(include_str!("../../crates/policy/examples/network.json"))
                .unwrap();
        for (node, seed) in net.nodes.iter_mut().zip(1..=3) {
            node.auth_key = Some(crate::auto::auth_public(&[seed; 64]).unwrap());
        }
        Directory::new(net, true).unwrap()
    }
    fn signing(id: u8) -> SigningKey {
        SigningKey::from_bytes(&[id; 32])
    }

    fn offer(d: &mut Directory, id: u8, attempt: u8) -> Offer {
        let (name, other) = if id == 2 {
            ("laptop", "server")
        } else {
            ("server", "laptop")
        };
        let mapped = Addr::new([198, 51, 100, id].into(), 54000 + u16::from(id));
        let tx = [attempt; 12];
        let binding = d.process(mapped, &stun::request(tx), NOW).unwrap();
        let (addr, cookie) = stun::parse(&binding, tx).unwrap();
        assert_eq!(mapped, addr);
        Offer {
            context: [42; 32],
            src: identity(name),
            dst: identity(other),
            tx,
            mapped,
            lan: None,
            issued: NOW,
            expires: NOW + wire::TTL,
            cookie,
        }
    }

    #[test]
    fn reciprocal_receipt_binds_poll_peer_and_expiration() {
        let mut d = directory();
        let a = offer(&mut d, 2, 20);
        let b = offer(&mut d, 3, 30);
        let initial = a.poll(&signing(2), 1, None);
        assert_eq!(initial.len(), 322);
        assert!(d.process(a.mapped, &initial, NOW).is_none());
        let poll = b.poll(&signing(3), 1, None);
        let receipt = d.process(b.mapped, &poll, NOW).unwrap();
        assert_eq!(receipt.len(), poll.len());
        let pin = d.signer.verifying_key();
        let hash = Sha256::digest(poll).into();
        let peer = Signed::from_receipt(&receipt, &hash, &pin, NOW).unwrap();
        assert!(peer.valid(&signing(2).verifying_key()));
        assert!(!peer.valid(&signing(3).verifying_key()));
        assert_eq!(peer.offer, a);
        assert!(Signed::from_receipt(&receipt, &[0; 32], &pin, NOW).is_none());
        assert!(Signed::from_receipt(&receipt, &hash, &pin, a.expires).is_none());
        assert!(Signed::from_receipt(&receipt, &hash, &signing(2).verifying_key(), NOW).is_none());
        assert!(d.process(b.mapped, &poll, NOW).is_none());
        let ack = a.poll(&signing(2), 2, Some(b.tx));
        assert!(d.process(a.mapped, &ack, NOW).is_some());
        assert!(d
            .process(a.mapped, &a.poll(&signing(2), 3, None), NOW)
            .is_none());
        let ack = b.poll(&signing(3), 2, Some(a.tx));
        let answer = d.process(b.mapped, &ack, NOW).unwrap();
        let peer = Signed::from_receipt(&answer, &Sha256::digest(ack).into(), &pin, NOW).unwrap();
        assert_eq!(peer.seen, Some(b.tx));
        assert_ne!(a.binding(&b, false), b.binding(&a, false));
        assert_ne!(a.binding(&b, false), a.binding(&b, true));
    }

    #[test]
    fn forged_mapping_unknown_key_malformed_poll_and_unapproved_lan_stay_silent() {
        let mut d = directory();
        let a = offer(&mut d, 2, 1);
        let valid = a.poll(&signing(2), 1, None);
        let other = "198.51.100.23:55000".parse().unwrap();
        assert!(d.process(other, &valid, NOW).is_none());
        let mut changed = a.clone();
        changed.mapped = other;
        assert!(d
            .process(other, &changed.poll(&signing(2), 1, None), NOW)
            .is_none());
        changed = a.clone();
        changed.lan = Some("10.1.2.3:5000".parse().unwrap());
        assert!(d
            .process(a.mapped, &changed.poll(&signing(2), 1, None), NOW)
            .is_none());
        for i in [
            0, 4, 36, 52, 68, 80, 92, 108, 144, 145, 146, 158, 221, 222, 321,
        ] {
            let mut bad = valid;
            bad[i] ^= 1;
            assert!(d.process(a.mapped, &bad, NOW).is_none());
        }
        assert!(d
            .process(a.mapped, &a.poll(&signing(1), 1, None), NOW)
            .is_none());
        for n in 0..wire::SIZE {
            assert!(Signed::parse_poll(&valid[..n], NOW).is_none());
        }
        assert!(d.members[&a.src].active.is_none());
        assert!(d.process(a.mapped, &valid, NOW).is_none());
        assert!(d.members[&a.src].active.is_some());
    }

    #[test]
    fn unrelated_context_and_superseded_attempt_never_match() {
        let mut d = directory();
        let a = offer(&mut d, 2, 2);
        let mut b = offer(&mut d, 3, 3);
        b.context[0] ^= 1;
        assert!(d
            .process(a.mapped, &a.poll(&signing(2), 1, None), NOW)
            .is_none());
        assert!(d
            .process(b.mapped, &b.poll(&signing(3), 1, None), NOW)
            .is_none());
        let next = offer(&mut d, 3, 4);
        assert!(d
            .process(next.mapped, &next.poll(&signing(3), 1, None), NOW)
            .is_some());
        assert!(d
            .process(b.mapped, &b.poll(&signing(3), 2, None), NOW)
            .is_none());
        assert_eq!(d.members[&b.src].active.as_ref().unwrap().offer.tx, next.tx);
        assert!(d
            .process(next.mapped, &next.poll(&signing(3), 2, None), next.expires)
            .is_none());
    }

    #[test]
    fn binding_rate_and_source_scope_are_bounded() {
        let mut d = directory();
        let b = stun::request([1; 12]);
        let src = "198.51.100.1:44001".parse().unwrap();
        for bad in [
            "127.0.0.1:2200",
            "198.51.100.2:53",
            "10.0.0.1:2200",
            "8.8.8.8:2200",
        ] {
            assert!(d.process(bad.parse().unwrap(), &b, NOW).is_none());
        }
        for _ in 0..32 {
            assert_eq!(d.process(src, &b, NOW).unwrap().len(), b.len());
        }
        assert!(d.process(src, &b, NOW).is_none());
        assert!(d.process(src, &b, NOW - 1).is_none());
        assert!(d.process(src, &b, NOW + 1).is_some());
    }
}
