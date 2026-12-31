//! Provisional reachability only. The caller pins both endpoints, the attempt
//! binding and the deadline, and sends on a fixed schedule independent of input.
use anyhow::{ensure, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand_core::{OsRng, RngCore};

const DOMAIN: &[u8] = b"nagiori/v3/g08/udp-proof/ed25519\0";
const MAGIC: &[u8; 4] = b"NGP1";
const LIMIT: usize = 16;
const SIGNED: usize = 72;
pub(super) const SIZE: usize = SIGNED + 64;
type Nonce = [u8; 16];

#[derive(Default, Clone, Copy)]
struct Sent {
    nonce: Nonce,
    echoed: u8,
}

pub(super) struct Proof {
    binding: [u8; 32],
    role: u8,
    sent: [Sent; LIMIT],
    count: u8,
    received: [Nonce; LIMIT],
    high: u8,
    acknowledged: u8,
    complete: bool,
}

impl Proof {
    pub(super) fn new(binding: [u8; 32], initiator: bool) -> Self {
        Self {
            binding,
            role: u8::from(initiator),
            sent: [Sent::default(); LIMIT],
            count: 0,
            received: [[0; 16]; LIMIT],
            high: 0,
            acknowledged: 0,
            complete: false,
        }
    }

    pub(super) fn next(&mut self, local: &SigningKey) -> Result<[u8; SIZE]> {
        ensure!(
            usize::from(self.count) < LIMIT,
            "UDP proof budget exhausted"
        );
        let mut nonce = [0; 16];
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| anyhow::anyhow!("UDP proof entropy unavailable"))?;
        ensure!(
            !self.sent.iter().any(|s| s.nonce == nonce),
            "invalid UDP proof challenge"
        );
        self.sent[usize::from(self.count)] = Sent {
            nonce,
            echoed: self.high,
        };
        self.count += 1;
        let mut packet = [0; SIZE];
        packet[..4].copy_from_slice(MAGIC);
        packet[4..8].copy_from_slice(&[
            self.role,
            self.count,
            self.high,
            u8::from(self.acknowledged != 0),
        ]);
        packet[8..40].copy_from_slice(&self.binding);
        packet[40..56].copy_from_slice(&nonce);
        if self.high != 0 {
            packet[56..SIGNED].copy_from_slice(&self.received[usize::from(self.high - 1)]);
        }
        let signature = local.sign(&[DOMAIN, &packet[..SIGNED]].concat());
        packet[SIGNED..].copy_from_slice(&signature.to_bytes());
        Ok(packet)
    }

    pub(super) fn receive(&mut self, packet: &[u8], peer: &VerifyingKey) -> bool {
        if packet.len() != SIZE
            || &packet[..4] != MAGIC
            || packet[4] != (self.role ^ 1)
            || packet[8..40] != self.binding
            || packet[7] > 1
        {
            return false;
        }
        let (seq, ack, ready) = (packet[5], packet[6], packet[7] == 1);
        let mut challenge = [0; 16];
        challenge.copy_from_slice(&packet[40..56]);
        if seq <= self.high
            || usize::from(seq) > LIMIT
            || self.received.contains(&challenge)
            || ack < self.acknowledged
            || ack > self.count
            || (self.complete && !ready)
        {
            return false;
        }
        let echo = &packet[56..SIGNED];
        if ack == 0 {
            if ready || echo != [0; 16] {
                return false;
            }
        } else {
            let sent = self.sent[usize::from(ack - 1)];
            // Readiness requires a round trip for the packet that actually
            // echoed an earlier peer challenge. A simultaneous first probe
            // in each direction cannot satisfy this condition.
            if echo != sent.nonce || (ready && (sent.echoed == 0 || sent.echoed >= seq)) {
                return false;
            }
        }
        let Ok(signature) = Signature::from_slice(&packet[SIGNED..]) else {
            return false;
        };
        if peer
            .verify_strict(&[DOMAIN, &packet[..SIGNED]].concat(), &signature)
            .is_err()
        {
            return false;
        }
        self.received[usize::from(seq - 1)] = challenge;
        self.high = seq;
        self.acknowledged = ack;
        self.complete = ready;
        true
    }

    pub(super) fn complete(&self) -> bool {
        self.complete
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONTEXT: [u8; 32] = [42; 32];

    #[test]
    fn simultaneous_start_needs_mutual_echo_and_survives_loss() -> Result<()> {
        let a = SigningKey::from_bytes(&[1; 32]);
        let b = SigningKey::from_bytes(&[2; 32]);
        let mut left = Proof::new(CONTEXT, true);
        let mut right = Proof::new(CONTEXT, false);
        let old = left.next(&a)?;
        for round in 0..4 {
            let l = left.next(&a)?;
            let r = right.next(&b)?;
            assert!(right.receive(&l, &a.verifying_key()));
            assert!(!right.receive(&old, &a.verifying_key()));
            if round != 2 {
                assert!(left.receive(&r, &b.verifying_key()));
                assert!(!left.receive(&r, &b.verifying_key()));
            }
            assert_eq!(left.complete(), round >= 3);
            assert_eq!(right.complete(), round >= 2);
        }
        Ok(())
    }

    #[test]
    fn bad_signature_role_binding_and_length_do_not_consume_sequence() -> Result<()> {
        let a = SigningKey::from_bytes(&[1; 32]);
        let mut left = Proof::new(CONTEXT, true);
        let mut right = Proof::new(CONTEXT, false);
        let key = a.verifying_key();
        let mut p = left.next(&a)?;
        assert!(!left.receive(&p, &key));
        assert!(!Proof::new([1; 32], false).receive(&p, &key));
        for len in 0..SIZE {
            assert!(!right.receive(&p[..len], &key));
        }
        assert!(!right.receive(&[0; SIZE + 1], &key));
        p[SIZE - 1] ^= 1;
        assert!(!right.receive(&p, &key));
        p[SIZE - 1] ^= 1;
        assert!(right.receive(&p, &key));
        Ok(())
    }

    #[test]
    fn premature_readiness_and_incorrect_echo_are_rejected_even_if_signed() -> Result<()> {
        let a = SigningKey::from_bytes(&[1; 32]);
        let b = SigningKey::from_bytes(&[2; 32]);
        let mut left = Proof::new(CONTEXT, true);
        let mut right = Proof::new(CONTEXT, false);
        let key = b.verifying_key();
        assert!(right.receive(&left.next(&a)?, &a.verifying_key()));
        let p = right.next(&b)?;
        for field in [6, 7, 56] {
            let mut bad = p;
            bad[field] ^= 1;
            let sig = b.sign(&[DOMAIN, &bad[..SIGNED]].concat());
            bad[SIGNED..].copy_from_slice(&sig.to_bytes());
            assert!(!left.receive(&bad, &key));
        }
        assert!(left.receive(&p, &key));
        assert!(!left.complete());
        Ok(())
    }

    #[test]
    fn no_echo_never_succeeds_and_cannot_increase_budget() -> Result<()> {
        let a = SigningKey::from_bytes(&[1; 32]);
        let mut left = Proof::new(CONTEXT, true);
        let mut right = Proof::new(CONTEXT, false);
        for _ in 0..LIMIT {
            assert!(right.receive(&left.next(&a)?, &a.verifying_key()));
        }
        assert!(left.next(&a).is_err());
        assert!(!left.complete() && !right.complete());
        Ok(())
    }
}
