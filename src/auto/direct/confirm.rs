//! Final path verification after both TLS identity proofs. The packet loop
//! pins the socket, schedules checks and enforces the exchange deadline.
use anyhow::{ensure, Result};
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use sha2::Sha256;
use zeroize::Zeroizing;

const DOMAIN: &[u8] = b"nagiori/v3/g09/path-confirm/hmac-sha256\0";
const LIMIT: usize = 24;
const TAG: usize = 32;
const HEADER: usize = 17;
const ECHO: usize = HEADER + 16;
const PAD: usize = ECHO + 16;
type Nonce = [u8; 16];

#[derive(Default, Clone, Copy)]
struct Sent {
    challenge: Nonce,
    echoed: u8,
    ready: bool,
}

pub(super) struct Confirm {
    key: Zeroizing<[u8; 32]>,
    binding: [u8; 32],
    epoch: u64,
    role: u8,
    size: usize,
    sent: [Sent; LIMIT],
    received: [Nonce; LIMIT],
    count: u8,
    high: u8,
    acknowledged: u8,
    complete: bool,
    peer_complete: bool,
}

impl Confirm {
    pub(super) fn new(
        key: Zeroizing<[u8; 32]>,
        binding: [u8; 32],
        epoch: u64,
        client: bool,
        size: usize,
    ) -> Result<Self> {
        ensure!(
            *key != [0; 32] && epoch != 0,
            "invalid path confirmation key or epoch"
        );
        ensure!(
            (128..=1472).contains(&size),
            "invalid path confirmation size"
        );
        Ok(Self {
            key,
            binding,
            epoch,
            role: u8::from(client),
            size,
            sent: [Sent::default(); LIMIT],
            received: [[0; 16]; LIMIT],
            count: 0,
            high: 0,
            acknowledged: 0,
            complete: false,
            peer_complete: false,
        })
    }

    fn mac(&self, body: &[u8]) -> Result<Hmac<Sha256>> {
        let mut mac = Hmac::<Sha256>::new_from_slice(&*self.key)
            .map_err(|_| anyhow::anyhow!("invalid path confirmation key"))?;
        mac.update(DOMAIN);
        mac.update(&self.binding);
        mac.update(body);
        Ok(mac)
    }

    pub(super) fn next(&mut self) -> Result<Vec<u8>> {
        ensure!(
            usize::from(self.count) < LIMIT,
            "path confirmation budget exhausted"
        );
        let mut challenge = [0; 16];
        OsRng
            .try_fill_bytes(&mut challenge)
            .map_err(|_| anyhow::anyhow!("path confirmation entropy unavailable"))?;
        ensure!(
            challenge != [0; 16] && !self.sent.iter().any(|s| s.challenge == challenge),
            "invalid path confirmation challenge"
        );
        let mut packet = vec![0; self.size];
        let (body, tag) = packet.split_at_mut(self.size - TAG);
        body[..4].copy_from_slice(b"NGK1");
        body[4..12].copy_from_slice(&self.epoch.to_be_bytes());
        body[12..HEADER].copy_from_slice(&[
            2,
            self.role,
            self.count + 1,
            self.high,
            u8::from(self.acknowledged != 0),
        ]);
        body[HEADER..ECHO].copy_from_slice(&challenge);
        if self.high > 0 {
            body[ECHO..PAD].copy_from_slice(&self.received[usize::from(self.high - 1)]);
        }
        tag.copy_from_slice(&self.mac(body)?.finalize().into_bytes());
        self.sent[usize::from(self.count)] = Sent {
            challenge,
            echoed: self.high,
            ready: self.acknowledged != 0,
        };
        self.count += 1;
        Ok(packet)
    }

    pub(super) fn receive(&mut self, packet: &[u8]) -> bool {
        if packet.len() != self.size
            || &packet[..4] != b"NGK1"
            || packet[4..12] != self.epoch.to_be_bytes()
            || packet[12] != 2
            || packet[13] != (self.role ^ 1)
            || packet[16] > 1
        {
            return false;
        }
        let (seq, ack, ready) = (packet[14], packet[15], packet[16] == 1);
        let mut challenge = [0; 16];
        challenge.copy_from_slice(&packet[HEADER..ECHO]);
        if seq <= self.high
            || usize::from(seq) > LIMIT
            || challenge == [0; 16]
            || self.received.contains(&challenge)
            || ack < self.acknowledged
            || ack > self.count
            || (self.complete && !ready)
        {
            return false;
        }
        let echo = &packet[ECHO..PAD];
        if ack == 0 {
            if ready || echo != [0; 16] {
                return false;
            }
        } else {
            let sent = self.sent[usize::from(ack - 1)];
            // Peer readiness is meaningful only when its response identifies
            // a local packet that itself echoed an earlier peer challenge.
            if echo != sent.challenge || (ready && (sent.echoed == 0 || sent.echoed >= seq)) {
                return false;
            }
        }
        let (body, tag) = packet.split_at(self.size - TAG);
        if body[PAD..].iter().any(|v| *v != 0)
            || !self
                .mac(body)
                .is_ok_and(|mac| mac.verify_slice(tag).is_ok())
        {
            return false;
        }
        self.received[usize::from(seq - 1)] = challenge;
        self.high = seq;
        self.acknowledged = ack;
        self.complete = ready;
        // A valid echo of our own ready frame means the peer has seen
        // enough to complete its side too. Keep retransmitting until then.
        self.peer_complete |= ready && self.sent[usize::from(ack - 1)].ready;
        true
    }

    pub(super) fn peer_complete(&self) -> bool {
        self.peer_complete
    }

    pub(super) fn complete(&self) -> bool {
        self.complete
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn side(client: bool, size: usize) -> Result<Confirm> {
        Confirm::new(Zeroizing::new([7; 32]), [8; 32], 9, client, size)
    }

    #[test]
    fn both_sides_need_mutual_echoes_even_with_reordering_and_loss() -> Result<()> {
        for size in [128, 1312, 1472] {
            let mut a = side(true, size)?;
            let mut b = side(false, size)?;
            let delayed = a.next()?;
            assert_eq!(delayed.len(), size);
            assert_eq!(&delayed[..4], b"NGK1");
            assert_eq!(&delayed[4..12], &9u64.to_be_bytes());
            assert_eq!(delayed[12], 2);
            for round in 0..4 {
                let left = a.next()?;
                let right = b.next()?;
                assert!(b.receive(&left));
                assert!(!b.receive(&left));
                assert!(!b.receive(&delayed));
                if round != 2 {
                    assert!(a.receive(&right));
                }
                assert_eq!(b.complete(), round >= 2);
                assert_eq!(a.complete(), round >= 3);
                if round == 2 {
                    assert!(!b.peer_complete());
                }
            }
            assert!(a.receive(&b.next()?));
            assert!(b.receive(&a.next()?));
            assert!(a.peer_complete() && b.peer_complete());
        }
        Ok(())
    }

    #[test]
    fn wrong_key_binding_epoch_role_size_and_modified_bytes_fail_closed() -> Result<()> {
        let mut a = side(true, 128)?;
        let mut b = side(false, 128)?;
        let first = a.next()?;
        assert!(!a.receive(&first));
        assert!(!side(false, 129)?.receive(&first));
        for (key, context, epoch) in [(6, 8, 9), (7, 6, 9), (7, 8, 8)] {
            let mut other =
                Confirm::new(Zeroizing::new([key; 32]), [context; 32], epoch, false, 128)?;
            assert!(!other.receive(&first));
        }
        for i in 0..first.len() {
            assert!(!b.receive(&first[..i]));
            let mut bad = first.clone();
            bad[i] ^= 1;
            assert!(!b.receive(&bad));
        }
        assert!(b.receive(&first));
        assert!(!b.complete());
        Ok(())
    }

    #[test]
    fn authenticated_early_ready_bad_echo_and_nonzero_padding_do_not_consume_sequence() -> Result<()>
    {
        let mut a = side(true, 128)?;
        let mut b = side(false, 128)?;
        assert!(b.receive(&a.next()?));
        let answer = b.next()?;
        for i in [15, 16, ECHO, PAD] {
            let mut packet = answer.clone();
            let (body, tag) = packet.split_at_mut(128 - TAG);
            body[i] ^= 1;
            tag.copy_from_slice(&b.mac(body)?.finalize().into_bytes());
            assert!(!a.receive(&packet));
        }
        assert!(a.receive(&answer));
        assert!(!a.complete());
        Ok(())
    }

    #[test]
    fn one_way_reachability_never_unlocks_or_extends_the_budget() -> Result<()> {
        assert!(side(true, 127).is_err());
        assert!(side(true, 1473).is_err());
        assert!(Confirm::new(Zeroizing::new([0; 32]), [8; 32], 1, true, 128).is_err());
        assert!(Confirm::new(Zeroizing::new([7; 32]), [8; 32], 0, true, 128).is_err());
        let mut a = side(true, 128)?;
        let mut b = side(false, 128)?;
        for _ in 0..LIMIT {
            assert!(b.receive(&a.next()?));
        }
        assert!(a.next().is_err());
        assert!(!a.complete() && !b.complete());
        Ok(())
    }
}
