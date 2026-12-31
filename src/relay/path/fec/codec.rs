//! Single-erasure XOR over consecutive, encrypted WireGuard transport packets.
//! Originals are never delayed. A reconstructed packet is only a candidate for
//! the normal WireGuard and inbound policy checks.
use super::super::MAX_BODY;
use std::{collections::VecDeque, time::Duration};

const HEADER: usize = 16;
const TAG: usize = 16;
const META: usize = 15;
const ASSEMBLY: Duration = Duration::from_millis(80);
const RETENTION: Duration = Duration::from_millis(250);
const ORIGINALS: usize = 64;
const PARITIES: usize = 16;

pub(super) fn transport(wg: &[u8]) -> Option<(u32, u64)> {
    if !(HEADER + TAG..=MAX_BODY).contains(&wg.len()) || wg[..4] != [4, 0, 0, 0] {
        return None;
    }
    Some((
        u32::from_le_bytes(wg[4..8].try_into().ok()?),
        u64::from_le_bytes(wg[8..16].try_into().ok()?),
    ))
}

fn xor(dst: &mut [u8], src: &[u8]) {
    for (left, right) in dst.iter_mut().zip(src) {
        *left ^= right;
    }
}

#[derive(Default)]
pub(super) struct Encoder {
    pending: Option<Parity>,
    filled: u8,
}

impl Encoder {
    pub(super) fn push(&mut self, wg: &[u8], group: u8, now: Duration) -> Option<Vec<u8>> {
        let Some((receiver, counter)) =
            transport(wg).filter(|_| wg.len() > HEADER + TAG && matches!(group, 2 | 4))
        else {
            self.pending = None;
            return None;
        };
        if !self.pending.as_ref().is_some_and(|p| {
            p.receiver == receiver
                && p.count == group
                && p.first + u64::from(self.filled) == counter
                && now.saturating_sub(p.created) < ASSEMBLY
        }) {
            self.pending = None;
            counter.checked_add(u64::from(group - 1))?;
            self.filled = 0;
            self.pending = Some(Parity {
                receiver,
                first: counter,
                count: group,
                created: now,
                length: 0,
                bytes: Vec::new(),
            });
        }
        let p = self.pending.as_mut()?;
        let payload = &wg[HEADER..];
        if payload.len() > p.bytes.len() {
            p.bytes.resize(payload.len(), 0);
        }
        p.length ^= payload.len() as u16;
        xor(&mut p.bytes, payload);
        self.filled += 1;
        if self.filled != group {
            return None;
        }
        Some(self.pending.take()?.encode())
    }
}

// The receiver index and first counter determine every omitted transport
// header. One XOR of lengths handles unequal payloads without a length table.
struct Parity {
    receiver: u32,
    first: u64,
    count: u8,
    created: Duration,
    length: u16,
    bytes: Vec<u8>,
}

impl Parity {
    fn encode(self) -> Vec<u8> {
        let mut body = Vec::with_capacity(META + self.bytes.len());
        body.extend(self.receiver.to_le_bytes());
        body.extend(self.first.to_le_bytes());
        body.push(self.count);
        body.extend(self.length.to_le_bytes());
        body.extend(self.bytes);
        body
    }

    fn parse(body: &[u8], now: Duration) -> Option<Self> {
        if !(META + TAG + 1..=META + MAX_BODY - HEADER).contains(&body.len())
            || !matches!(body[12], 2 | 4)
        {
            return None;
        }
        let first = u64::from_le_bytes(body[4..12].try_into().ok()?);
        first.checked_add(u64::from(body[12] - 1))?;
        Some(Self {
            receiver: u32::from_le_bytes(body[..4].try_into().ok()?),
            first,
            count: body[12],
            created: now,
            length: u16::from_le_bytes(body[13..META].try_into().ok()?),
            bytes: body[META..].to_vec(),
        })
    }

    fn contains(&self, receiver: u32, counter: u64) -> bool {
        receiver == self.receiver && (self.first..=self.last()).contains(&counter)
    }

    fn last(&self) -> u64 {
        self.first + u64::from(self.count - 1)
    }
}

struct Original {
    receiver: u32,
    counter: u64,
    created: Duration,
    bytes: Vec<u8>,
}

#[derive(Default)]
pub(super) struct Decoder {
    originals: VecDeque<Original>,
    parities: VecDeque<Parity>,
}

impl Decoder {
    pub(super) fn expire(&mut self, now: Duration) {
        while self
            .originals
            .front()
            .is_some_and(|p| now.saturating_sub(p.created) >= RETENTION)
        {
            self.originals.pop_front();
        }
        while self
            .parities
            .front()
            .is_some_and(|p| now.saturating_sub(p.created) >= RETENTION)
        {
            self.parities.pop_front();
        }
    }

    pub(super) fn data(&mut self, wg: &[u8], now: Duration) -> Option<Vec<u8>> {
        self.expire(now);
        let (receiver, counter) = transport(wg).filter(|_| wg.len() > HEADER + TAG)?;
        if self.originals.len() == ORIGINALS {
            self.originals.pop_front();
        }
        self.originals.push_back(Original {
            receiver,
            counter,
            created: now,
            bytes: wg[HEADER..].to_vec(),
        });
        let slot = self
            .parities
            .iter()
            .position(|p| p.contains(receiver, counter))?;
        self.recover(slot)
    }

    pub(super) fn parity(&mut self, body: &[u8], now: Duration) -> Option<Vec<u8>> {
        self.expire(now);
        let p = Parity::parse(body, now)?;
        // Groups sent by an encoder never overlap. Keep at most one match
        // per original, even on malformed input from an authenticated peer.
        if self
            .parities
            .iter()
            .any(|q| p.receiver == q.receiver && p.first <= q.last() && q.first <= p.last())
        {
            return None;
        }
        if self.parities.len() == PARITIES {
            self.parities.pop_front();
        }
        self.parities.push_back(p);
        self.recover(self.parities.len() - 1)
    }

    fn recover(&mut self, slot: usize) -> Option<Vec<u8>> {
        let p = &self.parities[slot];
        let mut known = [None; 4];
        for packet in &self.originals {
            if p.contains(packet.receiver, packet.counter) {
                known[(packet.counter - p.first) as usize] = Some(packet.bytes.as_slice());
            }
        }
        let mut missing = known[..usize::from(p.count)]
            .iter()
            .enumerate()
            .filter_map(|(i, bytes)| bytes.is_none().then_some(i));
        let index = missing.next();
        if missing.next().is_some() {
            return None;
        }
        let mut p = self.parities.remove(slot)?;
        let counter = p.first + index? as u64;
        let mut largest = 0;
        for bytes in known.into_iter().flatten() {
            if bytes.len() > p.bytes.len() {
                return None;
            }
            largest = largest.max(bytes.len());
            p.length ^= bytes.len() as u16;
            xor(&mut p.bytes, bytes);
        }
        let length = usize::from(p.length);
        if length <= TAG
            || largest.max(length) != p.bytes.len()
            || p.bytes[length..].iter().any(|&b| b != 0)
        {
            return None;
        }
        let mut wg = Vec::with_capacity(HEADER + length);
        wg.extend(4u32.to_le_bytes());
        wg.extend(p.receiver.to_le_bytes());
        wg.extend(counter.to_le_bytes());
        wg.extend(&p.bytes[..length]);
        Some(wg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: Duration = Duration::ZERO;

    fn packet(counter: u64, len: usize) -> Vec<u8> {
        let mut wg = vec![counter as u8; len];
        wg[..4].copy_from_slice(&4u32.to_le_bytes());
        wg[4..8].copy_from_slice(&7u32.to_le_bytes());
        wg[8..16].copy_from_slice(&counter.to_le_bytes());
        wg
    }

    fn parity(data: &[Vec<u8>]) -> Vec<u8> {
        let mut encoder = Encoder::default();
        data.iter()
            .find_map(|wg| encoder.push(wg, data.len() as u8, NOW))
            .unwrap()
    }

    #[test]
    fn every_single_erasure_with_mixed_lengths_and_reordering() {
        let packets = [
            packet(8, 33),
            packet(9, 67),
            packet(10, MAX_BODY),
            packet(11, 98),
        ];
        for data in [&packets[..2], &packets[..]] {
            let body = parity(data);
            assert_eq!(body.len(), data.iter().map(Vec::len).max().unwrap() - 1);
            for (missing, expected) in data.iter().enumerate() {
                let originals = data.iter().enumerate().filter(|(i, _)| *i != missing).rev();
                let mut late = Decoder::default();
                let mut early = Decoder::default();
                assert!(early.parity(&body, NOW).is_none());
                let mut result = None;
                for (_, wg) in originals {
                    assert!(late.data(wg, NOW).is_none());
                    assert!(result.is_none());
                    result = early.data(wg, NOW);
                }
                assert_eq!(result.as_ref(), Some(expected));
                assert_eq!(late.parity(&body, NOW).as_ref(), Some(expected));
                assert!(late.data(expected, NOW).is_none());
                assert!(late.parity(&body, NOW).is_none());
                assert!(late.parities.is_empty());
            }
        }
    }

    #[test]
    fn discontinuity_keepalive_key_change_and_deadline_cancel_assembly() {
        let mut encoder = Encoder::default();
        let mut other = packet(4, 50);
        other[4] ^= 1;
        let keepalive = packet(1, 32);
        assert_eq!(transport(&keepalive), Some((7, 1)));
        for wg in [
            packet(0, 56),
            keepalive,
            packet(3, 51),
            other,
            packet(5, 33),
        ] {
            assert!(encoder.push(&wg, 2, NOW).is_none());
        }
        assert!(encoder.push(&packet(6, 99), 2, ASSEMBLY).is_none());
        assert!(encoder.push(&packet(7, 99), 4, ASSEMBLY).is_none());
        assert!(encoder.push(&packet(8, 99), 2, ASSEMBLY).is_none());
        assert!(encoder.push(&packet(9, 99), 2, ASSEMBLY).is_some());
        assert!(encoder.push(&packet(u64::MAX, 99), 2, ASSEMBLY).is_none());
        assert!(encoder.push(&packet(0, 99), 2, ASSEMBLY).is_none());
    }

    #[test]
    fn two_losses_and_duplicate_originals_do_not_trigger_recovery() {
        let data = [packet(0, 64), packet(1, 64), packet(2, 63), packet(3, 64)];
        let mut dec = Decoder::default();
        let body = parity(&data);
        for wg in [&data[0], &data[0], &data[2]] {
            assert!(dec.data(wg, NOW).is_none());
        }
        assert!(dec.parity(&body, NOW).is_none());
        assert!(dec.parity(&body, NOW).is_none());
        assert_eq!(dec.parities.len(), 1);
        assert!(dec.data(&data[3], RETENTION).is_none());
        assert!(dec.parities.is_empty());
        assert_eq!(dec.originals.len(), 1);
    }

    #[test]
    fn malformed_headers_lengths_and_nonzero_padding_are_rejected() {
        let data = [packet(0, 52), packet(1, 63)];
        let body = parity(&data);
        let mut dec = Decoder::default();
        dec.data(&data[1], NOW);
        for len in 0..body.len() {
            assert!(dec.parity(&body[..len], NOW).is_none());
        }
        for offset in [12, 14, body.len() - 1] {
            let mut bad = body.clone();
            bad[offset] ^= 0xff;
            assert!(dec.parity(&bad, NOW).is_none());
        }
        let mut wrapped = body.clone();
        wrapped[4..12].fill(0xff);
        assert!(dec.parity(&wrapped, NOW).is_none());
        assert!(dec.parity(&vec![0; MAX_BODY], NOW).is_none());
        assert!(dec.parities.is_empty());
        for len in 0..32 {
            assert!(transport(&data[0][..len]).is_none());
        }
        let mut cmd = data[0].clone();
        cmd[0] = 1;
        assert!(transport(&cmd).is_none());
        assert!(transport(&packet(0, MAX_BODY + 1)).is_none());
    }

    #[test]
    fn buffers_are_bounded_even_if_no_group_completes() {
        let mut dec = Decoder::default();
        for i in 0..100 {
            dec.data(&packet(i, 40), NOW);
            dec.parity(
                &parity(&[packet(200 + i * 2, 40), packet(201 + i * 2, 40)]),
                NOW,
            );
        }
        assert_eq!(dec.parities.len(), PARITIES);
        assert_eq!(dec.originals.len(), ORIGINALS);
        dec.expire(RETENTION);
        assert!(dec.parities.is_empty());
        assert!(dec.originals.is_empty());
    }
}
