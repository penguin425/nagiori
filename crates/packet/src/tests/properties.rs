//! Synthetic bytes only. Reproduce any run with the decimal seed and case count
//! printed by the test harness. Keep both individual inputs and total work bounded.
use super::*;

struct Generator(u64);

impl Generator {
    fn run(mut case: impl FnMut(&mut Self)) {
        let setting = |key: &str, default| {
            std::env::var(key).map_or(default, |s| s.parse::<u64>().expect("unsigned decimal"))
        };
        let seed = setting("NAGIORI_PACKET_SEED", 0x4e41_4749_4f52_4900);
        let count = setting("NAGIORI_PACKET_CASES", 256);
        assert!((1..=10_000).contains(&count), "expected 1..=10000 cases");
        eprintln!("NAGIORI_PACKET_SEED={seed} NAGIORI_PACKET_CASES={count}");
        let mut rng = Self(seed);
        for _ in 0..count {
            case(&mut rng);
        }
    }

    // SplitMix64 is deterministic across platforms, including with a zero seed.
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }

    fn fill(&mut self, bytes: &mut [u8]) {
        for chunk in bytes.chunks_mut(8) {
            chunk.copy_from_slice(&self.next().to_le_bytes()[..chunk.len()]);
        }
    }

    fn datagram(&mut self, reply: bool, port: u16, size: usize) -> Vec<u8> {
        let mut buf = packet(reply, 17, 28 + size);
        let service = if reply { 20 } else { 22 };
        buf[service..service + 2].copy_from_slice(&port.to_be_bytes());
        buf[24..26].copy_from_slice(&((size + 8) as u16).to_be_bytes());
        self.fill(&mut buf[28..]);
        fix(&mut buf);
        buf
    }

    fn syn(&mut self, sequence: u32) -> Vec<u8> {
        let mut buf = tcp(false, SYN, sequence, 0);
        // NOP padding followed by an MSS, up to the largest TCP header.
        let padding = 4 * self.below(10);
        buf.extend(std::iter::repeat_n(1, padding));
        buf.extend([2, 4, 5, 180]);
        buf[3] = buf.len() as u8;
        buf[32] = (((buf.len() - 20) / 4) as u8) << 4;
        fix(&mut buf);
        buf
    }
}

#[test]
fn udp_roundtrip_sizes_and_return_ports() {
    let check = |rng: &mut Generator, size| {
        let port = 1 + rng.below(65535) as u16;
        let outgoing = rng.datagram(false, port, size);
        let incoming = rng.datagram(true, port, size);
        let mut flows = Flows::new(2);
        let allow = |p, service| p == Protocol::Udp && service == port;
        assert!(flows.permit(&outgoing, CLIENT, SERVER, Duration::ZERO, allow));
        let other = rng.datagram(true, port.wrapping_add(1).max(1), size);
        assert!(!send(&mut flows, &other, 1, false));
        assert!(send(&mut flows, &incoming, 2, false));
        flows.clear();
        assert!(!send(&mut flows, &incoming, 3, false));
    };
    // Empty payload, checksum padding, inner MTU boundaries and maximum IPv4.
    for size in [0, 1, 1251, 1252, 1352, 65507] {
        check(&mut Generator(123), size);
    }
    Generator::run(|rng| {
        let size = rng.below(1473);
        check(rng, size);
    });
}

#[test]
fn tcp_roundtrip_options_sequences_and_retransmits() {
    Generator::run(|rng| {
        let mut flows = Flows::new(1);
        let client = rng.next() as u32;
        let server = rng.next() as u32;
        let syn = rng.syn(client);
        let c = client.wrapping_add(1);
        let s = server.wrapping_add(1);
        assert!(send(&mut flows, &syn, 0, true));
        assert!(send(&mut flows, &syn, 1, false));
        let wrong = tcp(true, SYN | ACK, server, c ^ (1 << rng.below(32)));
        assert!(!send(&mut flows, &wrong, 2, true));
        let reply = tcp(true, SYN | ACK, server, c);
        assert!(send(&mut flows, &reply, 3, false));
        assert!(send(&mut flows, &tcp(false, ACK, c, s), 4, false));
        let size = 1 + rng.below(1240);
        let mut data = tcp(true, ACK, s, c);
        data.resize(40 + size, 0);
        rng.fill(&mut data[40..]);
        data[2..4].copy_from_slice(&((40 + size) as u16).to_be_bytes());
        fix(&mut data);
        assert!(send(&mut flows, &data, 5, false));
        let ack = tcp(false, ACK, c, s.wrapping_add(size as u32));
        assert!(send(&mut flows, &ack, 6, false));
        flows.clear();
        assert!(!send(&mut flows, &ack, 7, true));
    });
}

fn reject(buf: &[u8]) {
    assert!(ipv4::parse(buf, CLIENT, SERVER).is_none());
    let mut flows = Flows::new(1);
    let mut called = false;
    assert!(!flows.permit(buf, CLIENT, SERVER, Duration::ZERO, |_, _| {
        called = true;
        true
    }));
    assert!(!called && flows.active.is_empty() && flows.expiry.is_empty());
}

#[test]
fn strict_framing_truncation_and_single_bit_errors() {
    Generator::run(|rng| {
        let size = rng.below(1473);
        let sequence = rng.next() as u32;
        for mut buf in [rng.datagram(false, 443, size), rng.syn(sequence)] {
            assert!(ipv4::parse(&buf, CLIENT, SERVER).is_some());
            let cut = rng.below(buf.len());
            reject(&buf[..cut]);
            // A shorter but checksummed outer header must not conceal the
            // incomplete datagram or the truncated TCP options.
            if cut >= 20 {
                let mut shortened = buf[..cut].to_vec();
                shortened[2..4].copy_from_slice(&(cut as u16).to_be_bytes());
                shortened[10..12].fill(0);
                let sum = checksum(&shortened[..20]);
                shortened[10..12].copy_from_slice(&sum.to_be_bytes());
                reject(&shortened);
            }
            buf.push(rng.next() as u8);
            reject(&buf);
            buf.pop();
            let offset = rng.below(buf.len());
            buf[offset] ^= 1 << rng.below(8);
            reject(&buf);
        }
    });
}

#[test]
fn malformed_fields_rejected_with_correct_checksums() {
    Generator::run(|rng| {
        let sequence = rng.next() as u32;
        let mut syn = rng.syn(sequence);
        // Last four bytes hold a full option, so any length above four overruns it.
        let length = syn.len() - 3;
        syn[length] = 5 + rng.below(251) as u8;
        fix(&mut syn);
        reject(&syn);
        let size = rng.below(512);
        let mut buf = rng.datagram(false, 443, size);
        match rng.below(5) {
            0 => buf[8] = 0,
            1 => buf[6] |= 0x20,
            2 => buf[7] = 1 + rng.below(255) as u8,
            3 => buf[20..22].fill(0),
            _ => buf[24..26].copy_from_slice(&((size + 7) as u16).to_be_bytes()),
        }
        fix(&mut buf);
        reject(&buf);
    });
}

#[test]
fn udp_table_matches_bounded_idle_timeout_model() {
    // Compare both internal indexes against a small independent model of eight
    // services competing for three slots, including policy resets and expiry.
    let mut flows = Flows::new(3);
    let mut expiry = [0; 8];
    let mut now = 0;
    Generator::run(|rng| {
        if rng.below(31) == 0 {
            flows.clear();
            expiry.fill(0);
        }
        now += rng.next() % 13;
        let index = rng.below(expiry.len());
        let reply = rng.below(2) == 0;
        let grant = !reply && rng.below(4) != 0;
        let packet = rng.datagram(reply, 1000 + index as u16, 7);
        let used = expiry.iter().filter(|&&t| t > now).count();
        let expected = expiry[index] > now || (grant && used < 3);
        assert_eq!(send(&mut flows, &packet, now, grant), expected);
        if expected {
            expiry[index] = now + 30;
        }
        assert_eq!(
            flows.active.len(),
            expiry.iter().filter(|&&t| t > now).count()
        );
        assert_eq!(flows.expiry.len(), flows.active.len());
        for (&key, &(_, deadline)) in &flows.active {
            assert!(flows.expiry.contains(&(deadline, key)));
            assert_eq!(
                expiry[usize::from(key.dst.port()) - 1000],
                deadline.as_secs()
            );
        }
    });
}
