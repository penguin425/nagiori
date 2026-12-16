use super::*;

mod properties;

const CLIENT: Ipv4Addr = Ipv4Addr::new(10, 250, 0, 2);
const SERVER: Ipv4Addr = Ipv4Addr::new(10, 250, 0, 5);
const SYN: u8 = 2;
const FIN: u8 = 1;
const RST: u8 = 4;
const ACK: u8 = 16;

// Independent reference checksum, with an explicit pseudo-header in fix().
fn checksum(buf: &[u8]) -> u16 {
    let mut sum = 0u32;
    for pair in buf.chunks(2) {
        sum += u32::from(pair[0]) << 8;
        sum += u32::from(pair.get(1).copied().unwrap_or(0));
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn fix(buf: &mut [u8]) {
    buf[10..12].fill(0);
    let ip = checksum(&buf[..20]);
    buf[10..12].copy_from_slice(&ip.to_be_bytes());
    let pos = if buf[9] == 6 { 36 } else { 26 };
    buf[pos..pos + 2].fill(0);
    let mut pseudo = buf[12..20].to_vec();
    pseudo.extend([0, buf[9]]);
    pseudo.extend(((buf.len() - 20) as u16).to_be_bytes());
    pseudo.extend_from_slice(&buf[20..]);
    let mut c = checksum(&pseudo);
    if buf[9] == 17 && c == 0 {
        c = 0xffff;
    }
    buf[pos..pos + 2].copy_from_slice(&c.to_be_bytes());
}

fn packet(reply: bool, proto: u8, len: usize) -> Vec<u8> {
    let mut buf = vec![0; len];
    buf[0] = 0x45;
    buf[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    buf[6] = 0x40;
    buf[8] = 64;
    buf[9] = proto;
    let (src, dst, sp, dp) = if reply {
        (SERVER, CLIENT, 22u16, 50020u16)
    } else {
        (CLIENT, SERVER, 50020u16, 22u16)
    };
    buf[12..16].copy_from_slice(&src.octets());
    buf[16..20].copy_from_slice(&dst.octets());
    buf[20..22].copy_from_slice(&sp.to_be_bytes());
    buf[22..24].copy_from_slice(&dp.to_be_bytes());
    buf
}

fn udp(reply: bool) -> Vec<u8> {
    let mut buf = packet(reply, 17, 31);
    buf[24..26].copy_from_slice(&11u16.to_be_bytes());
    buf[28..].copy_from_slice(b"abc");
    fix(&mut buf);
    buf
}

fn tcp(reply: bool, flags: u8, seq: u32, ack: u32) -> Vec<u8> {
    let mut buf = packet(reply, 6, 40);
    buf[24..28].copy_from_slice(&seq.to_be_bytes());
    buf[28..32].copy_from_slice(&ack.to_be_bytes());
    buf[32] = 0x50;
    buf[33] = flags;
    fix(&mut buf);
    buf
}

fn send(flows: &mut Flows, buf: &[u8], sec: u64, allow: bool) -> bool {
    let (src, dst) = if buf[12..16] == CLIENT.octets() {
        (CLIENT, SERVER)
    } else {
        (SERVER, CLIENT)
    };
    flows.permit(buf, src, dst, Duration::from_secs(sec), |_, _| allow)
}

#[test]
fn udp_acl_tuple_and_generation() {
    let mut flows = Flows::new(4);
    assert!(!send(&mut flows, &udp(false), 0, false));
    assert!(!send(&mut flows, &udp(true), 0, false));
    assert!(flows.permit(
        &udp(false),
        CLIENT,
        SERVER,
        Duration::ZERO,
        |proto, port| (proto, port) == (Protocol::Udp, 22)
    ));
    assert!(send(&mut flows, &udp(true), 1, false));
    // A response must match both ports and the original protocol.
    for i in [21, 23] {
        let mut changed = udp(true);
        changed[i] ^= 1;
        fix(&mut changed);
        assert!(!send(&mut flows, &changed, 2, false));
    }
    assert!(!send(&mut flows, &tcp(true, ACK, 1, 1), 2, true));
    flows.clear();
    assert!(!send(&mut flows, &udp(true), 3, false));
    assert!(flows.expiry.is_empty());
}

#[test]
fn bounded_table_refresh_and_expiry() {
    let mut flows = Flows::new(1);
    assert!(!send(&mut Flows::new(0), &udp(false), 0, true));
    assert!(send(&mut flows, &udp(false), 0, true));
    for now in 1..=30 {
        assert!(send(&mut flows, &udp(true), now, false));
        assert_eq!(flows.expiry.len(), 1);
    }
    let other = tcp(false, SYN, 1, 0);
    assert!(!send(&mut flows, &other, 59, true));
    assert!(!send(&mut flows, &udp(true), 60, false));
    assert!(send(&mut flows, &other, 60, true));
    assert!(!send(&mut flows, &tcp(true, SYN | ACK, 10, 2), 90, true));
    assert!(send(&mut flows, &udp(false), 90, true));
    assert!(!send(&mut flows, &udp(true), 89, true));
    assert!(!send(&mut flows, &udp(true), 91, false));
}

#[test]
fn addresses_and_ipv4_framing() {
    let mut flows = Flows::new(1);
    for (src, dst) in [
        (SERVER, CLIENT),
        (CLIENT, Ipv4Addr::LOCALHOST),
        (SERVER, SERVER),
    ] {
        assert!(!flows.permit(&udp(false), src, dst, Duration::ZERO, |_, _| true));
    }
    for (i, value) in [
        (0, 0x65),
        (0, 0x46),
        (3, 29),
        (6, 0x80),
        (6, 0x20),
        (7, 1),
        (8, 0),
        (9, 1),
        (25, 8),
        (23, 0),
    ] {
        let mut buf = udp(false);
        buf[i] = value;
        fix(&mut buf);
        assert!(!send(&mut flows, &buf, 0, true), "byte {i}");
    }
    for buf in [udp(false), tcp(false, SYN, 1, 0)] {
        for len in 0..buf.len() {
            let mut truncated = buf[..len].to_vec();
            if len >= 20 {
                truncated[2..4].copy_from_slice(&(len as u16).to_be_bytes());
                truncated[10..12].fill(0);
                let ip = checksum(&truncated[..20]);
                truncated[10..12].copy_from_slice(&ip.to_be_bytes());
            }
            assert!(!flows.permit(&truncated, CLIENT, SERVER, Duration::ZERO, |_, _| true));
        }
    }
    assert!(flows.active.is_empty());
}

#[test]
fn checksum_failures_do_not_refresh() {
    let mut flows = Flows::new(2);
    assert!(send(&mut flows, &udp(false), 0, true));
    for i in [4, 10, 26, 30] {
        let mut bad = udp(true);
        bad[i] ^= 1;
        assert!(!send(&mut flows, &bad, 29, true));
    }
    let mut omitted = udp(true);
    omitted[26..28].fill(0);
    assert!(!send(&mut flows, &omitted, 29, true));
    let mut bad = tcp(false, SYN, 1, 0);
    bad[25] ^= 1;
    assert!(!send(&mut flows, &bad, 29, true));
    assert!(!send(&mut flows, &udp(true), 30, false));
}

#[test]
fn tcp_invalid_flags_offsets_and_options() {
    let mut flows = Flows::new(4);
    for flags in [0, ACK, FIN, RST, SYN | FIN, SYN | RST, SYN | ACK] {
        assert!(!send(&mut flows, &tcp(false, flags, 1, 0), 0, true));
    }
    for offset in [0x40, 0x60, 0x5e] {
        let mut bad = tcp(false, SYN, 1, 0);
        bad[32] = offset;
        fix(&mut bad);
        assert!(!send(&mut flows, &bad, 0, true));
    }
    let mut syn = tcp(false, SYN, 1, 0);
    syn.extend([2, 0, 5, 180]);
    syn[3] = 44;
    fix(&mut syn);
    assert!(!send(&mut flows, &syn, 0, true)); // SYN with payload
    syn[32] = 0x60;
    for size in [0, 1, 5, 255] {
        syn[41] = size;
        fix(&mut syn);
        assert!(!send(&mut flows, &syn, 0, true));
    }
    syn[41] = 4;
    fix(&mut syn);
    assert!(send(&mut flows, &syn, 0, true));
}

fn open(flows: &mut Flows) {
    let syn = tcp(false, SYN, u32::MAX, 0);
    let syn_ack = tcp(true, SYN | ACK, 99, 0);
    assert!(
        flows.permit(&syn, CLIENT, SERVER, Duration::ZERO, |proto, port| (
            proto, port
        ) == (
            Protocol::Tcp,
            22
        ))
    );
    assert!(send(flows, &syn, 0, false)); // retransmit
    assert!(!send(flows, &tcp(true, SYN, 99, 0), 0, true));
    assert!(!send(flows, &tcp(true, ACK, 99, 0), 0, true));
    assert!(!send(flows, &tcp(true, SYN | ACK, 99, 1), 0, true));
    assert!(send(flows, &syn_ack, 0, false));
    assert!(send(flows, &syn_ack, 0, false));
    assert!(!send(flows, &tcp(false, ACK, 0, 99), 0, true));
    assert!(send(flows, &tcp(false, ACK, 0, 100), 0, false));
    assert!(!send(flows, &syn, 0, true));
}

#[test]
fn tcp_handshake_and_orderly_close() {
    let mut flows = Flows::new(1);
    open(&mut flows);
    let mut data = tcp(true, ACK | 8, 100, 0);
    data.extend(*b"hello");
    data[3] = 45;
    fix(&mut data);
    assert!(send(&mut flows, &data, 60, false));
    assert!(send(&mut flows, &tcp(true, FIN | ACK, 105, 0), 61, false));
    assert!(send(&mut flows, &tcp(false, FIN | ACK, 0, 106), 62, false));
    let last = tcp(true, ACK, 106, 1);
    assert!(send(&mut flows, &last, 63, false));
    assert!(!send(&mut flows, &last, 64, true));
    assert!(flows.active.is_empty() && flows.expiry.is_empty());
}

#[test]
fn tcp_reset_expiry_and_policy_change() {
    for reason in ["reset", "expired", "generation"] {
        let mut flows = Flows::new(1);
        open(&mut flows);
        let now = match reason {
            "reset" => {
                assert!(send(&mut flows, &tcp(true, RST, 100, 0), 1, false));
                2
            }
            "expired" => 7440,
            _ => {
                flows.clear();
                2
            }
        };
        assert!(!send(&mut flows, &tcp(true, ACK, 100, 0), now, true));
        assert!(!send(&mut flows, &tcp(false, ACK, 0, 100), now, true));
    }
}
