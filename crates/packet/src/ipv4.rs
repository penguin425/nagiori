use super::{tcp::Segment, Protocol, Tuple};
use std::net::{Ipv4Addr, SocketAddrV4};

fn words(bytes: &[u8]) -> u32 {
    let (pairs, tail) = bytes.as_chunks::<2>();
    let sum: u32 = pairs
        .iter()
        .map(|&p| u32::from(u16::from_be_bytes(p)))
        .sum();
    sum + tail.first().map_or(0, |&hi| (hi as u32) << 8)
}

fn valid_sum(mut sum: u32) -> bool {
    while sum > 0xffff {
        sum = (sum >> 16) + (sum & 0xffff);
    }
    sum == 0xffff
}

fn unicast(address: Ipv4Addr) -> bool {
    matches!(address.octets()[0], 1..=126 | 128..=223)
}

pub(super) fn parse(
    packet: &[u8],
    src: Ipv4Addr,
    dst: Ipv4Addr,
) -> Option<(Tuple, Option<Segment>)> {
    // Strict inner packet framing. No IP options, fragments or reserved flag.
    let ip = packet.get(..20)?;
    if ip[0] != 0x45
        || usize::from(u16::from_be_bytes([ip[2], ip[3]])) != packet.len()
        || u16::from_be_bytes([ip[6], ip[7]]) & !0x4000 != 0
        || ip[8] == 0
        || src == dst
        || !unicast(src)
        || !unicast(dst)
        || ip[12..16] != src.octets()
        || ip[16..20] != dst.octets()
        || !valid_sum(words(ip))
    {
        return None;
    }
    let data = packet.get(20..)?;
    let (proto, tcp) = match ip[9] {
        6 => (Protocol::Tcp, Some(Segment::parse(data)?)),
        // Require a UDP checksum even though IPv4 permits its omission.
        17 if data.len() >= 8
            && usize::from(u16::from_be_bytes([data[4], data[5]])) == data.len()
            && data[6..8] != [0, 0] =>
        {
            (Protocol::Udp, None)
        }
        _ => return None,
    };
    // IPv4 total length bounds the sum, including pseudo-header, below u32::MAX.
    let pseudo = words(&ip[12..20]) + u32::from(ip[9]) + data.len() as u32;
    if !valid_sum(pseudo + words(data)) {
        return None;
    }
    let src_port = u16::from_be_bytes([data[0], data[1]]);
    let dst_port = u16::from_be_bytes([data[2], data[3]]);
    if src_port == 0 || dst_port == 0 {
        return None;
    }
    let key = Tuple {
        src: SocketAddrV4::new(src, src_port),
        dst: SocketAddrV4::new(dst, dst_port),
        proto,
    };
    Some((key, tcp))
}
