//! Restricted IPv4 STUN Binding profile. A PADDING attribute (RFC 5780)
//! keeps each request as large as the reply. The observer adds an opaque,
//! short-lived cookie to prove receipt on this exact address and port.
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::net::{Ipv4Addr, SocketAddrV4};

pub(super) const SIZE: usize = 72;
const MAGIC: u32 = 0x2112_a442;
const PADDING: [u8; 4] = [0x00, 0x26, 0, 48];
const XOR_IPV4: [u8; 6] = [0x00, 0x20, 0, 8, 0, 1];
// Private comprehension-optional attribute 0xc10f. Its value is the
// issuance time in Unix seconds (u32, big-endian) followed by the HMAC.
const COOKIE: [u8; 4] = [0xc1, 0x0f, 0, 36];

fn header(kind: u16, tx: [u8; 12]) -> [u8; 20] {
    let mut bytes = [0; 20];
    bytes[..2].copy_from_slice(&kind.to_be_bytes());
    bytes[2..4].copy_from_slice(&((SIZE - 20) as u16).to_be_bytes());
    bytes[4..8].copy_from_slice(&MAGIC.to_be_bytes());
    bytes[8..].copy_from_slice(&tx);
    bytes
}

pub(super) fn request(tx: [u8; 12]) -> [u8; SIZE] {
    let mut bytes = [0; SIZE];
    bytes[..20].copy_from_slice(&header(0x0001, tx));
    bytes[20..24].copy_from_slice(&PADDING);
    bytes
}

fn mac(secret: &[u8; 32], addr: SocketAddrV4, tx: [u8; 12], issued: u32) -> Option<Hmac<Sha256>> {
    let mut h = Hmac::<Sha256>::new_from_slice(secret).ok()?;
    h.update(b"nagiori/stun/cookie/ipv4/v1\0");
    h.update(&addr.ip().octets());
    h.update(&addr.port().to_be_bytes());
    h.update(&tx);
    h.update(&issued.to_be_bytes());
    Some(h)
}

pub(super) fn respond(
    packet: &[u8],
    source: SocketAddrV4,
    secret: &[u8; 32],
    now: u64,
) -> Option<[u8; SIZE]> {
    let tx = packet.get(8..20)?.try_into().ok()?;
    // The fixed format excludes alternate destinations and arbitrary echoes.
    if packet != request(tx) {
        return None;
    }
    let issued = u32::try_from(now).ok()?;
    let tag = mac(secret, source, tx, issued)?.finalize().into_bytes();
    let mut bytes = [0; SIZE];
    bytes[..20].copy_from_slice(&header(0x0101, tx));
    bytes[20..26].copy_from_slice(&XOR_IPV4);
    bytes[26..28].copy_from_slice(&(source.port() ^ (MAGIC >> 16) as u16).to_be_bytes());
    bytes[28..32].copy_from_slice(&(u32::from(*source.ip()) ^ MAGIC).to_be_bytes());
    bytes[32..36].copy_from_slice(&COOKIE);
    bytes[36..40].copy_from_slice(&issued.to_be_bytes());
    bytes[40..].copy_from_slice(&tag);
    Some(bytes)
}

// The requester cannot verify the observer's cookie. This result is only
// a candidate until the observer verifies it during registration.
pub(super) fn parse(packet: &[u8], tx: [u8; 12]) -> Option<(SocketAddrV4, [u8; 36])> {
    if packet.len() != SIZE
        || packet[..20] != header(0x0101, tx)
        || packet[20..26] != XOR_IPV4
        || packet[32..36] != COOKIE
    {
        return None;
    }
    let port = u16::from_be_bytes(packet[26..28].try_into().ok()?) ^ (MAGIC >> 16) as u16;
    let ip = Ipv4Addr::from(u32::from_be_bytes(packet[28..32].try_into().ok()?) ^ MAGIC);
    Some((SocketAddrV4::new(ip, port), packet[36..].try_into().ok()?))
}

pub(super) fn valid_cookie(
    secret: &[u8; 32],
    addr: SocketAddrV4,
    tx: [u8; 12],
    cookie: &[u8; 36],
    now: u64,
) -> bool {
    let issued = u32::from_be_bytes([cookie[0], cookie[1], cookie[2], cookie[3]]);
    now.checked_sub(u64::from(issued))
        .is_some_and(|age| age < 20)
        && mac(secret, addr, tx, issued).is_some_and(|h| h.verify_slice(&cookie[4..]).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADDR: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 32853);
    const TX: [u8; 12] = [7; 12];
    const SECRET: [u8; 32] = [2; 32];

    #[test]
    fn binding_matches_rfc_5769_ipv4_example_without_amplification() {
        let req = request(TX);
        let reply = respond(&req, ADDR, &SECRET, 100).unwrap();
        assert_eq!(reply.len(), req.len());
        assert_eq!(
            &reply[20..32],
            &[0, 32, 0, 8, 0, 1, 0xa1, 0x47, 0xe1, 0x12, 0xa6, 0x43]
        );
        let (addr, cookie) = parse(&reply, TX).unwrap();
        assert_eq!(addr, ADDR);
        assert!(valid_cookie(&SECRET, addr, TX, &cookie, 100));
        assert!(valid_cookie(&SECRET, addr, TX, &cookie, 119));
        assert!(!valid_cookie(&SECRET, addr, TX, &cookie, 120));
        assert!(!valid_cookie(&SECRET, addr, TX, &cookie, 99));
    }

    #[test]
    fn cookie_is_bound_to_address_port_transaction_time_and_observer() {
        let reply = respond(&request(TX), ADDR, &SECRET, 100).unwrap();
        let (addr, cookie) = parse(&reply, TX).unwrap();
        let mut changed = addr;
        changed.set_port(addr.port() + 1);
        assert!(!valid_cookie(&SECRET, changed, TX, &cookie, 110));
        changed = addr;
        changed.set_ip(Ipv4Addr::new(192, 0, 2, 2));
        assert!(!valid_cookie(&SECRET, changed, TX, &cookie, 110));
        assert!(!valid_cookie(&SECRET, addr, [8; 12], &cookie, 110));
        assert!(!valid_cookie(&[3; 32], addr, TX, &cookie, 110));
        for i in 0..cookie.len() {
            let mut altered = cookie;
            altered[i] ^= 1;
            assert!(!valid_cookie(&SECRET, addr, TX, &altered, 110));
        }
    }

    #[test]
    fn only_exact_binding_messages_pass() {
        let req = request(TX);
        let reply = respond(&req, ADDR, &SECRET, 100).unwrap();
        assert!(parse(&reply, [8; 12]).is_none());
        assert!(respond(&req, ADDR, &SECRET, u64::MAX).is_none());
        for n in 0..SIZE {
            assert!(respond(&req[..n], ADDR, &SECRET, 100).is_none());
            assert!(parse(&reply[..n], TX).is_none());
        }
        assert!(respond(&[req.as_slice(), &[0]].concat(), ADDR, &SECRET, 100).is_none());
        assert!(parse(&[reply.as_slice(), &[0]].concat(), TX).is_none());
        for i in (0..8).chain(20..SIZE) {
            let mut altered = req;
            altered[i] ^= 1;
            assert!(respond(&altered, ADDR, &SECRET, 100).is_none());
        }
        for i in (0..26).chain(32..36) {
            let mut altered = reply;
            altered[i] ^= 1;
            assert!(parse(&altered, TX).is_none());
        }
    }
}
