//! Fixed-size signaling only. Neither polls nor responses contain a data field.
//! The observer signs a receipt for the exact poll and the peer's signed offer.
use super::{Addr, Id, Tx};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

const BASE: usize = 144;
const SIGNED: usize = BASE + 2 + 12;
const OFFER: usize = SIGNED + 64;
const RECEIPT: usize = 4 + 32 + OFFER;
pub(super) const SIZE: usize = RECEIPT + 64;
pub(super) const MAX_POLLS: u8 = 32;
pub(super) const TTL: u64 = 10;
pub(super) type Packet = [u8; SIZE];

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Offer {
    pub context: [u8; 32],
    pub src: Id,
    pub dst: Id,
    pub tx: Tx,
    pub mapped: Addr,
    pub lan: Option<Addr>,
    pub issued: u64,
    pub expires: u64,
    pub cookie: [u8; 36],
}

fn address(a: Addr) -> [u8; 6] {
    let [ip1, ip2, ip3, ip4] = a.ip().octets();
    let [hi, lo] = a.port().to_be_bytes();
    [ip1, ip2, ip3, ip4, hi, lo]
}

fn parse_addr(b: [u8; 6]) -> Addr {
    let [a, b, c, d, hi, lo] = b;
    Addr::new([a, b, c, d].into(), u16::from_be_bytes([hi, lo]))
}

impl Offer {
    pub fn live(&self, now: u64) -> bool {
        self.src != self.dst
            && self.tx != [0; 12]
            && self.issued <= now
            && now < self.expires
            && self.expires - self.issued <= TTL
    }

    fn base(&self) -> [u8; BASE] {
        let mut b = [0; BASE];
        b[..4].copy_from_slice(b"NGA1");
        b[4..36].copy_from_slice(&self.context);
        b[36..52].copy_from_slice(&self.src);
        b[52..68].copy_from_slice(&self.dst);
        b[68..80].copy_from_slice(&self.tx);
        b[80..86].copy_from_slice(&address(self.mapped));
        if let Some(addr) = self.lan {
            b[86..92].copy_from_slice(&address(addr));
        }
        b[92..100].copy_from_slice(&self.issued.to_be_bytes());
        b[100..108].copy_from_slice(&self.expires.to_be_bytes());
        b[108..144].copy_from_slice(&self.cookie);
        b
    }

    pub fn poll(&self, key: &SigningKey, seq: u8, seen: Option<Tx>) -> Packet {
        let mut b = [0; SIZE];
        b[..BASE].copy_from_slice(&self.base());
        b[144] = seq;
        b[145] = if seen.is_some() { 2 } else { 1 };
        b[146..SIGNED].copy_from_slice(&seen.unwrap_or_default());
        let sig = key.sign(&b[..SIGNED]);
        b[SIGNED..OFFER].copy_from_slice(&sig.to_bytes());
        b
    }

    // The order is the application direction, independent of who sent
    // the most recent packet. Both nonces and both addresses are covered.
    pub fn binding(&self, responder: &Offer, lan: bool) -> [u8; 32] {
        Sha256::new()
            .chain_update(b"nagiori/g08/path/v1\0")
            .chain_update(self.base())
            .chain_update(responder.base())
            .chain_update([u8::from(lan)])
            .finalize()
            .into()
    }
}

pub(super) struct Signed {
    pub offer: Offer,
    pub seq: u8,
    pub seen: Option<Tx>,
    bytes: [u8; OFFER],
}

impl Signed {
    pub fn parse_poll(b: &[u8], now: u64) -> Option<Self> {
        if b.len() != SIZE || b[OFFER..].iter().any(|&v| v != 0) {
            return None;
        }
        Self::parse(&b[..OFFER], now)
    }

    fn parse(b: &[u8], now: u64) -> Option<Self> {
        let bytes: [u8; OFFER] = b.try_into().ok()?;
        if &bytes[..4] != b"NGA1" || !(1..=MAX_POLLS).contains(&bytes[144]) {
            return None;
        }
        let ack: Tx = bytes[146..SIGNED].try_into().ok()?;
        let seen = match (bytes[145], ack == [0; 12]) {
            (1, true) => None,
            (2, false) => Some(ack),
            _ => return None,
        };
        let lan = bytes[86..92].try_into().ok()?;
        let offer = Offer {
            context: bytes[4..36].try_into().ok()?,
            src: bytes[36..52].try_into().ok()?,
            dst: bytes[52..68].try_into().ok()?,
            tx: bytes[68..80].try_into().ok()?,
            mapped: parse_addr(bytes[80..86].try_into().ok()?),
            lan: (lan != [0; 6]).then(|| parse_addr(lan)),
            issued: u64::from_be_bytes(bytes[92..100].try_into().ok()?),
            expires: u64::from_be_bytes(bytes[100..108].try_into().ok()?),
            cookie: bytes[108..BASE].try_into().ok()?,
        };
        offer.live(now).then_some(Self {
            offer,
            seq: bytes[144],
            seen,
            bytes,
        })
    }

    pub fn valid(&self, key: &VerifyingKey) -> bool {
        Signature::from_slice(&self.bytes[SIGNED..])
            .is_ok_and(|s| key.verify_strict(&self.bytes[..SIGNED], &s).is_ok())
    }

    pub fn receipt(&self, poll: &[u8], key: &SigningKey) -> Packet {
        let mut b = [0; SIZE];
        b[..4].copy_from_slice(b"NGO1");
        b[4..36].copy_from_slice(&Sha256::digest(poll));
        b[36..RECEIPT].copy_from_slice(&self.bytes);
        let sig = key.sign(&b[..RECEIPT]);
        b[RECEIPT..].copy_from_slice(&sig.to_bytes());
        b
    }

    pub fn from_receipt(b: &[u8], hash: &[u8; 32], pin: &VerifyingKey, now: u64) -> Option<Self> {
        if b.len() != SIZE || &b[..4] != b"NGO1" || &b[4..36] != hash {
            return None;
        }
        let sig = Signature::from_slice(&b[RECEIPT..]).ok()?;
        pin.verify_strict(&b[..RECEIPT], &sig).ok()?;
        Self::parse(&b[36..RECEIPT], now)
    }
}
