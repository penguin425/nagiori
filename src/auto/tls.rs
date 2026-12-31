//! The signed manifest pins bare Ed25519 keys. X.509 only transports them
//! for CertificateVerify, without delegating trust to Web PKI. OpenSSL
//! implements the full hybrid TLS key exchange. A second, ML-DSA-87 proof
//! binds each identity to this particular TLS exporter before PSK release.
use super::SUITE;
use anyhow::{ensure, Context, Result};
use nagiori_policy::Network;
use openssl::{
    asn1::{Asn1Integer, Asn1Time},
    bn::BigNum,
    hash::MessageDigest,
    pkey::{Id, PKey},
    ssl::{
        Ssl, SslContext, SslMethod, SslOptions, SslSessionCacheMode, SslStream, SslVerifyMode,
        SslVersion,
    },
    x509::{X509NameBuilder, X509Ref, X509},
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::Ipv4Addr,
};
use zeroize::Zeroizing;

pub(super) type Key = Zeroizing<[u8; 32]>;
pub(super) struct Negotiated {
    pub id: String,
    pub key: Key,
    pub probe: Key,
    pub relay_probe: Option<Key>,
    pub mtu_probe: Option<Key>,
    pub peer_relay: Option<Key>,
    pub fec: Option<Key>,
}

const GROUP: &str = "SecP384r1MLKEM1024";
const CLIENT_PROOF: &str = "EXPORTER-mesh-vpn-v3-client-proof";
const SERVER_PROOF: &str = "EXPORTER-mesh-vpn-v3-server-proof";
const PSK: &str = "EXPORTER-mesh-vpn-v3-wireguard-psk";

fn identity(cert: &X509Ref) -> Result<String> {
    let public = cert.public_key()?;
    ensure!(public.id() == Id::ED25519, "expected Ed25519 peer identity");
    Ok(hex::encode(public.raw_public_key()?))
}

pub fn check_available() -> Result<()> {
    let mut builder = SslContext::builder(SslMethod::tls())?;
    builder
        .set_groups_list(GROUP)
        .context("requires OpenSSL 3.5+ SecP384r1MLKEM1024")?;
    Ok(())
}

struct Peer {
    id: String,
    pq: String,
    ip: Ipv4Addr,
}
pub(super) struct Session {
    pub(super) compare_paths: bool,
    pub(super) discover_mtu: bool,
    pub(super) peer_relay: bool,
    pub(super) adaptive_fec: bool,
    ctx: SslContext,
    local: String,
    peers: BTreeMap<String, Peer>,
    pq: Key,
    binding: [u8; 32],
}

impl Session {
    pub fn new(net: &Network, local: &str, seed: &[u8; 64], binding: [u8; 32]) -> Result<Self> {
        net.validate()?;
        let local_node = net.node(local)?;
        ensure!(
            local_node.auth_key.as_ref() == Some(&super::auth_public(seed)?),
            "authentication key mismatch"
        );
        let mut peers = BTreeMap::new();
        for n in net.nodes.iter().filter(|n| n.id != local) {
            let (ed, pq) = n
                .auth_key
                .as_deref()
                .context("missing v3 authentication key")?
                .split_at(64);
            peers.insert(
                ed.to_owned(),
                Peer {
                    id: n.id.clone(),
                    pq: pq.into(),
                    ip: *n.endpoint.context("fixed endpoint required")?.ip(),
                },
            );
        }
        let key = PKey::private_key_from_raw_bytes(&seed[..32], Id::ED25519)?;
        let mut cert = X509::builder()?;
        let mut name = X509NameBuilder::new()?;
        name.append_entry_by_text("CN", "mesh-vpn v3 peer")?;
        let name = name.build();
        cert.set_version(2)?;
        let num = BigNum::from_u32(1)?;
        let serial = Asn1Integer::from_bn(&num)?;
        cert.set_serial_number(&serial)?;
        cert.set_subject_name(&name)?;
        cert.set_issuer_name(&name)?;
        let start = Asn1Time::days_from_now(0)?;
        let end = Asn1Time::days_from_now(31)?;
        cert.set_not_before(&start)?;
        cert.set_not_after(&end)?;
        cert.set_pubkey(&key)?;
        cert.sign(&key, MessageDigest::null())?;
        let mut ctx = SslContext::builder(SslMethod::tls())?;
        ctx.set_min_proto_version(Some(SslVersion::TLS1_3))?;
        ctx.set_max_proto_version(Some(SslVersion::TLS1_3))?;
        ctx.set_groups_list(GROUP)
            .context("requires OpenSSL 3.5+ with hybrid key exchange")?;
        ctx.set_sigalgs_list("ed25519")?;
        ctx.set_ciphersuites("TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256")?;
        ctx.set_options(SslOptions::NO_TICKET | SslOptions::NO_COMPRESSION);
        ctx.set_num_tickets(0)?;
        ctx.set_session_cache_mode(SslSessionCacheMode::OFF);
        ctx.set_certificate(&cert.build())?;
        ctx.set_private_key(&key)?;
        ctx.check_private_key()?;
        let pins: Vec<_> = peers.keys().cloned().collect();
        ctx.set_verify_depth(0);
        ctx.set_verify_callback(
            SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT,
            move |_, chain| {
                // Trust only the exact public keys authorized by this generation.
                // Local lease and manifest deadlines control their validity.
                chain.error_depth() == 0
                    && chain
                        .current_cert()
                        .and_then(|c| identity(c).ok())
                        .is_some_and(|id| pins.contains(&id))
            },
        );
        Ok(Self {
            compare_paths: false,
            discover_mtu: false,
            peer_relay: false,
            adaptive_fec: false,
            ctx: ctx.build(),
            local: local.into(),
            peers,
            pq: Zeroizing::new(seed[32..].try_into()?),
            binding,
        })
    }

    pub fn negotiate<T: Read + Write>(
        &self,
        io: T,
        ip: Ipv4Addr,
        client: bool,
        target: Option<&str>,
    ) -> Result<Negotiated> {
        self.exchange(io, ip, client, target, self.binding)
    }

    pub(super) fn negotiate_direct<T: Read + Write>(
        &self,
        io: T,
        ip: Ipv4Addr,
        client: bool,
        target: &str,
        epoch: u64,
    ) -> Result<Negotiated> {
        let binding = Sha256::new()
            .chain_update(b"nagiori/g09/tls/v1\0")
            .chain_update(self.binding)
            .chain_update(epoch.to_be_bytes())
            .finalize()
            .into();
        self.exchange(io, ip, client, Some(target), binding)
    }

    fn exchange<T: Read + Write>(
        &self,
        io: T,
        ip: Ipv4Addr,
        client: bool,
        target: Option<&str>,
        binding: [u8; 32],
    ) -> Result<Negotiated> {
        let mut stream = SslStream::new(Ssl::new(&self.ctx)?, io)?;
        if client {
            stream.connect()?
        } else {
            stream.accept()?
        }
        ensure!(
            !stream.ssl().session_reused() && stream.ssl().version2() == Some(SslVersion::TLS1_3),
            "expected full TLS 1.3 exchange"
        );
        let cert = stream
            .ssl()
            .peer_certificate()
            .context("missing TLS peer")?;
        let peer = self.peers.get(&identity(&cert)?).context("unknown peer")?;
        ensure!(
            peer.ip == ip
                && client == (self.local < peer.id)
                && target.is_none_or(|id| peer.id == id),
            "unexpected peer or direction"
        );
        let (initiator, responder) = if client {
            (&self.local, &peer.id)
        } else {
            (&peer.id, &self.local)
        };
        let context = Sha256::digest(serde_json::to_vec(&(SUITE, binding, initiator, responder))?);
        let export = |stream: &SslStream<T>, label: &str| -> Result<Key> {
            let mut out = Zeroizing::new([0; 32]);
            stream
                .ssl()
                .export_keying_material(out.as_mut(), label, Some(&context))?;
            Ok(out)
        };
        let proof = |stream: &SslStream<T>, label: &str| -> Result<[u8; 32]> {
            let mut h = Sha256::new();
            h.update(b"mesh-vpn/v3/peer-proof/");
            h.update(label.as_bytes());
            h.update(export(stream, label)?.as_slice());
            Ok(h.finalize().into())
        };
        let send = |stream: &mut SslStream<T>, label: &str| -> Result<()> {
            let sig = nagiori_trust::sign87(&self.pq, &proof(stream, label)?)?;
            stream.write_all(&sig)?;
            stream.flush()?;
            Ok(())
        };
        let verify = |stream: &mut SslStream<T>, label: &str| -> Result<()> {
            let mut sig = [0; 4627];
            stream.read_exact(&mut sig)?;
            nagiori_trust::verify87(&peer.pq, &proof(stream, label)?, &sig)
        };
        // Neither endpoint releases a PSK until the remote proof verifies.
        // The response byte also confirms receipt of the server's proof.
        if client {
            send(&mut stream, CLIENT_PROOF)?;
            verify(&mut stream, SERVER_PROOF)?;
            stream.write_all(&[1])?;
            stream.flush()?;
        } else {
            verify(&mut stream, CLIENT_PROOF)?;
            send(&mut stream, SERVER_PROOF)?;
            let mut ack = [0];
            stream.read_exact(&mut ack)?;
            ensure!(ack == [1], "client confirmation missing");
        }
        let key = export(&stream, PSK)?;
        let probe = export(&stream, "EXPORTER-mesh-vpn-v3-direct-path")?;
        // Export locally after both proofs. No negotiation bytes or changes
        // to existing WireGuard and direct-path key material.
        let relay_probe = self
            .compare_paths
            .then(|| export(&stream, "EXPORTER-mesh-vpn-v3-relay-probe"))
            .transpose()?;
        let mtu_probe = self
            .discover_mtu
            .then(|| export(&stream, "EXPORTER-mesh-vpn-v3-mtu-probe"))
            .transpose()?;
        let peer_relay = self
            .peer_relay
            .then(|| export(&stream, "EXPORTER-mesh-vpn-v3-peer-relay"))
            .transpose()?;
        let fec = self
            .adaptive_fec
            .then(|| export(&stream, "EXPORTER-mesh-vpn-v3-fec"))
            .transpose()?;
        Ok(Negotiated {
            id: peer.id.clone(),
            key,
            probe,
            relay_probe,
            mtu_probe,
            peer_relay,
            fec,
        })
    }
}

#[cfg(test)]
mod tests;
