//! Exercise both roles with real TLS records and ML-DSA proofs, without sockets.
use super::{Key, Session};
use crate::auto::auth_public;
use anyhow::{Error, Result};
use nagiori_policy::Network;
use openssl::ssl::{SslContext, SslMethod, SslVerifyMode, SslVersion};
use std::{
    io::{self, Cursor, Read, Write},
    net::Ipv4Addr,
    sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender},
    thread,
    time::Duration,
};

struct Pipe {
    tx: Sender<Vec<u8>>,
    rx: Receiver<Vec<u8>>,
    pending: Cursor<Vec<u8>>,
}

impl Pipe {
    fn pair() -> (Self, Self) {
        let (atx, brx) = channel();
        let (btx, arx) = channel();
        let side = |tx, rx| Self {
            tx,
            rx,
            pending: Cursor::new(Vec::new()),
        };
        (side(atx, arx), side(btx, brx))
    }
}

impl Read for Pipe {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while self.pending.position() == self.pending.get_ref().len() as u64 {
            match self.rx.recv_timeout(Duration::from_secs(10)) {
                Ok(data) => self.pending = Cursor::new(data),
                Err(RecvTimeoutError::Disconnected) => return Ok(0),
                Err(RecvTimeoutError::Timeout) => panic!("test TLS exchange stalled"),
            }
        }
        self.pending.read(buf)
    }
}

impl Write for Pipe {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if !data.is_empty() {
            self.tx
                .send(data.to_vec())
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

const BINDING: [u8; 32] = [7; 32];
const ADMIN: [u8; 64] = [1; 64];
const SERVER: [u8; 64] = [3; 64];
const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;
type Outcome = Result<super::Negotiated>;

fn network() -> Network {
    let mut net: Network =
        serde_json::from_str(include_str!("../../../crates/policy/examples/network.json")).unwrap();
    for (node, seed) in net.nodes.iter_mut().zip([ADMIN, [2; 64], SERVER]) {
        node.auth_key = Some(auth_public(&seed).unwrap());
    }
    net
}

fn exchange(
    client: &Session,
    server: &Session,
    target: &str,
    source: Ipv4Addr,
) -> (Outcome, Outcome) {
    let (a, b) = Pipe::pair();
    thread::scope(|scope| {
        let peer = scope.spawn(move || server.negotiate(b, source, false, None));
        let result = client.negotiate(a, LOCAL, true, Some(target));
        (result, peer.join().unwrap())
    })
}

fn accepted(client: &Session, server: &Session) -> Key {
    let (a, b) = exchange(client, server, "server", LOCAL);
    let (a, b) = (a.unwrap(), b.unwrap());
    assert_eq!(a.id, "server");
    assert_eq!(b.id, "admin");
    // Do not print even a test PSK if an assertion fails.
    assert!(*a.key != [0; 32] && *a.key == *b.key);
    assert!(*a.probe == *b.probe && *a.probe != *a.key);
    assert_eq!(a.relay_probe.is_some(), client.compare_paths);
    assert_eq!(b.relay_probe.is_some(), server.compare_paths);
    assert_eq!(a.fec.is_some(), client.adaptive_fec);
    assert_eq!(b.fec.is_some(), server.adaptive_fec);
    if let (Some(left), Some(right)) = (a.fec, b.fec) {
        assert!(*left == *right && *left != *a.key && *left != *a.probe);
        for other in [&a.relay_probe, &a.mtu_probe, &a.peer_relay]
            .into_iter()
            .flatten()
        {
            assert!(**other != *left);
        }
    }
    assert_eq!(a.peer_relay.is_some(), client.peer_relay);
    assert_eq!(b.peer_relay.is_some(), server.peer_relay);
    if let (Some(left), Some(right)) = (a.peer_relay, b.peer_relay) {
        assert!(*left == *right && *left != *a.key && *left != *a.probe);
        assert!(a.relay_probe.as_ref().is_none_or(|k| **k != *left));
        assert!(a.mtu_probe.as_ref().is_none_or(|k| **k != *left));
    }
    assert_eq!(a.mtu_probe.is_some(), client.discover_mtu);
    assert_eq!(b.mtu_probe.is_some(), server.discover_mtu);
    if let (Some(left), Some(right)) = (a.mtu_probe, b.mtu_probe) {
        assert!(*left == *right && *left != *a.key && *left != *a.probe);
        assert!(a.relay_probe.as_ref().is_none_or(|k| **k != *left));
    }
    if let (Some(left), Some(right)) = (a.relay_probe, b.relay_probe) {
        assert!(*left == *right && *left != *a.key && *left != *a.probe);
    }
    a.key
}

fn rejected(results: (Outcome, Outcome)) -> (Error, Error) {
    let (Err(a), Err(b)) = results else {
        panic!("a peer released an unauthorized PSK");
    };
    (a, b)
}

#[test]
fn optional_relay_measurement_is_local_and_uses_a_separate_exporter() {
    let net = network();
    let mut client = Session::new(&net, "admin", &ADMIN, BINDING).unwrap();
    let mut server = Session::new(&net, "server", &SERVER, BINDING).unwrap();
    client.compare_paths = true;
    accepted(&client, &server);
    server.compare_paths = true;
    server.discover_mtu = true;
    accepted(&client, &server);
    client.discover_mtu = true;
    client.peer_relay = true;
    server.adaptive_fec = true;
    accepted(&client, &server);
    server.peer_relay = true;
    client.adaptive_fec = true;
    accepted(&client, &server);
}

#[test]
fn repeated_full_exchanges_agree_and_produce_fresh_keys() {
    let net = network();
    let client = Session::new(&net, "admin", &ADMIN, BINDING).unwrap();
    let server = Session::new(&net, "server", &SERVER, BINDING).unwrap();
    let first = accepted(&client, &server);
    let second = accepted(&client, &server);
    assert!(*first != *second);
}

#[test]
fn valid_ed25519_certificate_does_not_replace_either_ml_dsa_proof() {
    let net = network();
    for replace_server in [true, false] {
        // Keep the original Ed25519 pin and change only the ML-DSA public key
        // in the verifier's manifest. TLS should complete before rejection.
        let mut altered = net.clone();
        let mut substitute = if replace_server { SERVER } else { ADMIN };
        substitute[32..].fill(9);
        let idx = if replace_server { 2 } else { 0 };
        altered.nodes[idx].auth_key = Some(auth_public(&substitute).unwrap());
        let (left, right) = if replace_server {
            (&altered, &net)
        } else {
            (&net, &altered)
        };
        let client = Session::new(left, "admin", &ADMIN, BINDING).unwrap();
        let server = Session::new(right, "server", &SERVER, BINDING).unwrap();
        let (a, b) = rejected(exchange(&client, &server, "server", LOCAL));
        let verifier = if replace_server { a } else { b };
        assert!(verifier.to_string().contains("ML-DSA-87"));
    }
}

#[test]
fn changing_only_the_ed25519_pin_fails_tls_authentication() {
    let mut net = network();
    let server = Session::new(&net, "server", &SERVER, BINDING).unwrap();
    let mut substitute = SERVER;
    substitute[..32].fill(9);
    net.nodes[2].auth_key = Some(auth_public(&substitute).unwrap());
    let client = Session::new(&net, "admin", &ADMIN, BINDING).unwrap();
    let (a, _) = rejected(exchange(&client, &server, "server", LOCAL));
    assert!(a.is::<openssl::ssl::Error>());
}

#[test]
fn distinct_manifest_bindings_do_not_release_keys() {
    let net = network();
    let client = Session::new(&net, "admin", &ADMIN, BINDING).unwrap();
    let server = Session::new(&net, "server", &SERVER, [8; 32]).unwrap();
    let (_, b) = rejected(exchange(&client, &server, "server", LOCAL));
    assert!(b.to_string().contains("ML-DSA-87"));
}

#[test]
fn even_authorized_nodes_must_match_target_address_and_direction() {
    let net = network();
    let client = Session::new(&net, "admin", &ADMIN, BINDING).unwrap();
    let server = Session::new(&net, "server", &SERVER, BINDING).unwrap();
    let (a, _) = rejected(exchange(&client, &server, "laptop", LOCAL));
    assert!(a.to_string().contains("unexpected peer"));
    let (_, b) = rejected(exchange(
        &client,
        &server,
        "server",
        Ipv4Addr::new(127, 0, 0, 2),
    ));
    assert!(b.to_string().contains("unexpected peer"));
    let (a, b) = rejected(exchange(&server, &client, "admin", LOCAL));
    assert!(a.to_string().contains("direction") || b.to_string().contains("direction"));
}

#[test]
fn server_rejects_classic_only_tls_group() {
    let net = network();
    let mut client = Session::new(&net, "admin", &ADMIN, BINDING).unwrap();
    let server = Session::new(&net, "server", &SERVER, BINDING).unwrap();
    // Use the same identities and certificate trust in both runs. Only the
    // client's list of supported key exchange groups differs.
    let context = |group: &str| {
        let mut ctx = SslContext::builder(SslMethod::tls()).unwrap();
        ctx.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
        ctx.set_max_proto_version(Some(SslVersion::TLS1_3)).unwrap();
        ctx.set_certificate(client.ctx.certificate().unwrap())
            .unwrap();
        ctx.set_private_key(client.ctx.private_key().unwrap())
            .unwrap();
        ctx.set_verify(SslVerifyMode::PEER);
        ctx.cert_store_mut()
            .add_cert(server.ctx.certificate().unwrap().to_owned())
            .unwrap();
        ctx.set_groups_list(group).unwrap();
        ctx.build()
    };
    let hybrid = context(super::GROUP);
    let classic = context("secp384r1");
    client.ctx = hybrid;
    let _ = accepted(&client, &server);
    client.ctx = classic;
    let (_, b) = rejected(exchange(&client, &server, "server", LOCAL));
    assert!(b.is::<openssl::ssl::Error>());
}

fn direct_exchange(
    client: &Session,
    server: &Session,
    client_epoch: u64,
    server_epoch: u64,
) -> (Outcome, Outcome) {
    let (a, b) = Pipe::pair();
    thread::scope(|scope| {
        let peer =
            scope.spawn(move || server.negotiate_direct(b, LOCAL, false, "admin", server_epoch));
        let result = client.negotiate_direct(a, LOCAL, true, "server", client_epoch);
        (result, peer.join().unwrap())
    })
}

#[test]
fn direct_rekeys_agree_on_distinct_wireguard_and_path_keys() {
    let net = network();
    let client = Session::new(&net, "admin", &ADMIN, BINDING).unwrap();
    let server = Session::new(&net, "server", &SERVER, BINDING).unwrap();
    let exchange = |epoch| {
        let (a, b) = direct_exchange(&client, &server, epoch, epoch);
        let (a, b) = (a.unwrap(), b.unwrap());
        assert_eq!(a.id, "server");
        assert_eq!(b.id, "admin");
        assert!(*a.key != [0; 32] && *a.key == *b.key);
        assert!(*a.probe != [0; 32] && *a.probe == *b.probe);
        assert!(*a.key != *a.probe);
        a
    };
    let first = exchange(1);
    let second = exchange(2);
    assert!(*first.key != *second.key && *first.probe != *second.probe);
}

#[test]
fn direct_proofs_bind_both_the_verified_path_and_the_epoch() {
    let net = network();
    let client = Session::new(&net, "admin", &ADMIN, BINDING).unwrap();
    let server = Session::new(&net, "server", &SERVER, BINDING).unwrap();
    let (_, err) = rejected(direct_exchange(&client, &server, 1, 2));
    assert!(err.to_string().contains("ML-DSA-87"));
    let other_path = Session::new(&net, "server", &SERVER, [8; 32]).unwrap();
    let (_, err) = rejected(direct_exchange(&client, &other_path, 1, 1));
    assert!(err.to_string().contains("ML-DSA-87"));
}

#[test]
fn direct_exchange_rejects_a_wrong_post_quantum_pin_after_tls() {
    let mut net = network();
    let server = Session::new(&net, "server", &SERVER, BINDING).unwrap();
    // Preserve the Ed25519 identity while replacing only the server's ML-DSA pin.
    let mut substitute = SERVER;
    substitute[32..].fill(9);
    net.nodes[2].auth_key = Some(auth_public(&substitute).unwrap());
    let client = Session::new(&net, "admin", &ADMIN, BINDING).unwrap();
    let (err, _) = rejected(direct_exchange(&client, &server, 1, 1));
    assert!(err.to_string().contains("ML-DSA-87"));
}
