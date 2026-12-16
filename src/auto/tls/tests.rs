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
type Outcome = Result<(String, Key, Key)>;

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
    let (server_id, client_key, client_probe) = a.unwrap();
    let (client_id, server_key, server_probe) = b.unwrap();
    assert_eq!(server_id, "server");
    assert_eq!(client_id, "admin");
    // Do not print even a test PSK if an assertion fails.
    assert!(*client_key != [0; 32] && *client_key == *server_key);
    assert!(*client_probe == *server_probe && *client_probe != *client_key);
    client_key
}

fn rejected(results: (Outcome, Outcome)) -> (Error, Error) {
    let (Err(a), Err(b)) = results else {
        panic!("a peer released an unauthorized PSK");
    };
    (a, b)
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
