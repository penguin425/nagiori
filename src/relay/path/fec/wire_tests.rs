//! In-process recovery with real WireGuard transport and receive-side ACLs.
use super::codec::{Decoder, Encoder};
use nagiori_policy::Network;
use nagiori_wire::{Engine, Output};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

const NOW: Duration = Duration::from_secs(1);
const LAPTOP: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 51102);
const SERVER: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 51103);
// Checksummed IPv4/TCP SYNs from laptop:19191 to server:443 and server:22.
const HTTPS: &str =
    "4500002800000000400664d50afa00030afa00054af701bb0000000000000000500200004d350000";
const SSH: &str =
    "4500002800000000400664d50afa00030afa00054af700160000000000000000500200004eda0000";

fn recover(missing: &str) -> (Engine, Vec<u8>) {
    let network: Network = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/crates/policy/examples/network.json"
    )))
    .unwrap();
    let mut relaxed = network.clone();
    relaxed.policy.rules[0].src = "*".into();
    let mut client = Engine::new(relaxed, "laptop", [2; 32]).unwrap();
    let mut server = Engine::new(network, "server", [3; 32]).unwrap();
    let https = hex::decode(HTTPS).unwrap();
    let init = client.outbound(&https, NOW);
    let [Output::Network(SERVER, init)] = init.as_slice() else {
        panic!("expected WireGuard initiation");
    };
    let response = server.inbound(LAPTOP, init, NOW);
    let [Output::Network(LAPTOP, response)] = response.as_slice() else {
        panic!("expected WireGuard response");
    };
    let confirmed = client.inbound(SERVER, response, NOW);
    let [Output::Network(SERVER, ack), Output::Network(SERVER, first)] = confirmed.as_slice()
    else {
        panic!("expected confirmation and first transport packet");
    };
    assert!(server.inbound(LAPTOP, ack, NOW).is_empty());
    let delivered = server.inbound(LAPTOP, first, NOW);
    assert!(matches!(delivered.as_slice(), [Output::Tunnel(ip)] if ip == &https));

    let dropped = client.outbound(&hex::decode(missing).unwrap(), NOW);
    let [Output::Network(SERVER, dropped)] = dropped.as_slice() else {
        panic!("sender policy must admit the second packet");
    };
    let mut encoder = Encoder::default();
    assert!(encoder.push(first, 2, NOW).is_none());
    let parity = encoder.push(dropped, 2, NOW).unwrap();
    let mut decoder = Decoder::default();
    assert!(decoder.data(first, NOW).is_none());
    let recovered = decoder.parity(&parity, NOW).unwrap();
    assert_eq!(&recovered, dropped);
    (server, recovered)
}

#[test]
fn recovered_transport_requires_authentication_and_enters_tunnel_once() {
    let (mut server, recovered) = recover(HTTPS);
    let mut tampered = recovered.clone();
    tampered[20] ^= 1;
    assert!(server.inbound(LAPTOP, &tampered, NOW).is_empty());
    let delivered = server.inbound(LAPTOP, &recovered, NOW);
    assert!(matches!(delivered.as_slice(), [Output::Tunnel(ip)] if hex::encode(ip) == HTTPS));
    assert!(server.inbound(LAPTOP, &recovered, NOW).is_empty());
}

#[test]
fn recovered_ssh_still_requires_server_acl_permission() {
    let (mut server, recovered) = recover(SSH);
    assert!(server.inbound(LAPTOP, &recovered, NOW).is_empty());
}
