//! In-process tests. Each datagram is produced and consumed by real WireGuard.
use nagiori_policy::Network;
use nagiori_wire::{Engine, Output};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

const NOW: Duration = Duration::from_secs(1);
const ADMIN: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 51101);
const LAPTOP: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 51102);
const SERVER: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 51103);

fn network() -> Network {
    serde_json::from_str(include_str!("../../policy/examples/network.json")).unwrap()
}

fn checksum(data: &[u8]) -> [u8; 2] {
    let mut sum: u32 = data
        .as_chunks::<2>()
        .0
        .iter()
        .map(|x| u16::from_be_bytes(*x) as u32)
        .sum();
    while sum >> 16 != 0 {
        sum = (sum >> 16) + (sum & 0xffff);
    }
    (!(sum as u16)).to_be_bytes()
}

fn syn(client: u8, port: u16, reply: bool) -> Vec<u8> {
    let mut bytes = vec![0u8; 40];
    bytes[0] = 0x45;
    bytes[3] = 40;
    bytes[8] = 64;
    bytes[9] = 6;
    let (src, dst, sp, dp) = if reply {
        (5, client, port, 19191)
    } else {
        (client, 5, 19191, port)
    };
    bytes[12..20].copy_from_slice(&[10, 250, 0, src, 10, 250, 0, dst]);
    let ip_sum = checksum(&bytes[..20]);
    bytes[10..12].copy_from_slice(&ip_sum);
    bytes[20..22].copy_from_slice(&sp.to_be_bytes());
    bytes[22..24].copy_from_slice(&dp.to_be_bytes());
    bytes[31] = u8::from(reply);
    bytes[32] = 0x50;
    bytes[33] = if reply { 0x12 } else { 0x02 };
    let tcp_sum = checksum(&[&bytes[12..20], &[0, 6, 0, 20], &bytes[20..]].concat());
    bytes[36..38].copy_from_slice(&tcp_sum);
    bytes
}

fn only_datagram(output: Vec<Output>, expected: SocketAddrV4) -> Vec<u8> {
    assert_eq!(output.len(), 1);
    match output.into_iter().next().unwrap() {
        Output::Network(addr, bytes) => {
            assert_eq!(expected, addr);
            bytes
        }
        Output::Tunnel(_) => panic!("unexpected TUN output"),
    }
}

fn start(client: &mut Engine, addr: SocketAddrV4, server: &mut Engine, packet: &[u8]) -> Vec<u8> {
    let init = only_datagram(client.outbound(packet, NOW), SERVER);
    let response = only_datagram(server.inbound(addr, &init, NOW), addr);
    let confirmed = client.inbound(SERVER, &response, NOW);
    let [Output::Network(to, keepalive), Output::Network(other_to, encrypted)] =
        confirmed.as_slice()
    else {
        panic!("expected confirmation and encrypted data");
    };
    assert_eq!((*to, *other_to), (SERVER, SERVER));
    assert!(server.inbound(addr, keepalive, NOW).is_empty());
    assert!(!encrypted.windows(packet.len()).any(|part| part == packet));
    encrypted.clone()
}

#[test]
fn encrypted_tcp_with_reply_and_replay_rejection() {
    let mut admin = Engine::new(network(), "admin", [1; 32]).unwrap();
    let mut server = Engine::new(network(), "server", [3; 32]).unwrap();
    let syn_packet = syn(2, 22, false);
    let encrypted = start(&mut admin, ADMIN, &mut server, &syn_packet);
    let mut modified = encrypted.clone();
    modified[20] ^= 1;
    assert!(server.inbound(ADMIN, &modified, NOW).is_empty());
    assert!(server.inbound(LAPTOP, &encrypted, NOW).is_empty());
    let delivered = server.inbound(ADMIN, &encrypted, NOW);
    assert!(matches!(delivered.as_slice(), [Output::Tunnel(data)] if data == &syn_packet));
    assert!(server.inbound(ADMIN, &encrypted, NOW).is_empty());
    let reply = syn(2, 22, true);
    let encrypted = only_datagram(server.outbound(&reply, NOW), ADMIN);
    let delivered = admin.inbound(SERVER, &encrypted, NOW);
    assert!(matches!(delivered.as_slice(), [Output::Tunnel(data)] if data == &reply));
    assert!(server.last_handshake_age("admin").is_some());
}

#[test]
fn sender_and_receiver_independently_enforce_acl() {
    let mut client = Engine::new(network(), "laptop", [2; 32]).unwrap();
    let mut server = Engine::new(network(), "server", [3; 32]).unwrap();
    let denied = syn(3, 22, false);
    assert!(client.outbound(&denied, NOW).is_empty());
    assert!(client.outbound(&syn(2, 22, false), NOW).is_empty());
    // A peer with a different local policy cannot grant itself access.
    let mut relaxed = network();
    relaxed.policy.rules[0].src = "*".into();
    let mut other = Engine::new(relaxed, "laptop", [2; 32]).unwrap();
    let encrypted = start(&mut other, LAPTOP, &mut server, &denied);
    assert!(server.inbound(LAPTOP, &encrypted, NOW).is_empty());
    assert!(server.outbound(&syn(3, 22, true), NOW).is_empty());
    let https = syn(3, 443, false);
    let encrypted = only_datagram(other.outbound(&https, NOW), SERVER);
    let out = server.inbound(LAPTOP, &encrypted, NOW);
    assert!(matches!(out.as_slice(), [Output::Tunnel(ip)] if ip == &https));
}

#[test]
fn roaming_is_learned_only_on_authenticated_data() {
    let mut config = network();
    config.nodes[0].endpoint = None;
    let mut admin = Engine::new(config.clone(), "admin", [1; 32]).unwrap();
    let mut server = Engine::new(config, "server", [3; 32]).unwrap();
    let nat = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 51555);
    let init = admin
        .tick(NOW)
        .into_iter()
        .find_map(|o| match o {
            Output::Network(SERVER, packet) => Some(packet),
            _ => None,
        })
        .unwrap();
    let response = only_datagram(server.inbound(nat, &init, NOW), nat);
    let confirmation = only_datagram(admin.inbound(SERVER, &response, NOW), SERVER);
    assert!(server.inbound(nat, &confirmation, NOW).is_empty());
    let packet = syn(2, 22, false);
    let data = only_datagram(admin.outbound(&packet, NOW), SERVER);
    let delivered = server.inbound(nat, &data, NOW);
    assert!(matches!(delivered.as_slice(), [Output::Tunnel(ip)] if ip == &packet));
    // A replayed confirmation from another address must not redirect replies.
    assert!(server.inbound(ADMIN, &confirmation, NOW).is_empty());
    only_datagram(server.outbound(&syn(2, 22, true), NOW), nat);
}

#[test]
fn rejects_incorrect_local_identity_and_invalid_frames() {
    assert!(Engine::new(network(), "admin", [2; 32]).is_err());
    assert!(Engine::new(network(), "unknown", [1; 32]).is_err());
    let mut admin = Engine::new(network(), "admin", [1; 32]).unwrap();
    for len in [0, 1, 3, 4, 20, 31, 32, 64, 92, 148, 1381, 65535] {
        let bad = vec![0; len];
        assert!(admin.inbound(SERVER, &bad, NOW).is_empty());
        assert!(admin.outbound(&bad, NOW).is_empty());
    }
}

#[test]
fn raw_wireguard_peer_must_use_its_own_approved_virtual_ip() {
    use boringtun::noise::{Tunn, TunnResult};
    use boringtun::x25519::{PublicKey, StaticSecret};
    let mut server = Engine::new(network(), "server", [3; 32]).unwrap();
    // Model an independent, unfiltered WireGuard sender with the laptop key.
    let mut laptop = Tunn::new(
        StaticSecret::from([2; 32]),
        PublicKey::from(&StaticSecret::from([3; 32])),
        None,
        None,
        100,
        None,
    );
    let mut buf = [0; 1500];
    let TunnResult::WriteToNetwork(init) = laptop.format_handshake_initiation(&mut buf, false)
    else {
        panic!("expected handshake");
    };
    let response = only_datagram(server.inbound(LAPTOP, init, NOW), LAPTOP);
    let TunnResult::WriteToNetwork(ack) =
        laptop.decapsulate(Some((*SERVER.ip()).into()), &response, &mut buf)
    else {
        panic!("expected confirmation");
    };
    assert!(server.inbound(LAPTOP, ack, NOW).is_empty());
    // Both users may request HTTPS, but only the laptop IP belongs to this key.
    for addr in [2, 3] {
        let syn_packet = syn(addr, 443, false);
        let TunnResult::WriteToNetwork(data) = laptop.encapsulate(&syn_packet, &mut buf) else {
            panic!("expected encrypted data");
        };
        let out = server.inbound(LAPTOP, data, NOW);
        if addr == 2 {
            assert!(out.is_empty());
        } else {
            assert!(matches!(out.as_slice(), [Output::Tunnel(ip)] if ip == &syn_packet));
        }
    }
}

fn pq_network() -> Network {
    let mut net = network();
    for (idx, node) in net.nodes.iter_mut().enumerate() {
        node.kem_key = Some(hex::encode([idx as u8 + 1; 1184]));
    }
    net
}

// These are test-only inputs to WireGuard, not an implementation of a KEM.
fn psks(
    entries: &[(&str, u8)],
) -> std::collections::BTreeMap<String, zeroize::Zeroizing<[u8; 32]>> {
    entries
        .iter()
        .map(|(name, byte)| (name.to_string(), zeroize::Zeroizing::new([*byte; 32])))
        .collect()
}

fn pq_admin() -> Engine {
    Engine::new_pq(
        pq_network(),
        "admin",
        [1; 32],
        psks(&[("laptop", 4), ("server", 5)]),
    )
    .unwrap()
}

fn pq_server(admin_psk: u8) -> Engine {
    Engine::new_pq(
        pq_network(),
        "server",
        [3; 32],
        psks(&[("laptop", 6), ("admin", admin_psk)]),
    )
    .unwrap()
}

#[test]
fn pq_requires_only_and_all_remote_keys_without_reuse() {
    for malformed in [
        psks(&[]),
        psks(&[("laptop", 4)]),
        psks(&[("laptop", 4), ("server", 5), ("admin", 6)]),
        psks(&[("laptop", 4), ("unknown", 5)]),
        psks(&[("laptop", 4), ("admin", 5)]),
        psks(&[("laptop", 4), ("server", 0)]),
        psks(&[("laptop", 4), ("server", 4)]),
    ] {
        assert!(Engine::new_pq(pq_network(), "admin", [1; 32], malformed).is_err());
    }
}

#[test]
fn profile_must_match_every_node() {
    let keys = || psks(&[("laptop", 4), ("server", 5)]);
    assert!(Engine::new(pq_network(), "admin", [1; 32]).is_err());
    assert!(Engine::new_pq(network(), "admin", [1; 32], keys()).is_err());
    for idx in 0..3 {
        let mut mixed = pq_network();
        mixed.nodes[idx].kem_key = None;
        assert!(Engine::new(mixed.clone(), "admin", [1; 32]).is_err());
        assert!(Engine::new_pq(mixed, "admin", [1; 32], keys()).is_err());
    }
}

#[test]
fn matching_pairwise_key_delivers_packets() {
    let mut admin = pq_admin();
    let mut server = pq_server(5);
    let packet = syn(2, 22, false);
    let data = start(&mut admin, ADMIN, &mut server, &packet);
    let received = server.inbound(ADMIN, &data, NOW);
    assert!(matches!(received.as_slice(), [Output::Tunnel(ip)] if ip == &packet));
}

#[test]
fn incorrect_or_missing_pairwise_key_cannot_confirm_handshake() {
    let v1 = Engine::new(network(), "server", [3; 32]).unwrap();
    for mut server in [pq_server(7), v1] {
        let mut admin = pq_admin();
        let packet = syn(2, 22, false);
        let init = only_datagram(admin.outbound(&packet, NOW), SERVER);
        // Noise_IKpsk2 mixes in the PSK in the response. The client must
        // never confirm the exchange or release its pending IP packet.
        let response = only_datagram(server.inbound(ADMIN, &init, NOW), ADMIN);
        assert!(admin.inbound(SERVER, &response, NOW).is_empty());
        assert!(admin.last_handshake_age("server").is_none());
    }
}

fn auto_network() -> Network {
    let mut net = network();
    for (idx, node) in net.nodes.iter_mut().enumerate() {
        let byte = idx as u8 + 1;
        let ed = ed25519_dalek::SigningKey::from_bytes(&[byte; 32]).verifying_key();
        // Only the encoding of the ML-DSA identity is used in the wire layer.
        node.auth_key = Some(hex::encode(ed.as_bytes()) + &hex::encode([byte; 2592]));
    }
    net
}

fn psk(byte: u8) -> zeroize::Zeroizing<[u8; 32]> {
    zeroize::Zeroizing::new([byte; 32])
}

fn auto_pair() -> (Engine, Engine) {
    let mut admin = Engine::new_auto(auto_network(), "admin", [1; 32]).unwrap();
    let mut server = Engine::new_auto(auto_network(), "server", [3; 32]).unwrap();
    admin
        .install_psk("server", psk(9), Duration::from_secs(5))
        .unwrap();
    server
        .install_psk("admin", psk(9), Duration::from_secs(5))
        .unwrap();
    (admin, server)
}

#[test]
fn auto_profile_disallows_downgrade_and_roaming() {
    assert!(Engine::new(auto_network(), "admin", [1; 32]).is_err());
    assert!(Engine::new_pq(
        auto_network(),
        "admin",
        [1; 32],
        psks(&[("server", 5), ("laptop", 6)])
    )
    .is_err());
    assert!(Engine::new_auto(network(), "admin", [1; 32]).is_err());
    assert!(Engine::new_auto(pq_network(), "admin", [1; 32]).is_err());
    let mut mixed = auto_network();
    mixed.nodes[1].auth_key = None;
    assert!(Engine::new_auto(mixed, "admin", [1; 32]).is_err());
    let mut roaming = auto_network();
    roaming.nodes[0].endpoint = None;
    assert!(Engine::new_auto(roaming, "admin", [1; 32]).is_err());
    for mut engine in [
        Engine::new(network(), "admin", [1; 32]).unwrap(),
        pq_admin(),
    ] {
        assert!(engine.install_psk("server", psk(1), NOW).is_err());
    }
}

#[test]
fn automatic_key_is_mandatory_per_peer() {
    let mut admin = Engine::new_auto(auto_network(), "admin", [1; 32]).unwrap();
    let mut server = Engine::new_auto(auto_network(), "server", [3; 32]).unwrap();
    let packet = syn(2, 22, false);
    admin
        .install_psk("laptop", psk(7), Duration::from_secs(5))
        .unwrap();
    assert!(admin.outbound(&packet, NOW).is_empty());
    assert!(admin.tick(NOW).is_empty());
    admin
        .install_psk("server", psk(8), Duration::from_secs(5))
        .unwrap();
    let init = only_datagram(admin.outbound(&packet, NOW), SERVER);
    assert!(server.inbound(ADMIN, &init, NOW).is_empty());
    // A mismatched dynamic key must never release a pending TCP packet.
    server
        .install_psk("admin", psk(9), Duration::from_secs(5))
        .unwrap();
    let response = only_datagram(server.inbound(ADMIN, &init, NOW), ADMIN);
    assert!(admin.inbound(SERVER, &response, NOW).is_empty());
    assert!(admin.last_handshake_age("server").is_none());
}

#[test]
fn invalid_auto_keys_are_rejected_without_disrupting_valid_peers() {
    let (mut admin, mut server) = auto_pair();
    admin.expire(NOW);
    for (name, byte, ttl) in [
        ("admin", 1, 7),
        ("missing", 2, 7),
        ("server", 0, 7),
        ("laptop", 9, 7),
        ("server", 9, 9),
        ("server", 1, 1),
    ] {
        assert!(admin
            .install_psk(name, psk(byte), Duration::from_secs(ttl))
            .is_err());
    }
    let packet = syn(2, 22, false);
    let encrypted = start(&mut admin, ADMIN, &mut server, &packet);
    assert!(
        matches!(server.inbound(ADMIN, &encrypted, NOW).as_slice(), [Output::Tunnel(p)] if p == &packet)
    );
}

#[test]
fn every_entry_point_enforces_key_expiry_and_drops_flow_state() {
    let deadline = Duration::from_secs(5);
    for entry in ["inbound", "outbound", "tick", "expire"] {
        let (mut admin, mut server) = auto_pair();
        let packet = syn(2, 22, false);
        let encrypted = start(&mut admin, ADMIN, &mut server, &packet);
        let _ = server.inbound(ADMIN, &encrypted, NOW);
        assert!(server.last_handshake_age("admin").is_some());
        let pending = only_datagram(admin.outbound(&packet, NOW), SERVER);
        let reply = syn(2, 22, true);
        match entry {
            "inbound" => assert!(server.inbound(ADMIN, &pending, deadline).is_empty()),
            "outbound" => assert!(server.outbound(&reply, deadline).is_empty()),
            "tick" => assert!(server.tick(deadline).is_empty()),
            _ => server.expire(deadline),
        }
        assert!(server.last_handshake_age("admin").is_none());
        assert!(server.inbound(ADMIN, &pending, NOW).is_empty());
        assert!(server.install_psk("admin", psk(9), deadline * 2).is_err());
        server.install_psk("admin", psk(10), deadline * 2).unwrap();
        assert!(server.outbound(&reply, deadline).is_empty());
    }
}

#[test]
fn timely_rekey_preserves_tcp_admission_and_replaces_session_indexes() {
    let (mut admin, mut server) = auto_pair();
    let packet = syn(2, 22, false);
    let encrypted = start(&mut admin, ADMIN, &mut server, &packet);
    let _ = server.inbound(ADMIN, &encrypted, NOW);
    let pending = only_datagram(admin.outbound(&packet, NOW), SERVER);
    let expires = Duration::from_secs(10);
    admin.install_psk("server", psk(10), expires).unwrap();
    server.install_psk("admin", psk(10), expires).unwrap();
    assert!(server.inbound(ADMIN, &pending, NOW).is_empty());
    // Past the original deadline but still covered by the rotated keys.
    let later = Duration::from_secs(6);
    let reply = syn(2, 22, true);
    let init = only_datagram(server.outbound(&reply, later), ADMIN);
    // Old packet's receiver index and new initiation's sender index are
    // server-assigned. Exclude the per-session low byte in each.
    assert_ne!(pending[5..8], init[5..8]);
    let response = only_datagram(admin.inbound(SERVER, &init, later), SERVER);
    let mut received = Vec::new();
    for event in server.inbound(ADMIN, &response, later) {
        if let Output::Network(ADMIN, datagram) = event {
            received.extend(admin.inbound(SERVER, &datagram, later));
        }
    }
    assert!(matches!(received.as_slice(), [Output::Tunnel(p)] if p == &reply));
}
