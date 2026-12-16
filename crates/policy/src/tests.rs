use super::*;
use serde_json::{json, Value};

const EXAMPLE: &str = include_str!("../examples/network.json");

fn network() -> Network {
    let net: Network = serde_json::from_str(EXAMPLE).unwrap();
    net.validate().unwrap();
    net
}

fn auth_key(ed_seed: u8, dsa_byte: u8) -> String {
    let ed = ed25519_dalek::SigningKey::from_bytes(&[ed_seed; 32]).verifying_key();
    hex::encode(ed.as_bytes()) + &hex::encode([dsa_byte; 2592])
}

fn v3() -> Network {
    let mut net = network();
    for (i, node) in net.nodes.iter_mut().enumerate() {
        let seed = i as u8 + 1;
        node.auth_key = Some(auth_key(seed, seed));
    }
    net.validate().unwrap();
    net
}

fn resize_network(net: &mut Network, count: usize) {
    net.policy.rules.clear();
    while net.nodes.len() < count {
        let seed = net.nodes.len() as u8 + 1;
        let mut node = net.nodes[0].clone();
        node.id = format!("peer-{seed}");
        node.ip = Ipv4Addr::new(10, 250, 0, seed + 10);
        node.endpoint = Some(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            52000 + u16::from(seed),
        ));
        node.public_key = hex::encode(x25519_dalek::x25519(
            [seed; 32],
            x25519_dalek::X25519_BASEPOINT_BYTES,
        ));
        if node.auth_key.is_some() {
            node.auth_key = Some(auth_key(seed, seed));
        }
        net.nodes.push(node);
    }
    net.nodes.truncate(count);
}

#[test]
fn v3_requires_fixed_endpoints_and_consistent_authentication() {
    let mut net = v3();
    let mut doc = serde_json::to_value(&net).unwrap();
    assert_eq!(serde_json::from_value::<Network>(doc.clone()).unwrap(), net);
    doc["nodes"][1]["auth_key"] = Value::Null;
    assert!(serde_json::from_value::<Network>(doc).is_err());
    net.nodes[0].endpoint = None;
    assert!(net.validate().is_err());
    net = v3();
    net.nodes[0].auth_key = None;
    assert!(net.validate().is_err());
    for (i, n) in net.nodes.iter_mut().enumerate() {
        n.kem_key = Some(hex::encode([i as u8 + 1; 1184]));
    }
    assert!(net.validate().is_err());
    net.nodes[0].auth_key = Some(auth_key(1, 1));
    assert!(net.validate().is_err());
}

#[test]
fn v3_limits_node_count_inclusively() {
    let mut net = v3();
    resize_network(&mut net, 65);
    assert!(net.validate().is_err());
    resize_network(&mut net, 64);
    net.validate().unwrap();
    resize_network(&mut net, 2);
    net.validate().unwrap();
    resize_network(&mut net, 1);
    assert!(net.validate().is_err());
}

#[test]
fn v3_rejects_malformed_weak_or_individually_reused_keys() {
    let mut net = v3();
    let mut weak = [0; 32];
    weak[0] = 1;
    let invalid_ed = (0..=255)
        .find(|&byte| ed25519_dalek::VerifyingKey::from_bytes(&[byte; 32]).is_err())
        .unwrap();
    for key in [
        auth_key(1, 4), // Ed25519 collision
        auth_key(4, 1), // ML-DSA collision
        auth_key(4, 0),
        auth_key(4, 4).to_ascii_uppercase(),
        hex::encode([0; 32]) + &"04".repeat(2592),
        hex::encode(weak) + &"04".repeat(2592),
        hex::encode([invalid_ed; 32]) + &"04".repeat(2592),
        "é".repeat(2624),
        "00".repeat(2623),
        "01".repeat(2625),
    ] {
        net.nodes[2].auth_key = Some(key);
        assert!(net.validate().is_err());
    }
}

fn decision<'a>(net: &'a Network, from: &str, to: &str, proto: &str, port: u16) -> Option<&'a str> {
    net.decide(net.node(from).unwrap(), net.node(to).unwrap(), proto, port)
}

#[test]
fn signed_example_matches_chapter_eight() {
    let mut net = network();
    for (i, node) in net.nodes.iter().enumerate() {
        // These keys have known test secrets and must be replaced in deployments.
        let key = x25519_dalek::x25519([(i + 1) as u8; 32], x25519_dalek::X25519_BASEPOINT_BYTES);
        assert_eq!(hex::encode(key), node.public_key);
    }
    assert_eq!(
        decision(&net, "admin", "server", "tcp", 22),
        Some("ssh-admin")
    );
    assert_eq!(decision(&net, "laptop", "server", "tcp", 22), None);
    assert_eq!(decision(&net, "laptop", "server", "tcp", 443), Some("web"));
    assert_eq!(decision(&net, "server", "laptop", "tcp", 443), None);
    assert_eq!(decision(&net, "laptop", "server", "udp", 443), None);
    net.policy.rules.clear();
    net.validate().unwrap();
    assert_eq!(decision(&net, "admin", "server", "tcp", 22), None);
}

#[test]
fn explicit_deny_precedes_any_and_protocols_stay_limited() {
    let mut net = network();
    net.policy.rules[2].protocol = Protocol::Any;
    net.policy.rules[2].port = None;
    net.validate().unwrap();
    assert_eq!(decision(&net, "laptop", "server", "tcp", 22), None);
    assert_eq!(
        decision(&net, "admin", "server", "tcp", 22),
        Some("ssh-admin")
    );
    assert_eq!(decision(&net, "laptop", "server", "udp", 22), Some("web"));
    assert_eq!(decision(&net, "laptop", "server", "tcp", 0), None);
    assert_eq!(decision(&net, "laptop", "server", "icmp", 8), None);
    net.policy.rules.swap(0, 1);
    assert_eq!(decision(&net, "admin", "server", "tcp", 22), None);
}

#[test]
fn rejects_substituted_membership_and_removed_nodes() {
    let mut net = network();
    let mut laptop = net.node("laptop").unwrap().clone();
    laptop.groups.push("trusted".into());
    assert_eq!(net.decide(&laptop, &net.nodes[2], "tcp", 22), None);
    let old = net.nodes.remove(0);
    assert!(net.validate().is_err()); // reference to now-empty group
    net.policy.rules.remove(0);
    net.validate().unwrap();
    assert!(net.node("admin").is_err());
    assert_eq!(net.decide(&old, &net.nodes[1], "tcp", 443), None);
}

#[test]
fn rejects_unknown_fields_duplicate_fields_and_malformed_rules() {
    for (path, bad) in [
        ("/policy/default", json!("allow")),
        ("/policy/evaluation", json!("last-match")),
        ("/policy/rules/0/action", json!("skip")),
        ("/policy/rules/1/protocol", json!("icmp")),
        ("/policy/rules/1/port", Value::Null),
        ("/policy/rules/1/port", json!(65536)),
    ] {
        let mut doc: Value = serde_json::from_str(EXAMPLE).unwrap();
        *doc.pointer_mut(path).unwrap() = bad;
        assert!(serde_json::from_value::<Network>(doc).is_err(), "{path}");
    }
    for path in ["", "/nodes/0", "/policy", "/policy/rules/1"] {
        let mut doc: Value = serde_json::from_str(EXAMPLE).unwrap();
        doc.pointer_mut(path).unwrap()["unexpected"] = json!(true);
        assert!(serde_json::from_value::<Network>(doc).is_err());
    }
    let dup = EXAMPLE.replace("\"mtu\": 1380", "\"mtu\": 1280, \"mtu\": 1380");
    assert!(serde_json::from_str::<Network>(&dup).is_err());
    let missing = EXAMPLE.replace("\"default\": \"deny\",", "");
    assert!(serde_json::from_str::<Network>(&missing).is_err());
}

#[test]
fn invalid_networks_fail_before_activation() {
    for (path, bad) in [
        ("/nodes/1/id", json!("admin")),
        ("/nodes/1/id", json!("../bad")),
        ("/nodes/1/ip", json!("10.250.0.2")),
        ("/nodes/1/ip", json!("10.250.0.0")),
        ("/nodes/1/ip", json!("10.250.0.255")),
        ("/nodes/1/ip", json!("192.168.1.1")),
        ("/nodes/1/groups", json!(["users", "users"])),
        ("/nodes/1/endpoint", json!("127.0.0.1:51101")),
        ("/nodes/1/endpoint", json!("10.250.0.2:2345")),
        ("/nodes/1/endpoint", json!("127.0.0.1:0")),
        ("/nodes/1/endpoint", json!("0.0.0.0:2345")),
        ("/nodes/1/endpoint", json!("224.0.0.1:2345")),
        ("/policy/rules/1/id", json!("web")),
        ("/policy/rules/1/port", json!(0)),
        ("/policy/rules/1/protocol", json!("any")),
        ("/policy/rules/1/src", json!("group:absent")),
        ("/policy/rules/1/dst", json!("servers")),
        ("/cidr", json!("0.0.0.0/0")),
        ("/cidr", json!("10.250.0.1/24")),
        ("/mtu", json!(575)),
        ("/mtu", json!(9001)),
    ] {
        let mut doc: Value = serde_json::from_str(EXAMPLE).unwrap();
        *doc.pointer_mut(path).unwrap() = bad;
        let net: Network = serde_json::from_value(doc).unwrap();
        assert!(net.validate().is_err(), "{path}");
    }
}

#[test]
fn rejects_key_aliases_duplicates_and_noncontributory_keys() {
    let mut net = network();
    let first = &net.nodes[0].public_key;
    let mut alias = hex::decode(first).unwrap();
    alias[31] |= 0x80;
    for key in [
        first.clone(),
        first.to_ascii_uppercase(),
        hex::encode(alias),
        "00".repeat(32),
        format!("01{}", "00".repeat(31)),
        format!("ee{}7f", "ff".repeat(30)),
        "zz".repeat(32),
        "00".repeat(31),
    ] {
        net.nodes[1].public_key = key;
        assert!(net.validate().is_err());
    }
}

#[test]
fn kem_key_omission_preserves_legacy_documents_but_null_is_invalid() {
    let net = network();
    assert!(net.nodes.iter().all(|n| n.kem_key.is_none()));
    let mut doc = serde_json::to_value(&net).unwrap();
    assert_eq!(doc, serde_json::from_str::<Value>(EXAMPLE).unwrap());
    doc["nodes"][0]["kem_key"] = Value::Null;
    assert!(serde_json::from_value::<Network>(doc).is_err());
}

#[test]
fn kem_keys_are_required_network_wide_if_present() {
    let mut net = network();
    for (i, node) in net.nodes.iter_mut().enumerate() {
        node.kem_key = Some(hex::encode([i as u8 + 1; 1184]));
    }
    net.validate().unwrap();
    let bytes = serde_json::to_vec(&net).unwrap();
    assert_eq!(serde_json::from_slice::<Network>(&bytes).unwrap(), net);
    for index in 0..net.nodes.len() {
        let key = net.nodes[index].kem_key.take();
        assert!(net.validate().is_err());
        net.nodes[index].kem_key = key;
    }
    net.nodes[1].kem_key = net.nodes[0].kem_key.clone();
    assert!(net.validate().is_err());
}

#[test]
fn rejects_malformed_and_all_zero_kem_keys() {
    let mut net = network();
    net.nodes[0].kem_key = Some("aa".repeat(1184));
    net.nodes[1].kem_key = Some("bb".repeat(1184));
    net.nodes[2].kem_key = Some(format!("{}01", "00".repeat(1183)));
    net.validate().unwrap();
    for invalid in [
        "00".repeat(1184),
        "CC".repeat(1184),
        "zg".repeat(1184),
        "cc".repeat(1183),
        "cc".repeat(1185),
        "c".repeat(2367),
    ] {
        net.nodes[2].kem_key = Some(invalid);
        assert!(net.validate().is_err());
    }
}

#[test]
fn accepts_shared_address_space_and_one_roaming_node() {
    let mut net = network();
    net.cidr = "100.100.0.0/20".parse().unwrap();
    for node in &mut net.nodes {
        node.ip = Ipv4Addr::new(100, 100, 0, node.ip.octets()[3]);
    }
    net.nodes[0].endpoint = None;
    net.validate().unwrap();
    net.nodes[1].endpoint = None;
    assert!(net.validate().is_err());
}

#[test]
fn limits_peers_and_rules() {
    let mut net = network();
    let sample = net.policy.rules[0].clone();
    net.policy.rules = (0..1024)
        .map(|i| Rule {
            id: format!("rule-{i}"),
            ..sample.clone()
        })
        .collect();
    net.validate().unwrap();
    net.policy.rules.push(sample);
    assert!(net.validate().is_err());
    net.policy.rules.clear();
    net.nodes.resize(257, net.nodes[0].clone());
    assert!(net.validate().unwrap_err().to_string().contains("256"));
}

#[test]
fn access_diff_reports_only_effective_first_match_and_group_changes() {
    let old = network();
    let mut new = old.clone();
    new.policy.rules.swap(0, 1);
    let changes = access_changes(&old, &new).unwrap();
    assert_eq!(
        serde_json::to_value(&changes).unwrap(),
        json!([{
            "src":"admin", "dst":"server", "protocol":"tcp",
            "port_start":22, "port_end":22, "granted":false
        }])
    );
    new = old.clone();
    new.nodes[0].groups = vec!["users".into()];
    new.nodes[1].groups = vec!["trusted".into()];
    let groups = access_changes(&old, &new).unwrap();
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[0], changes[0]);
    assert_eq!(
        groups[1],
        AccessChange {
            src: "laptop".into(),
            granted: true,
            ..changes[0].clone()
        }
    );
    new = old.clone();
    new.nodes[0].endpoint = None;
    new.nodes.reverse();
    new.policy.rules[2].id = "renamed".into();
    assert!(access_changes(&old, &new).unwrap().is_empty());
    new.policy.rules[2].port = Some(0);
    assert!(access_changes(&new, &new).is_err());
}

#[test]
fn access_diff_splits_any_around_exceptions_and_merges_adjacent_ranges() {
    let mut old = network();
    let rule = |id: &str, action, protocol, port| Rule {
        id: id.into(),
        action,
        src: "group:users".into(),
        dst: "group:servers".into(),
        protocol,
        port,
    };
    use Action::{Allow, Deny};
    use Protocol::{Any, Tcp, Udp};
    old.policy.rules = vec![rule("ssh", Allow, Tcp, Some(22))];
    let mut new = old.clone();
    new.policy.rules = vec![
        rule("first", Deny, Tcp, Some(1)),
        rule("last", Deny, Udp, Some(65535)),
        rule("block", Deny, Tcp, Some(22)),
        rule("shadow", Allow, Tcp, Some(22)),
        rule("adjacent1", Allow, Tcp, Some(23)),
        rule("adjacent2", Allow, Tcp, Some(24)),
        rule("rest", Allow, Any, None),
        rule("ignored", Deny, Tcp, Some(5000)),
    ];
    let mut changes = access_changes(&old, &new).unwrap();
    let ranges = changes
        .iter()
        .map(|c| (c.protocol, c.port_start, c.port_end, c.granted))
        .collect::<Vec<_>>();
    assert_eq!(
        ranges,
        [
            ("tcp", 2, 21, true),
            ("tcp", 22, 22, false),
            ("tcp", 23, 65535, true),
            ("udp", 1, 65534, true),
        ]
    );
    for c in &mut changes {
        assert_eq!((&*c.src, &*c.dst), ("laptop", "server"));
        c.granted = !c.granted;
    }
    assert_eq!(access_changes(&new, &old).unwrap(), changes);
}

#[test]
fn replacing_a_node_retires_old_permissions_and_reports_new_grants() {
    let old = v3();
    for field in ["public_key", "auth_key", "ip", "id"] {
        let mut new = old.clone();
        let admin = &mut new.nodes[0];
        match field {
            "public_key" => {
                admin.public_key = hex::encode(x25519_dalek::x25519(
                    [9; 32],
                    x25519_dalek::X25519_BASEPOINT_BYTES,
                ))
            }
            "auth_key" => admin.auth_key = Some(auth_key(1, 9)),
            "ip" => admin.ip = Ipv4Addr::new(10, 250, 0, 6),
            _ => admin.id = "replacement".into(),
        }
        let changes = access_changes(&old, &new).unwrap();
        assert_eq!(changes.len(), 4, "{field}");
        for granted in [false, true] {
            let src = if granted {
                &new.nodes[0].id
            } else {
                &old.nodes[0].id
            };
            for port in [22, 443] {
                assert!(
                    changes.contains(&AccessChange {
                        src: src.clone(),
                        dst: "server".into(),
                        protocol: "tcp",
                        port_start: port,
                        port_end: port,
                        granted,
                    }),
                    "{field}"
                );
            }
        }
    }
    let mut removed = old.clone();
    removed.nodes.remove(0);
    removed.policy.rules.remove(0);
    let revoked = access_changes(&old, &removed).unwrap();
    assert_eq!(revoked.len(), 2);
    assert!(revoked.iter().all(|c| !c.granted && c.src == "admin"));
}

#[test]
fn access_diff_fails_instead_of_truncating_large_comparisons_or_results() {
    let mut old = network();
    resize_network(&mut old, 6);
    let mut new = old.clone();
    let fragmented: Vec<_> = (0..1024)
        .map(|i| Rule {
            id: format!("r{i}"),
            action: Action::Allow,
            src: "*".into(),
            dst: "*".into(),
            protocol: Protocol::Tcp,
            port: Some(2 * i + 1),
        })
        .collect();
    new.policy.rules = fragmented.clone();
    assert!(access_changes(&old, &new)
        .unwrap_err()
        .to_string()
        .contains("ranges"));
    resize_network(&mut old, 65);
    old.policy.rules = fragmented;
    new = old.clone();
    new.policy.rules[0].action = Action::Deny;
    assert!(access_changes(&old, &new)
        .unwrap_err()
        .to_string()
        .contains("rule checks"));
}
