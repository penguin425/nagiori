//! Cross-process checks for the v3 profile and local access approval.
use serde_json::{json, Value};
use std::{fs, path::Path, process::Command};
use tempfile::TempDir;

const NODES: [&str; 3] = ["admin", "laptop", "server"];

fn run(dir: &Path, args: &[&str], ok: bool) -> String {
    let result = Command::new(env!("CARGO_BIN_EXE_nagiori"))
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&result.stderr);
    assert_eq!(result.status.success(), ok, "{}: {err}", args[0]);
    assert!(matches!(result.status.code(), Some(0..=2)), "{err}");
    if ok {
        String::from_utf8(result.stdout).unwrap()
    } else {
        err.into_owned()
    }
}

fn output(dir: &Path, args: &[&str]) -> Value {
    serde_json::from_str(&run(dir, args, true)).unwrap()
}

fn status(dir: &Path, state: &str) -> Value {
    output(dir, &["status", "--state", state])
}

fn read(dir: &Path, file: &str) -> Value {
    serde_json::from_slice(&fs::read(dir.join(file)).unwrap()).unwrap()
}

fn write(dir: &Path, file: &str, data: &Value) {
    fs::write(dir.join(file), serde_json::to_vec(data).unwrap()).unwrap();
}

fn demo() -> TempDir {
    let base = tempfile::tempdir().unwrap();
    run(base.path(), &["demo", "--pq", "auto", "--dir", "lab"], true);
    base
}

fn init(dir: &Path, role: &str, id: &str, owner: Option<&Value>) -> Value {
    let mut args = vec![
        "init",
        "--role",
        role,
        "--state",
        id,
        "--pq",
        "auto",
        "--network",
        "lab",
    ];
    if let Some(key) = owner {
        args.extend([
            "--owner-key",
            key["public_key"].as_str().unwrap(),
            "--owner-pq-key",
            key["pq_public_key"].as_str().unwrap(),
        ]);
    }
    if role == "node" {
        args.extend(["--node", id]);
    }
    let keys = output(dir, &args);
    let saved = status(dir, id);
    assert_eq!(saved["pq"], "auto");
    for (name, len) in [
        ("public_key", 32),
        ("pq_public_key", if role == "node" { 2624 } else { 2592 }),
    ] {
        assert_eq!(
            hex::decode(keys[name].as_str().unwrap()).unwrap().len(),
            len
        );
        assert_eq!(saved[name], keys[name]);
    }
    keys
}

fn sign(dir: &Path, generation: u64, options: &[&str], ok: bool) {
    let renewal = status(dir, "renew");
    let generation = generation.to_string();
    let out = format!("manifest{generation}.json");
    let mut args = vec![
        "sign",
        "--state",
        "owner",
        "--config",
        "network.json",
        "--generation",
        &generation,
        "--renew-key",
        renewal["public_key"].as_str().unwrap(),
        "--renew-pq-key",
        renewal["pq_public_key"].as_str().unwrap(),
        "--out",
        &out,
    ];
    args.extend_from_slice(options);
    run(dir, &args, ok);
}

fn renew(dir: &Path, generation: u64, ok: bool) {
    run(
        dir,
        &[
            "renew",
            "--state",
            "renew",
            "--manifest",
            &format!("manifest{generation}.json"),
            "--out",
            &format!("snapshot{generation}.json"),
        ],
        ok,
    );
}

fn accept(dir: &Path, node: &str, snapshot: &str, ok: bool) {
    run(
        dir,
        &["accept", "--state", node, "--snapshot", snapshot],
        ok,
    );
}

#[test]
fn independent_roles_issue_without_offers_and_enforce_rekey_bounds() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let owner = init(dir, "owner", "owner", None);
    init(dir, "renew", "renew", Some(&owner));
    let mut net: Value =
        serde_json::from_str(include_str!("../crates/policy/examples/network.json")).unwrap();
    for node in net["nodes"].as_array_mut().unwrap() {
        let keys = init(dir, "node", node["id"].as_str().unwrap(), Some(&owner));
        node["public_key"] = keys["public_key"].clone();
        node["auth_key"] = keys["pq_public_key"].clone();
    }
    let mut incomplete = net.clone();
    incomplete["nodes"][1]
        .as_object_mut()
        .unwrap()
        .remove("auth_key");
    write(dir, "network.json", &incomplete);
    sign(dir, 1, &[], false);
    write(dir, "network.json", &net);
    for interval in ["4", "3601"] {
        sign(dir, 1, &["--rekey-seconds", interval], false);
    }
    assert!(!dir.join("manifest1.json").exists());
    assert!(status(dir, "owner")["generation"].is_null());

    for (generation, seconds) in [(1, 5), (2, 3600)] {
        sign(
            dir,
            generation,
            &["--rekey-seconds", &seconds.to_string()],
            true,
        );
        renew(dir, generation, true);
        let file = format!("snapshot{generation}.json");
        let snapshot = read(dir, &file);
        for part in ["manifest", "lease"] {
            assert_eq!(snapshot[part]["version"], 3);
            assert_eq!(snapshot[part]["generation"], generation);
            for (field, len) in [("signature", 64), ("pq_signature", 4627)] {
                assert_eq!(
                    hex::decode(snapshot[part][field].as_str().unwrap())
                        .unwrap()
                        .len(),
                    len
                );
            }
        }
        for node in NODES {
            accept(dir, node, &file, true);
        }
        for role in ["owner", "renew", "admin", "laptop", "server"] {
            let state = status(dir, role);
            assert_eq!(state["pq"], "auto");
            assert_eq!(state["generation"], generation);
            assert_eq!(state["rekey_seconds"], seconds);
        }
    }
    assert!(!dir.join("offers").exists());
    let original = read(dir, "manifest2.json");
    sign(dir, 2, &[], false);
    assert_eq!(read(dir, "manifest2.json"), original);
    renew(dir, 1, false);
    accept(dir, "admin", "snapshot1.json", false);
    for state in ["admin", "owner", "renew"] {
        assert_eq!(status(dir, state)["generation"], 2);
    }
}

#[test]
fn demo_profile_cannot_use_manual_offers_or_skip_owner_authentication() {
    let base = tempfile::tempdir().unwrap();
    run(
        base.path(),
        &[
            "demo",
            "--pq",
            "auto",
            "--rekey-seconds",
            "5",
            "--dir",
            "lab",
        ],
        true,
    );
    let dir = base.path().join("lab");
    assert_eq!(status(&dir, "server")["rekey_seconds"], 5);
    let owner = status(&dir, "owner");
    let mut args = vec![
        "init",
        "--role",
        "node",
        "--node",
        "extra",
        "--state",
        "extra",
        "--network",
        "lab",
        "--pq",
        "auto",
        "--owner-key",
        owner["public_key"].as_str().unwrap(),
    ];
    run(&dir, &args, false);
    // A valid v2 owner key must not be accepted as a v3 trust anchor.
    let v2 = output(
        &dir,
        &[
            "init",
            "--role",
            "owner",
            "--state",
            "manual",
            "--network",
            "lab",
            "--pq",
            "required",
        ],
    );
    args.extend(["--owner-pq-key", v2["pq_public_key"].as_str().unwrap()]);
    run(&dir, &args, false);
    assert!(!dir.join("extra/state.json").exists());
    run(
        &dir,
        &[
            "offer",
            "--state",
            "admin",
            "--config",
            "network.json",
            "--epoch",
            "1",
            "--out",
            "offer.json",
        ],
        false,
    );
    assert!(!dir.join("offer.json").exists());
    for role in ["owner", "renew"] {
        accept(&dir, role, "snapshot.json", false);
    }
}

#[test]
fn invalid_or_missing_signatures_cannot_advance_the_local_generation() {
    let base = demo();
    let dir = &base.path().join("lab");
    sign(dir, 2, &[], true);
    renew(dir, 2, true);
    let good = read(dir, "snapshot2.json");
    for part in ["manifest", "lease"] {
        for field in ["signature", "pq_signature"] {
            let mut bad = good.clone();
            let mut bytes = hex::decode(bad[part][field].as_str().unwrap()).unwrap();
            bytes[0] ^= 1;
            bad[part][field] = hex::encode(bytes).into();
            write(dir, "bad.json", &bad);
            accept(dir, "server", "bad.json", false);
            bad[part].as_object_mut().unwrap().remove(field);
            write(dir, "bad.json", &bad);
            accept(dir, "server", "bad.json", false);
        }
    }
    assert_eq!(status(dir, "server")["generation"], 1);
    accept(dir, "server", "snapshot2.json", true);
    assert_eq!(status(dir, "server")["rekey_seconds"], 120);
}

#[test]
fn even_a_valid_classical_snapshot_from_the_same_owner_cannot_downgrade_v3() {
    let base = demo();
    let dir = &base.path().join("lab");
    // Use only this disposable fixture's Ed25519 keys. Both signatures and
    // the network ID match, and the legacy generation is strictly newer.
    let key = |role: &str| -> [u8; 32] {
        fs::read(dir.join(role).join("secret"))
            .unwrap()
            .try_into()
            .unwrap()
    };
    let owner = key("owner");
    let issuer = key("renew");
    let mut legacy = read(dir, "network.json");
    for node in legacy["nodes"].as_array_mut().unwrap() {
        node.as_object_mut().unwrap().remove("auth_key");
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let manifest = nagiori_trust::sign(
        legacy.to_string(),
        "lab",
        2,
        now,
        3600,
        &nagiori_trust::public(&issuer),
        &owner,
    )
    .unwrap();
    let lease = nagiori_trust::renew(
        &manifest,
        "lab",
        &nagiori_trust::public(&owner),
        &issuer,
        now,
        300,
    )
    .unwrap();
    write(dir, "manifest2.json", &json!(manifest));
    write(
        dir,
        "legacy.json",
        &json!({"manifest":manifest,"lease":lease}),
    );
    renew(dir, 2, false);
    accept(dir, "server", "legacy.json", false);
    for state in ["server", "renew"] {
        let checkpoint = status(dir, state);
        assert_eq!(checkpoint["pq"], "auto");
        assert_eq!(checkpoint["generation"], 1);
    }
}

#[test]
fn expanded_ssh_access_requires_exact_local_approval_and_blocks_rollback() {
    let base = demo();
    let dir = &base.path().join("lab");
    let mut net = read(dir, "network.json");
    net["policy"]["rules"].as_array_mut().unwrap().insert(
        1,
        json!({
            "id":"ssh-users", "action":"allow", "src":"group:users",
            "dst":"group:servers", "protocol":"tcp", "port":22
        }),
    );
    write(dir, "network.json", &net);
    let owner = output(
        dir,
        &["review", "--state", "owner", "--config", "network.json"],
    );
    assert_eq!(status(dir, "owner")["generation"], 1);
    sign(dir, 2, &[], true);
    renew(dir, 2, true);

    let review = output(
        dir,
        &[
            "review",
            "--state",
            "server",
            "--snapshot",
            "snapshot2.json",
        ],
    );
    assert_eq!(status(dir, "server")["generation"], 1);
    for result in [&review, &owner] {
        let changes = result["changes"].as_array().unwrap();
        assert_eq!(changes.len(), 1, "{changes:?}");
        let ssh = &changes[0];
        assert_eq!(ssh["src"], "laptop");
        assert_eq!(ssh["dst"], "server");
        assert_eq!(ssh["protocol"], "tcp");
        assert_eq!(ssh["port_start"], 22);
        assert_eq!(ssh["port_end"], 22);
        assert_eq!(ssh["granted"], true);
    }
    let digest = review["digest"].as_str().unwrap();
    let mut wrong = hex::decode(digest).unwrap();
    assert_eq!(wrong.len(), 32);
    wrong[0] ^= 1;
    accept(dir, "admin", "snapshot2.json", true);
    accept(dir, "server", "snapshot2.json", false);
    assert_eq!(status(dir, "server")["generation"], 2);
    accept(dir, "server", "snapshot.json", false);
    let approve = |hash: &str, ok| {
        run(
            dir,
            &[
                "approve",
                "--state",
                "server",
                "--snapshot",
                "snapshot2.json",
                "--digest",
                hash,
            ],
            ok,
        );
    };
    approve(&hex::encode(wrong), false);
    accept(dir, "server", "snapshot2.json", false);
    approve(digest, true);
    accept(dir, "server", "snapshot2.json", true);

    // Restricting the newly granted service never requires operator action.
    net["policy"]["rules"][1]["action"] = "deny".into();
    write(dir, "network.json", &net);
    sign(dir, 3, &[], true);
    renew(dir, 3, true);
    let narrower = output(
        dir,
        &[
            "review",
            "--state",
            "server",
            "--snapshot",
            "snapshot3.json",
        ],
    );
    assert_eq!(narrower["changes"].as_array().unwrap().len(), 1);
    assert_eq!(narrower["changes"][0]["granted"], false);
    for node in NODES {
        accept(dir, node, "snapshot3.json", true);
        assert_eq!(status(dir, node)["generation"], 3);
    }
    accept(dir, "server", "snapshot2.json", false);
}

#[test]
fn signed_relay_requires_this_nodes_ticket_and_keeps_secrets_out_of_the_manifest() {
    let base = tempfile::tempdir().unwrap();
    run(
        base.path(),
        &[
            "demo",
            "--pq",
            "auto",
            "--dir",
            "lab",
            "--relay",
            "192.0.2.1:52200",
        ],
        true,
    );
    let dir = base.path().join("lab");
    let initial = read(&dir, "snapshot.json");
    let active = status(&dir, "admin");
    assert_eq!(active["relay"], "192.0.2.1:52200");
    let review = output(
        &dir,
        &["review", "--state", "admin", "--snapshot", "snapshot.json"],
    );
    assert_eq!(active["relay"], review["relay"]);
    let payload = initial["manifest"]["payload"].as_str().unwrap();
    let mut changed = initial.clone();
    changed["manifest"]["payload"] = json!(payload.replace("192.0.2.1:52200", "192.0.2.9:52200"));
    write(&dir, "tampered.json", &changed);
    accept(&dir, "admin", "tampered.json", false);
    let up = [
        "up",
        "--state",
        "admin",
        "--snapshot",
        "snapshot.json",
        "--dry-run",
    ];
    assert!(run(&dir, &up, false).contains("requires --ticket"));
    let mut args = up.to_vec();
    args.extend(["--ticket", "server.ticket"]);
    assert!(run(&dir, &args, false).contains("ticket does not match"));
    let init = [
        "relay-init",
        "--config",
        "network.json",
        "--dir",
        "credentials",
    ];
    run(&dir, &init, true);
    run(&dir, &init, false);
    let mut seen = std::collections::HashSet::new();
    for name in NODES {
        for prefix in ["", "credentials/"] {
            let ticket = read(&dir, &format!("{prefix}{name}.ticket"));
            let value = ticket["secret"].as_str().unwrap();
            assert_eq!(value.len(), 64);
            assert!(seen.insert(value.to_owned()));
            assert!(!payload.contains(value) && !active.to_string().contains(value));
        }
    }
}

#[test]
fn relay_bounds_are_checked_before_signing_and_no_legacy_fallback() {
    let tmp = demo();
    let dir = tmp.path().join("lab");
    let up = [
        "up",
        "--state",
        "admin",
        "--snapshot",
        "snapshot.json",
        "--dry-run",
        "--ticket",
        "other.ticket",
    ];
    assert!(run(&dir, &up, false).contains("require a signed relay"));
    sign(&dir, 2, &["--relay", "192.0.2.1:52200"], false);
    let mut net = read(&dir, "network.json");
    net["mtu"] = json!(1280);
    write(&dir, "network.json", &net);
    for relay in [
        "10.250.0.99:52200",
        "192.0.2.1:0",
        "127.0.0.1:51101",
        "169.254.1.1:1111",
        "224.0.0.9:1111",
    ] {
        sign(&dir, 2, &["--relay", relay], false);
    }
    sign(&dir, 2, &["--relay", "192.0.2.1:52200"], true);
    renew(&dir, 2, true);
    accept(&dir, "admin", "snapshot2.json", true);
    assert_eq!(status(&dir, "admin")["relay"], "192.0.2.1:52200");
}
