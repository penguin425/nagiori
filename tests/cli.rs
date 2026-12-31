#![cfg(unix)]
//! Cross-process tests for authority separation, atomic publication, replay and revocation.
use serde_json::Value;
use std::{
    fs,
    os::unix::fs::{symlink, MetadataExt, PermissionsExt},
    path::Path,
    process::Command,
};

fn invoke(base: &Path, args: &[&str], ok: bool) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_nagiori"))
        .current_dir(base)
        .args(args)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.success(), ok, "{args:?} {stderr}");
    assert!(output.status.code().is_some());
    if ok {
        String::from_utf8(output.stdout).unwrap()
    } else {
        stderr.into_owned()
    }
}

fn fixture() -> tempfile::TempDir {
    let base = tempfile::tempdir().unwrap();
    invoke(base.path(), &["demo", "--dir", "lab"], true);
    base
}

#[test]
fn path_stats_require_a_ticket() {
    let dir = tempfile::tempdir().unwrap();
    for option in [
        "--path-stats",
        "--compare-paths",
        "--discover-mtu",
        "--adaptive-fec",
    ] {
        let args = ["up", "--state", "node", "--snapshot", "s", option];
        assert!(invoke(dir.path(), &args, false).contains("--ticket"));
    }
    assert_eq!(dir.path().read_dir().unwrap().count(), 0);
}

#[test]
fn path_mtu_calculates_msp1_budget_without_state() {
    let dir = tempfile::tempdir().unwrap();
    for (outer, maximum, fits) in [
        ("1500", Some(1280), true),
        ("1433", Some(1280), true),
        ("1432", Some(1264), false),
        ("1400", Some(1232), false),
        ("729", Some(576), false),
        ("728", None, false),
    ] {
        let args = ["path-mtu", "--outer-mtu", outer];
        let budget: Value = serde_json::from_str(&invoke(dir.path(), &args, true)).unwrap();
        assert_eq!(budget["measured"], false);
        assert_eq!(budget["overhead_bytes"], 153);
        assert_eq!(budget["required_outer_mtu"], 1433);
        assert_eq!(budget["max_inner_mtu"], serde_json::json!(maximum));
        assert_eq!(budget["fits"], fits);
    }
    let args = ["path-mtu", "--outer-mtu", "1400", "--inner-mtu", "1233"];
    let budget: Value = serde_json::from_str(&invoke(dir.path(), &args, true)).unwrap();
    assert_eq!(budget["padding_bytes"], 15);
    assert_eq!(budget["required_outer_mtu"], 1401);
    assert_eq!(budget["fits"], false);
    let args = ["path-mtu", "--outer-mtu", "1400", "--inner-mtu", "1232"];
    let budget: Value = serde_json::from_str(&invoke(dir.path(), &args, true)).unwrap();
    assert_eq!(budget["fits"], true);
    for invalid in ["575", "1281"] {
        let args = ["path-mtu", "--outer-mtu", "1500", "--inner-mtu", invalid];
        invoke(dir.path(), &args, false);
    }
    invoke(dir.path(), &["path-mtu", "--outer-mtu", "0"], false);
    assert_eq!(dir.path().read_dir().unwrap().count(), 0);
}

fn json(p: &Path) -> Value {
    serde_json::from_slice(&fs::read(p).unwrap()).unwrap()
}

fn store_json(p: &Path, v: &Value) {
    fs::write(p, serde_json::to_vec(v).unwrap()).unwrap()
}

fn sign(dir: &Path, config: &str, ok: bool) -> String {
    let key = json(&dir.join("renew/state.json"));
    invoke(
        dir,
        &[
            "sign",
            "--state",
            "owner",
            "--config",
            config,
            "--generation",
            "2",
            "--renew-key",
            key["public_key"].as_str().unwrap(),
            "--out",
            "signed.json",
        ],
        ok,
    )
}

#[test]
fn isolated_keys_and_acl_cli() {
    let base = fixture();
    let dir = base.path().join("lab");
    for role in ["admin", "laptop", "server", "owner", "renew"] {
        let state = dir.join(role);
        assert_eq!(fs::metadata(&state).unwrap().mode() & 0o777, 0o700);
        let secret = state.join("secret");
        assert_eq!(fs::metadata(&secret).unwrap().mode() & 0o777, 0o600);
        let status = invoke(&dir, &["status", "--state", role], true);
        assert!(!status.contains(&hex::encode(fs::read(secret).unwrap())));
    }
    for (from, to, port, ok) in [
        ("admin", "server", "22", true),
        ("laptop", "server", "22", false),
        ("laptop", "server", "443", true),
        ("server", "laptop", "443", false),
    ] {
        let msg = invoke(
            &dir,
            &[
                "eval",
                "--config",
                "network.json",
                "--from",
                from,
                "--to",
                to,
                "--port",
                port,
            ],
            ok,
        );
        assert!(msg.contains(if ok { "allow" } else { "deny" }));
    }
    let original = fs::read(dir.join("owner/secret")).unwrap();
    invoke(
        &dir,
        &[
            "init",
            "--state",
            "owner",
            "--network",
            "lab",
            "--role",
            "owner",
        ],
        false,
    );
    assert_eq!(fs::read(dir.join("owner/secret")).unwrap(), original);
}

#[test]
fn revocation_survives_restart_on_issuer_and_node() {
    let base = fixture();
    let dir = base.path().join("lab");
    let mut net = json(&dir.join("network.json"));
    net["nodes"].as_array_mut().unwrap().remove(0);
    net["policy"]["rules"].as_array_mut().unwrap().remove(0);
    store_json(&dir.join("revoked.json"), &net);
    sign(&dir, "revoked.json", true);
    assert!(sign(&dir, "network.json", false).contains("newer generation"));
    invoke(
        &dir,
        &[
            "renew",
            "--state",
            "renew",
            "--manifest",
            "signed.json",
            "--out",
            "revocation.json",
        ],
        true,
    );
    let refusal = invoke(
        &dir,
        &[
            "accept",
            "--state",
            "admin",
            "--snapshot",
            "revocation.json",
        ],
        false,
    );
    assert!(refusal.contains("node absent"));
    let s: Value =
        serde_json::from_str(&invoke(&dir, &["status", "--state", "admin"], true)).unwrap();
    assert_eq!(s["generation"], 2);
    assert_eq!(s["checkpoint_member"], false);
    let rollback = invoke(
        &dir,
        &["accept", "--state", "admin", "--snapshot", "snapshot.json"],
        false,
    );
    assert!(rollback.contains("generation rollback"));
    let rollback = invoke(
        &dir,
        &[
            "renew",
            "--state",
            "renew",
            "--manifest",
            "manifest.json",
            "--out",
            "old.json",
        ],
        false,
    );
    assert!(rollback.contains("generation rollback"));
    assert!(!dir.join("old.json").exists());
    invoke(
        &dir,
        &["export", "--state", "renew", "--out", "restored.json"],
        true,
    );
    assert_eq!(
        fs::read(dir.join("restored.json")).unwrap(),
        fs::read(dir.join("revocation.json")).unwrap()
    );
}

#[test]
fn tampered_wrong_network_and_oversized_documents_never_advance_state() {
    let base = fixture();
    let dir = base.path().join("lab");
    let original = fs::read(dir.join("server/state.json")).unwrap();
    let path = dir.join("bad.json");
    let accept = || {
        invoke(
            &dir,
            &["accept", "--state", "server", "--snapshot", "bad.json"],
            false,
        )
    };
    for (section, field, value) in [
        ("manifest", "network", "foreign"),
        ("manifest", "payload", "{}"),
        ("lease", "signature", "00"),
    ] {
        let mut s = json(&dir.join("snapshot.json"));
        s[section][field] = value.into();
        store_json(&path, &s);
        accept();
    }
    fs::write(&path, vec![0; 1024 * 1024 + 1]).unwrap();
    assert!(accept().contains("size limit"));
    assert_eq!(fs::read(dir.join("server/state.json")).unwrap(), original);
}

#[test]
fn cannot_reassign_an_address_or_publish_through_symlinks() {
    let base = fixture();
    let dir = base.path().join("lab");
    let mut net = json(&dir.join("network.json"));
    net["nodes"][0]["id"] = "replacement".into();
    store_json(&dir.join("bad.json"), &net);
    assert!(sign(&dir, "bad.json", false).contains("address reuse"));
    let original = fs::read(dir.join("owner/secret")).unwrap();
    symlink("owner/secret", dir.join("link.json")).unwrap();
    invoke(
        &dir,
        &["export", "--state", "renew", "--out", "link.json"],
        false,
    );
    assert_eq!(fs::read(dir.join("owner/secret")).unwrap(), original);
    fs::set_permissions(dir.join("owner/secret"), fs::Permissions::from_mode(0o644)).unwrap();
    assert!(sign(&dir, "network.json", false).contains("private state"));
}

#[test]
fn independent_init_and_enrollment() {
    let dir = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| invoke(dir.path(), args, true).trim().to_owned();
    let owner = run(&[
        "init",
        "--role",
        "owner",
        "--state",
        "owner",
        "--network",
        "friends",
    ]);
    let renewal = run(&[
        "init",
        "--role",
        "renew",
        "--state",
        "renew",
        "--network",
        "friends",
        "--owner-key",
        &owner,
    ]);
    let mut net: Value =
        serde_json::from_str(include_str!("../crates/policy/examples/network.json")).unwrap();
    let cfg = dir.path().join("network.json");
    store_json(&cfg, &net);
    assert!(sign(dir.path(), "network.json", false).contains("example keys"));
    for node in net["nodes"].as_array_mut().unwrap() {
        let id = node["id"].as_str().unwrap();
        node["public_key"] = run(&[
            "init",
            "--role",
            "node",
            "--state",
            id,
            "--node",
            id,
            "--network",
            "friends",
            "--owner-key",
            &owner,
        ])
        .into();
    }
    store_json(&cfg, &net);
    run(&[
        "sign",
        "--state",
        "owner",
        "--config",
        "network.json",
        "--generation",
        "1",
        "--renew-key",
        &renewal,
        "--out",
        "manifest.json",
    ]);
    run(&[
        "renew",
        "--state",
        "renew",
        "--manifest",
        "manifest.json",
        "--out",
        "snapshot.json",
    ]);
    assert!(
        run(&["accept", "--state", "server", "--snapshot", "snapshot.json"])
            .contains("generation=1")
    );
}
