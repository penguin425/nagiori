//! Exercise the manual hybrid enrollment path across separate CLI processes.
use serde_json::Value;
use std::{fs, path::Path, process::Command};
use tempfile::TempDir;

const SENDERS: [&str; 2] = ["admin", "laptop"];

fn invoke(dir: &Path, args: &[&str], success: bool) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_nagiori"))
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.success(), success, "{args:?} {err}");
    assert!(
        matches!(output.status.code(), Some(0..=2)),
        "{args:?} {err}"
    );
    if success {
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    } else {
        err.into_owned()
    }
}

fn status(dir: &Path, state: &str) -> Value {
    serde_json::from_str(&invoke(dir, &["status", "--state", state], true)).unwrap()
}

fn init(dir: &Path, role: &str, state: &str, owner: Option<&Value>) -> Value {
    let mut args = vec![
        "init",
        "--role",
        role,
        "--network",
        "lab",
        "--state",
        state,
        "--pq",
        "required",
    ];
    if let Some(keys) = owner {
        args.extend([
            "--owner-key",
            keys["public_key"].as_str().unwrap(),
            "--owner-pq-key",
            keys["pq_public_key"].as_str().unwrap(),
        ]);
    }
    if role == "node" {
        args.extend(["--node", state]);
    }
    let keys: Value = serde_json::from_str(&invoke(dir, &args, true)).unwrap();
    let saved = status(dir, state);
    assert_eq!(saved["pq"], "required");
    for field in ["public_key", "pq_public_key"] {
        assert!(!keys[field].as_str().unwrap().is_empty());
        assert_eq!(saved[field], keys[field]);
    }
    keys
}

struct Lab {
    dir: TempDir,
    renew: Value,
}

impl Lab {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let owner = init(root, "owner", "owner", None);
        let renew = init(root, "renew", "renew", Some(&owner));
        let mut net: Value =
            serde_json::from_str(include_str!("../crates/policy/examples/network.json")).unwrap();
        for node in net["nodes"].as_array_mut().unwrap() {
            let keys = init(root, "node", node["id"].as_str().unwrap(), Some(&owner));
            node["public_key"] = keys["public_key"].clone();
            node["kem_key"] = keys["pq_public_key"].clone();
        }
        fs::write(root.join("network.json"), serde_json::to_vec(&net).unwrap()).unwrap();
        fs::create_dir(root.join("offers")).unwrap();
        Self { dir, renew }
    }

    fn offer(&self, node: &str, epoch: &str) -> String {
        let digest = invoke(
            self.dir.path(),
            &[
                "offer",
                "--state",
                node,
                "--config",
                "network.json",
                "--epoch",
                epoch,
                "--out",
                &format!("offers/{node}.json"),
            ],
            true,
        );
        assert_eq!(hex::decode(&digest).unwrap().len(), 32);
        digest
    }

    fn pin(&self, node: &str, epoch: &str, digest: &str, success: bool) {
        invoke(
            self.dir.path(),
            &[
                "pin-offer",
                "--state",
                "owner",
                "--node",
                node,
                "--epoch",
                epoch,
                "--digest",
                digest,
            ],
            success,
        );
    }

    fn prepare(&self, epoch: &str) {
        for node in SENDERS {
            self.pin(node, epoch, &self.offer(node, epoch), true);
        }
    }

    fn sign(&self, generation: u64, success: bool) {
        let out = format!("manifest-{generation}.json");
        invoke(
            self.dir.path(),
            &[
                "sign",
                "--state",
                "owner",
                "--config",
                "network.json",
                "--generation",
                &generation.to_string(),
                "--renew-key",
                self.renew["public_key"].as_str().unwrap(),
                "--renew-pq-key",
                self.renew["pq_public_key"].as_str().unwrap(),
                "--offers",
                "offers",
                "--out",
                &out,
            ],
            success,
        );
        assert_eq!(self.dir.path().join(out).is_file(), success);
    }

    fn issue(&self, generation: u64) -> String {
        self.sign(generation, true);
        let dir = self.dir.path();
        let snapshot = format!("snapshot-{generation}.json");
        invoke(
            dir,
            &[
                "renew",
                "--state",
                "renew",
                "--manifest",
                &format!("manifest-{generation}.json"),
                "--out",
                &snapshot,
            ],
            true,
        );
        snapshot
    }

    fn publish(&self, generation: u64) {
        let dir = self.dir.path();
        let snapshot = self.issue(generation);
        for id in ["admin", "laptop", "server"] {
            invoke(
                dir,
                &["accept", "--state", id, "--snapshot", &snapshot],
                true,
            );
            let checkpoint = status(dir, id);
            assert_eq!(checkpoint["generation"], generation);
            assert_eq!(checkpoint["checkpoint_member"], true);
            assert_eq!(checkpoint["pq"], "required");
        }
    }

    fn sender_secret(&self) -> std::path::PathBuf {
        fs::read_dir(self.dir.path().join("admin"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|p| {
                p.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("pair-")
            })
            .expect("sender should keep a private pair secret")
    }
}

#[test]
fn every_sender_must_be_pinned_before_issuing() {
    let lab = Lab::new();
    let admin = lab.offer("admin", "1");
    let laptop = lab.offer("laptop", "1");
    lab.sign(1, false);
    lab.pin("admin", "1", &admin, true);
    lab.sign(1, false);
    lab.pin("laptop", "1", &laptop, true);
    lab.publish(1);
}

#[test]
fn same_epoch_replacement_is_refused_even_with_a_new_generation() {
    let lab = Lab::new();
    lab.prepare("1");
    lab.publish(1);
    let dir = lab.dir.path();
    fs::rename(dir.join("offers/admin.json"), dir.join("original.json")).unwrap();
    let replacement = lab.offer("admin", "1");
    lab.pin("admin", "1", &replacement, false);
    lab.sign(2, false);
    assert_eq!(status(dir, "owner")["generation"], 1);
}

#[test]
fn missing_local_pair_secret_blocks_activation_after_checkpoint() {
    let lab = Lab::new();
    lab.prepare("1");
    let snapshot = lab.issue(1);
    let dir = lab.dir.path();
    let secret = lab.sender_secret();
    let backup = dir.join("offline-backup");
    fs::rename(&secret, &backup).unwrap();
    let args = ["accept", "--state", "admin", "--snapshot", &snapshot];
    let err = invoke(dir, &args, false);
    assert!(err.contains("missing local pair secret"), "{err}");
    let saved = status(dir, "admin");
    assert_eq!(saved["pq"], "required");
    assert_eq!(saved["generation"], 1);
    fs::rename(backup, secret).unwrap();
    invoke(dir, &args, true);
}

#[test]
fn wrong_same_length_pair_secret_fails_key_confirmation() {
    let lab = Lab::new();
    lab.prepare("1");
    let snapshot = lab.issue(1);
    let secret = lab.sender_secret();
    let mut bytes = fs::read(&secret).unwrap();
    assert_eq!(bytes.len(), 32);
    bytes[0] ^= 1;
    fs::write(secret, bytes).unwrap();
    let err = invoke(
        lab.dir.path(),
        &["accept", "--state", "admin", "--snapshot", &snapshot],
        false,
    );
    assert!(err.contains("pair key confirmation failed"), "{err}");
}

#[test]
fn offers_cannot_be_reused_with_another_virtual_ip() {
    let lab = Lab::new();
    lab.prepare("1");
    let config = lab.dir.path().join("network.json");
    let mut net: Value = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
    net["nodes"][2]["ip"] = "10.250.0.42".into();
    fs::write(&config, serde_json::to_vec(&net).unwrap()).unwrap();
    lab.sign(1, false);
    lab.prepare("2");
    lab.publish(1);
}

#[test]
fn acl_change_reuses_exact_offers_then_rotation_blocks_rollback() {
    let lab = Lab::new();
    lab.prepare("1");
    lab.publish(1);
    let dir = lab.dir.path();
    let config = dir.join("network.json");
    let mut net: Value = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
    net["policy"]["rules"][2]["action"] = "deny".into();
    fs::write(&config, serde_json::to_vec(&net).unwrap()).unwrap();
    lab.publish(2);

    fs::rename(dir.join("offers"), dir.join("old-offers")).unwrap();
    fs::create_dir(dir.join("offers")).unwrap();
    lab.prepare("2");
    lab.publish(3);
    invoke(
        dir,
        &[
            "renew",
            "--state",
            "renew",
            "--manifest",
            "manifest-2.json",
            "--out",
            "rollback.json",
        ],
        false,
    );
    assert!(!dir.join("rollback.json").exists());
    invoke(
        dir,
        &[
            "accept",
            "--state",
            "server",
            "--snapshot",
            "snapshot-2.json",
        ],
        false,
    );
    for state in ["server", "renew"] {
        assert_eq!(status(dir, state)["generation"], 3);
    }
}

#[test]
fn invalid_profile_and_missing_pq_anchors_never_fall_back() {
    let base = tempfile::tempdir().unwrap();
    let dir = base.path();
    let owner = init(dir, "owner", "owner", None);
    invoke(
        dir,
        &[
            "init",
            "--state",
            "invalid",
            "--network",
            "lab",
            "--role",
            "owner",
            "--pq",
            "optional",
        ],
        false,
    );
    let mut args = vec![
        "init",
        "--state",
        "renew",
        "--network",
        "lab",
        "--role",
        "renew",
        "--pq",
        "required",
        "--owner-key",
        owner["public_key"].as_str().unwrap(),
    ];
    invoke(dir, &args, false);
    args.extend(["--owner-pq-key", "00"]);
    invoke(dir, &args, false);
    // A failed attempt cannot leave behind a weaker state or block correct enrollment.
    init(dir, "renew", "renew", Some(&owner));
    invoke(
        dir,
        &[
            "init",
            "--state",
            "legacy",
            "--network",
            "lab",
            "--role",
            "owner",
        ],
        true,
    );
    assert_eq!(status(dir, "legacy")["pq"], "disabled");
}
