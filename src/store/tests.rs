use super::*;

#[test]
fn standalone_secret_is_bounded_and_never_overwritten() {
    let base = tempfile::tempdir().unwrap();
    let ticket = base.path().join("Alice's ticket [1].json");
    new_secret_file(&ticket, b"first").unwrap();
    assert!(new_secret_file(&ticket, b"second").is_err());
    assert_eq!(read_secret_file(&ticket).unwrap(), b"first");
    let alias = base.path().join("alias.json");
    fs::hard_link(&ticket, &alias).unwrap();
    assert!(read_secret_file(&ticket).is_err());
    assert!(publish(&alias, &"replacement").is_err());
    assert_eq!(fs::read(&ticket).unwrap(), b"first");
    let large = base.path().join("large");
    assert!(new_secret_file(&large, &vec![1; MAX_DOCUMENT + 1]).is_err());
    assert!(!large.exists());
}

#[test]
fn writer_is_exclusive_across_replacements_and_released_on_drop() {
    let base = tempfile::tempdir().unwrap();
    let dir = base.path().join("private state");
    init(&dir, Role::Owner, "test", None, None, Mode::Disabled, None).unwrap();
    let writer = Store::open(&dir).unwrap();
    let observer = Store::view(&dir).unwrap();
    assert_eq!(observer.data.role, Role::Owner);
    assert!(observer.save().is_err());
    assert!(observer.secret(Role::Owner).is_err());
    assert!(observer.store_pair(&"00".repeat(32), &[1; 32]).is_err());
    assert!(!dir.join(format!("pair-{}", "00".repeat(32))).exists());
    writer.save().unwrap();
    assert!(Store::open(&dir).is_err());
    assert_eq!(Store::read(&dir).unwrap().role, Role::Owner);
    drop(writer);
    let reopened = Store::open(&dir).unwrap();
    assert!(reopened.secret(Role::Owner).is_ok());
    assert!(publish(&dir.join("state.json"), &false).is_err());
}

#[cfg(unix)]
#[test]
fn rejects_links_and_widened_permissions() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let base = tempfile::tempdir().unwrap();
    let dir = base.path().join("state");
    init(&dir, Role::Owner, "test", None, None, Mode::Disabled, None).unwrap();
    let alias = base.path().join("alias");
    symlink(&dir, &alias).unwrap();
    assert!(Store::read(&alias).is_err());
    assert!(Store::open(&alias).is_err());
    assert!(Store::read(&alias.join(".")).is_err());
    assert!(Store::open(&alias.join("")).is_err());
    let secret = dir.join("secret");
    let link = dir.join("link.json");
    symlink(&secret, &link).unwrap();
    assert!(read_secret_file(&link).is_err());
    assert!(read_bytes(&link).is_err());
    assert!(publish(&link, &"bad").is_err());
    fs::set_permissions(&secret, fs::Permissions::from_mode(0o640)).unwrap();
    assert!(read_secret_file(&secret).is_err());
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o750)).unwrap();
    assert!(Store::read(&dir).is_err());
    assert!(Store::open(&dir).is_err());
}

#[cfg(windows)]
#[test]
fn inherited_permissions_and_alternate_streams_are_not_private() {
    let base = tempfile::tempdir().unwrap();
    let dir = base.path().join("state");
    create_dir(&dir).unwrap();
    let inherited = dir.join("inherited");
    fs::write(&inherited, b"public").unwrap();
    assert!(read_secret_file(&inherited).is_err());
    assert_eq!(read_bytes(&inherited).unwrap(), b"public");
    assert!(new_secret_file(&dir.join("inherited:stream"), b"secret").is_err());
}
