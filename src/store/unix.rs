use anyhow::{ensure, Context, Result};
use rustix::fs::{flock, FlockOperation, OFlags};
use std::{
    fs::{self, File, OpenOptions},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

pub(super) type Lock = File;

fn check_permissions(_path: &Path, meta: &fs::Metadata) -> Result<()> {
    ensure!(
        meta.uid() == rustix::process::geteuid().as_raw() && meta.mode() & 0o077 == 0,
        "private state must belong to this user with no group/other access"
    );
    // macOS inherited ACLs can grant access beyond the POSIX mode. Reject
    // additional entries instead of silently removing the operator's ACL.
    #[cfg(target_os = "macos")]
    {
        let info = std::process::Command::new("/bin/ls")
            .args(["-lde", "--"])
            .arg(_path)
            .env("LC_ALL", "C")
            .output()?;
        ensure!(
            info.status.success() && info.stdout.iter().filter(|&&b| b == b'\n').count() == 1,
            "private state must have no macOS ACL entries"
        );
    }
    Ok(())
}

pub(super) fn open_input(path: &Path, private: bool) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
        .open(path)
        .with_context(|| format!("open {}", path.display()))?;
    let meta = file.metadata()?;
    ensure!(meta.is_file(), "expected regular file");
    if private {
        check_permissions(path, &meta)?;
        ensure!(meta.nlink() == 1, "refusing hard-linked private file");
    }
    Ok(file)
}

pub(super) fn protect_temp(tmp: &tempfile::NamedTempFile) -> Result<()> {
    let meta = tmp.as_file().metadata()?;
    check_permissions(tmp.path(), &meta)?;
    ensure!(meta.nlink() == 1, "refusing hard-linked private file");
    Ok(())
}

pub(super) fn sync_parent(parent: &Path) -> Result<()> {
    File::open(parent)?.sync_all()?;
    Ok(())
}

pub(super) fn check_output(_path: &Path, meta: &fs::Metadata) -> Result<()> {
    ensure!(
        meta.is_file() && meta.nlink() == 1,
        "refusing to replace non-regular or linked output"
    );
    Ok(())
}

pub(super) fn create_dir(dir: &Path) -> Result<()> {
    fs::DirBuilder::new().mode(0o700).create(dir)?;
    check_dir(dir)
}

pub(super) fn check_dir(dir: &Path) -> Result<()> {
    // Remove trailing separators and "/." so a final symlink is never
    // treated as an intermediate component by lstat or O_NOFOLLOW.
    let dir: PathBuf = dir.components().collect();
    let meta = fs::symlink_metadata(&dir)?;
    ensure!(meta.is_dir(), "expected private state directory");
    check_permissions(&dir, &meta)
}

pub(super) fn lock(dir: &Path) -> Result<Lock> {
    let dir: PathBuf = dir.components().collect();
    let file = OpenOptions::new()
        .read(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::DIRECTORY).bits() as i32)
        .open(&dir)?;
    check_permissions(&dir, &file.metadata()?)?;
    flock(&file, FlockOperation::NonBlockingLockExclusive).context("state in use")?;
    Ok(file)
}
