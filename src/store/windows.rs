//! Private data stays on a local Windows volume with owner-only ACLs.
//! The state parent and the system installation are trusted.
use anyhow::{ensure, Context, Result};
use rand_core::{OsRng, RngCore};
use std::{
    env,
    fs::{self, File, OpenOptions},
    os::windows::fs::{MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf, Prefix},
    process::Command,
};
use winapi_util::file;

const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const REPARSE_POINT: u32 = 0x0000_0400;
const SHARE_READ: u32 = 1;
const SHARE_DELETE: u32 = 4;

pub(super) type Lock = File;

// Use the same ordinary local path for Win32 and .NET. Forbid alternate
// data streams and device namespaces; neither identifies a regular file.
pub(super) fn local_path(path: &Path) -> Result<PathBuf> {
    let path = std::path::absolute(path)?;
    let mut parts = path.components();
    ensure!(
        matches!(parts.next(), Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_)))
            && parts.all(|c| !c.as_os_str().as_encoded_bytes().contains(&b':')),
        "expected a local Windows path without alternate streams"
    );
    Ok(path)
}

// No command-line interpolation: the only script is the compiled-in string.
// Set a trusted working directory, disable profiles, and pass only a path and
// an operation to the system .NET ACL APIs. Do not send secret bytes.
fn acl(path: &Path, operation: &str) -> Result<()> {
    let path = local_path(path)?;
    let system =
        PathBuf::from(env::var_os("SystemRoot").context("missing SystemRoot")?).join("System32");
    ensure!(system.is_absolute(), "invalid SystemRoot");
    let result = Command::new(system.join(r"WindowsPowerShell\v1.0\powershell.exe"))
        .current_dir(&system)
        .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-Command"])
        .arg(include_str!("acl.ps1"))
        .env("MESH_ACL_PATH", &path)
        .env("MESH_ACL_OPERATION", operation)
        .output()
        .context("start Windows PowerShell for private-state security")?;
    ensure!(
        result.status.success() && result.stdout.trim_ascii() == b"verified",
        "private state ACL {operation} failed for {} (requires an owner-only DACL and Windows PowerShell 5.1)",
        path.display()
    );
    Ok(())
}

fn regular(handle: &File, single_link: bool) -> Result<()> {
    let meta = handle.metadata()?;
    ensure!(
        file::typ(handle)?.is_disk()
            && meta.is_file()
            && meta.file_attributes() & REPARSE_POINT == 0,
        "expected regular file without reparse points"
    );
    if single_link {
        ensure!(
            file::information(handle)?.number_of_links() == 1,
            "refusing hard-linked file"
        );
    }
    Ok(())
}

pub(super) fn open_input(path: &Path, private: bool) -> Result<File> {
    let path = local_path(path)?;
    let mut options = OpenOptions::new();
    options.read(true).custom_flags(OPEN_REPARSE_POINT);
    let checkpoint = private && path.file_name().is_some_and(|s| s == "state.json");
    if private {
        // An observer must not prevent the engine from replacing its checkpoint.
        options.share_mode(if checkpoint {
            SHARE_READ | SHARE_DELETE
        } else {
            SHARE_READ
        });
    }
    let file = options
        .open(&path)
        .with_context(|| format!("open {}", path.display()))?;
    regular(&file, private)?;
    if private {
        acl(&path, "check-file")?;
        if checkpoint {
            // The ACL query uses the name. If a newer file was published
            // during that query, fail the view instead of trusting the old ID.
            let current = options.open(&path)?;
            regular(&current, true)?;
            let a = file::information(&file)?;
            let b = file::information(&current)?;
            ensure!(
                a.volume_serial_number() == b.volume_serial_number()
                    && a.file_index() == b.file_index(),
                "checkpoint changed during inspection, retry"
            );
        }
    }
    Ok(file)
}

pub(super) fn protect_temp(tmp: &tempfile::NamedTempFile) -> Result<()> {
    regular(tmp.as_file(), true)?;
    acl(tmp.path(), "protect-file")
}

pub(super) fn sync_parent(_parent: &Path) -> Result<()> {
    // Windows has no ordinary-user equivalent of directory fsync. The
    // replacement file is flushed before its same-directory atomic move.
    Ok(())
}

pub(super) fn check_output(path: &Path, meta: &fs::Metadata) -> Result<()> {
    ensure!(
        meta.is_file() && meta.file_attributes() & REPARSE_POINT == 0,
        "refusing to replace non-regular or linked output"
    );
    regular(&open_input(path, false)?, true)
}

pub(super) fn create_dir(dir: &Path) -> Result<()> {
    acl(dir, "create-dir")
}

pub(super) struct Staging(PathBuf);

impl Staging {
    pub(super) fn new(parent: &Path) -> Result<Self> {
        let mut random = [0; 16];
        OsRng
            .try_fill_bytes(&mut random)
            .map_err(|_| anyhow::anyhow!("OS entropy unavailable"))?;
        let path = parent.join(format!(".nagiori-{}", hex::encode(random)));
        create_dir(&path)?;
        Ok(Self(path))
    }

    pub(super) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        // Never recursively delete a directory that someone else populated.
        let _ = fs::remove_dir(&self.0);
    }
}

pub(super) fn check_dir(dir: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(dir)?;
    ensure!(
        meta.is_dir() && meta.file_attributes() & REPARSE_POINT == 0,
        "expected private state directory without reparse points"
    );
    acl(dir, "check-dir")
}

pub(super) fn lock(dir: &Path) -> Result<Lock> {
    check_dir(dir)?;
    // A persistent, empty file in the private directory. A non-sharing
    // handle forbids a second open, deletion, or replacement until dropped.
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .share_mode(0)
        .custom_flags(OPEN_REPARSE_POINT)
        .open(dir.join(".mesh.lock"))
        .context("state in use or lock unavailable")?;
    regular(&lock, true)?;
    Ok(lock)
}
