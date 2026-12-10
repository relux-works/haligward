//! Unix filesystem boundary: explicit observations, advisory locks and durable rename.
use crate::{Result, ShellError};
use haligward_core::{CoreError, ObservationKind};
use haligward_wire::json_ccj::sha256_hex;
use nix::{
    fcntl::{Flock, FlockArg, OFlag},
    unistd::Uid,
};
use std::{
    fs::{self, File, OpenOptions, Permissions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};

#[derive(Debug)]
pub enum Observation<T> {
    Present(T),
    Absent,
    Unavailable(io::Error),
}
impl<T> Observation<T> {
    pub fn kind(&self) -> ObservationKind {
        match self {
            Self::Present(_) => ObservationKind::Present,
            Self::Absent => ObservationKind::Absent,
            Self::Unavailable(_) => ObservationKind::Unavailable,
        }
    }
}
fn untrusted() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "untrusted filesystem object")
}

pub fn ensure_private_dir(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(e) if e.raw_os_error() == Some(nix::libc::ENOENT) => {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder.create(path)?;
        }
        Err(e) => return Err(e.into()),
    }
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_dir() || meta.file_type().is_symlink() || meta.uid() != Uid::effective().as_raw() {
        return Err(untrusted().into());
    }
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags((OFlag::O_NOFOLLOW | OFlag::O_DIRECTORY).bits())
        .open(path)?;
    let opened = dir.metadata()?;
    if opened.dev() != meta.dev() || opened.ino() != meta.ino() {
        return Err(untrusted().into());
    }
    dir.set_permissions(Permissions::from_mode(0o700))?;
    Ok(())
}

/// Read-only checks shared by preview and apply. Only a missing managed leaf may be created.
pub(crate) fn check_config_parent(path: &Path, managed: bool) -> Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound && managed => {
            let parent = path.parent().ok_or_else(untrusted)?;
            return check_config_parent(parent, false);
        }
        result => result?,
    };
    if !meta.is_dir()
        || meta.file_type().is_symlink()
        || meta.uid() != Uid::effective().as_raw()
        || meta.mode() & 0o022 != 0
    {
        return Err(untrusted().into());
    }
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags((OFlag::O_NOFOLLOW | OFlag::O_DIRECTORY).bits())
        .open(path)?;
    let opened = dir.metadata()?;
    if opened.dev() != meta.dev()
        || opened.ino() != meta.ino()
        || opened.uid() != Uid::effective().as_raw()
        || opened.mode() & 0o022 != 0
    {
        return Err(untrusted().into());
    }
    Ok(())
}

pub const MAX_STATE_FILE_BYTES: u64 = 16 * 1024 * 1024;

fn read_regular_bounded(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(untrusted());
    }
    if meta.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file exceeds size limit",
        ));
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags((OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK).bits())
        .open(path)?;
    let opened = file.metadata()?;
    if opened.dev() != meta.dev() || opened.ino() != meta.ino() || !opened.is_file() {
        return Err(untrusted());
    }
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file exceeds size limit",
        ));
    }
    Ok(bytes)
}
pub fn read_bounded_state_observation(path: &Path, limit: u64) -> Observation<Vec<u8>> {
    match read_regular_bounded(path, limit) {
        Ok(bytes) => Observation::Present(bytes),
        Err(e) if e.raw_os_error() == Some(nix::libc::ENOENT) => Observation::Absent,
        Err(e) => Observation::Unavailable(e),
    }
}
pub fn read_state_observation(path: &Path) -> Observation<Vec<u8>> {
    read_bounded_state_observation(path, MAX_STATE_FILE_BYTES)
}
pub fn sha256_file_observation(path: &Path) -> Observation<String> {
    match read_state_observation(path) {
        Observation::Present(bytes) => Observation::Present(sha256_hex(&bytes)),
        Observation::Absent => Observation::Absent,
        Observation::Unavailable(e) => Observation::Unavailable(e),
    }
}
pub fn acquire_lock_file(path: &Path) -> Result<Flock<File>> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags((OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK).bits())
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != Uid::effective().as_raw() || meta.nlink() != 1 {
        return Err(untrusted().into());
    }
    file.set_permissions(Permissions::from_mode(0o600))?;
    Flock::lock(file, FlockArg::LockExclusive).map_err(|(_, e)| io::Error::from_raw_os_error(e as i32).into())
}
pub fn atomic_write_file(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    if mode != 0o600 {
        return Err(CoreError::InvalidKnobValue.into());
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    temp.as_file()
        .set_permissions(Permissions::from_mode(mode))?;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    temp.persist(path).map_err(|e| ShellError::Io(e.error))?;
    File::open(parent)?.sync_all()?;
    Ok(())
}
