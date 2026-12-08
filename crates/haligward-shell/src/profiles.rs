//! Profile closure resolution, content-addressed storage and journaled publication.
#![forbid(unsafe_code)]
use crate::{
    ShellError,
    config_store::ConfigStore,
    gitops, homes,
    mcp_native::{self, McpBatch, McpBatchReport, McpPolicy, McpRow, McpServerSpec},
    providers::ProviderRunner,
};
use haligward_core::{self as core, CoreError, Harness, ObservationKind, Posture, PublicationPhase, SkillRuntimeMode};
use haligward_wire::{
    WireError,
    config::MachineConfig,
    context::{
        self, ContextLock, ContextManifest, ContextPackage, FileSelection, LockMember, Precedence,
        QuickValidateExit, SkillFile, SkillFilter, TransitiveSystemPolicy,
    },
    ident::{HarnessExt, ProfileId, RepoRelPath, SourceId},
    json_ccj::{self, sha256_hex, tree_hash},
    providers_wire::{HomePlanRequest, RuntimeCapabilities, RuntimeInterpreter, SkillMode, SkillRuntimeExecRequest, SkillRuntimeExecResponse},
    skill::{CommandDiag, CompiledDriver, ManifestSource, SkillCapabilities, SkillCommandKind, SkillInstallMode},
    skill::{SkillInterpreter, SkillRequirement, SkillRuntimeSpec},
    sshsig::{PublicKey, parse_public_key},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};

#[derive(Debug, thiserror::Error)]
pub enum ProfileError {
    #[error(transparent)]
    Wire(#[from] WireError),
    #[error("core refusal: {0:?}")]
    Core(CoreError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("confirmation_required")]
    ConfirmationRequired,
    #[error("{0}")]
    Invalid(&'static str),
    #[error("{0}")]
    Detail(String),
    /// A provider/runner refusal or a site-specific refusal detail, kept with its stable code.
    #[error(transparent)]
    Shell(Box<ShellError>),
}
/// A core refusal carrying the detail of the one site that refused it.
pub(crate) fn refusal(error: CoreError, detail: impl Into<String>) -> ProfileError {
    ProfileError::Shell(Box::new(ShellError::from(error).with_detail(detail)))
}
fn shell(error: ShellError) -> ProfileError {
    ProfileError::Shell(Box::new(error))
}
impl From<CoreError> for ProfileError {
    fn from(error: CoreError) -> Self {
        Self::Core(error)
    }
}
impl From<serde_json::Error> for ProfileError {
    fn from(error: serde_json::Error) -> Self {
        Self::Wire(WireError::from(error))
    }
}

// Descriptors are owned and closed here; all syscalls use nix's safe API.
// Reopening our own descriptor through /dev/fd avoids from_raw_fd/unsafe.
struct Descriptor(std::os::fd::RawFd);
impl Drop for Descriptor {
    fn drop(&mut self) {
        let _ = nix::unistd::close(self.0);
    }
}
impl Descriptor {
    fn file(&self, write: bool) -> Result<File, ProfileError> {
        Ok(OpenOptions::new()
            .read(true)
            .write(write)
            .open(format!("/dev/fd/{}", self.0))?)
    }
    fn sync(&self) -> Result<(), ProfileError> {
        nix::unistd::fsync(self.0)?;
        Ok(())
    }
}
impl From<nix::errno::Errno> for ProfileError {
    fn from(error: nix::errno::Errno) -> Self {
        Self::Io(std::io::Error::from_raw_os_error(error as i32))
    }
}
#[cfg(target_os = "macos")]
fn dir_open_flags() -> nix::fcntl::OFlag {
    // Open directories for search/traversal (O_SEARCH = O_EXEC | O_DIRECTORY) rather
    // than O_RDONLY so ancestor directories denied `file-read-data` by macOS Seatbelt
    // SBPL (e.g. shared seat roots) can still be safely traversed via openat/fstatat
    // without enabling `readdir` on forbidden ancestors.
    nix::fcntl::OFlag::from_bits_retain(nix::libc::O_SEARCH)
        | nix::fcntl::OFlag::O_DIRECTORY
        | nix::fcntl::OFlag::O_CLOEXEC
}
#[cfg(not(target_os = "macos"))]
fn dir_open_flags() -> nix::fcntl::OFlag {
    nix::fcntl::OFlag::O_RDONLY | nix::fcntl::OFlag::O_DIRECTORY | nix::fcntl::OFlag::O_CLOEXEC
}
fn directory(path: &Path, create: bool) -> Result<Descriptor, ProfileError> {
    use nix::{
        fcntl::{OFlag, open, openat},
        sys::stat::{Mode, fstat, fstatat, mkdirat},
        unistd::Uid,
    };
    let absolute = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut dir = Descriptor(open(Path::new("/"), dir_open_flags(), Mode::empty())?);
    let mut owned = false;
    for component in absolute.components() {
        let part = match component {
            std::path::Component::RootDir | std::path::Component::CurDir => continue,
            std::path::Component::Normal(part) => Path::new(part),
            _ => return Err(CoreError::PathEscapeRefused.into()),
        };
        let mut flags = dir_open_flags() | OFlag::O_NOFOLLOW;
        let entry = fstatat(Some(dir.0), part, nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW);
        match entry {
            // System-owned aliases such as /var and /tmp are trusted only above
            // the first operator-owned directory, never within a managed root.
            Ok(meta)
                if !owned
                    && meta.st_uid == 0
                    && meta.st_mode & nix::libc::S_IFMT == nix::libc::S_IFLNK =>
            {
                flags.remove(OFlag::O_NOFOLLOW);
            }
            Ok(meta) if meta.st_mode & nix::libc::S_IFMT == nix::libc::S_IFLNK => {
                return Err(CoreError::PathEscapeRefused.into());
            }
            Err(nix::errno::Errno::ENOENT) if create => {
                match mkdirat(Some(dir.0), part, Mode::from_bits_truncate(0o700)) {
                    Ok(()) => dir.sync()?,
                    Err(nix::errno::Errno::EEXIST) => {}
                    Err(e) => return Err(e.into()),
                }
            }
            Err(e) => return Err(e.into()),
            _ => {}
        }
        let next = Descriptor(match openat(Some(dir.0), part, flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(nix::errno::Errno::ELOOP) => return Err(CoreError::PathEscapeRefused.into()),
            Err(nix::errno::Errno::ENOTDIR)
                if fstatat(Some(dir.0), part, nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW)
                    .is_ok_and(|m| m.st_mode & nix::libc::S_IFMT == nix::libc::S_IFLNK) =>
            {
                return Err(CoreError::PathEscapeRefused.into());
            }
            Err(e) => return Err(e.into()),
        });
        let meta = fstat(next.0)?;
        if owned && meta.st_uid != Uid::effective().as_raw() {
            return Err(CoreError::PathEscapeRefused.into());
        }
        owned |= meta.st_uid == Uid::effective().as_raw();
        dir = next;
    }
    Ok(dir)
}
pub(crate) fn private_dir(path: &Path) -> Result<(), ProfileError> {
    let dir = directory(path, true)?;
    if nix::sys::stat::fstat(dir.0)?.st_uid != nix::unistd::Uid::effective().as_raw() {
        return Err(CoreError::PathEscapeRefused.into());
    }
    nix::sys::stat::fchmod(dir.0, nix::sys::stat::Mode::from_bits_truncate(0o700))?;
    Ok(())
}
pub(crate) fn sync_dir(path: &Path) -> Result<(), ProfileError> {
    directory(path, false)?.sync()
}
pub(crate) fn reject_symlinks(path: &Path) -> Result<(), ProfileError> {
    let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Ok(());
    };
    let dir = match directory(parent, false) {
        Ok(dir) => dir,
        Err(ProfileError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let name = path.file_name().ok_or(ProfileError::Invalid("file name"))?;
    match nix::sys::stat::fstatat(
        Some(dir.0),
        Path::new(name),
        nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW,
    ) {
        Ok(meta)
            if meta.st_mode & nix::libc::S_IFMT == nix::libc::S_IFLNK
                || meta.st_uid != nix::unistd::Uid::effective().as_raw() =>
        {
            Err(CoreError::PathEscapeRefused.into())
        }
        Ok(_) | Err(nix::errno::Errno::ENOENT) => Ok(()),
        Err(e) => Err(e.into()),
    }
}
pub(crate) fn open_regular(path: &Path, create: bool) -> Result<File, ProfileError> {
    use nix::{
        fcntl::{OFlag, openat},
        sys::stat::{Mode, fstat},
    };
    let parent = path.parent().ok_or(ProfileError::Invalid("file parent"))?;
    let dir = directory(parent, create)?;
    let name = Path::new(path.file_name().ok_or(ProfileError::Invalid("file name"))?);
    let flags = if create {
        OFlag::O_RDWR | OFlag::O_CREAT
    } else {
        OFlag::O_RDONLY
    };
    let mut attempts = 0u8;
    let raw = loop {
        match openat(
            Some(dir.0),
            name,
            flags | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK,
            Mode::from_bits_truncate(0o600),
        ) {
            // Darwin/APFS can return spurious ENOENT when two threads race O_CREAT|O_NOFOLLOW.
            Err(nix::errno::Errno::ENOENT) if create && attempts < 4 => {
                attempts += 1;
                std::thread::yield_now();
            }
            other => break other?,
        }
    };
    let fd = Descriptor(raw);
    let meta = fstat(fd.0)?;
    if meta.st_mode & nix::libc::S_IFMT != nix::libc::S_IFREG
        || meta.st_uid != nix::unistd::Uid::effective().as_raw()
        || meta.st_nlink != 1
    {
        return Err(CoreError::PathEscapeRefused.into());
    }
    fd.file(create)
}
pub(crate) fn read_file(path: &Path) -> Result<Vec<u8>, ProfileError> {
    let mut bytes = Vec::new();
    open_regular(path, false)?
        .take(64 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 64 * 1024 * 1024 {
        return Err(ProfileError::Invalid("file budget"));
    }
    Ok(bytes)
}
pub(crate) fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), ProfileError> {
    use nix::{
        fcntl::{OFlag, openat, renameat},
        sys::stat::Mode,
        unistd::{UnlinkatFlags, unlinkat},
    };
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let parent = path.parent().ok_or(ProfileError::Invalid("file parent"))?;
    let dir = directory(parent, true)?;
    let name = Path::new(path.file_name().ok_or(ProfileError::Invalid("file name"))?);
    reject_symlinks(path)?;
    let temporary = format!(
        ".write-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    );
    let fd = Descriptor(openat(
        Some(dir.0),
        temporary.as_str(),
        OFlag::O_RDWR | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW,
        Mode::from_bits_truncate(0o600),
    )?);
    let result = (|| {
        fd.file(true)?.write_all(bytes)?;
        fd.sync()?;
        renameat(Some(dir.0), temporary.as_str(), Some(dir.0), name)?;
        dir.sync()
    })();
    if result.is_err() {
        let _ = unlinkat(Some(dir.0), temporary.as_str(), UnlinkatFlags::NoRemoveDir);
    }
    result
}
pub(crate) fn durable_rename(source: &Path, target: &Path) -> Result<(), ProfileError> {
    reject_symlinks(source)?;
    reject_symlinks(target)?;
    rename_at(source, target)
}
/// A credential passthrough link moves as itself: `renameat` never follows the final component
/// and [`directory`] refuses links in every parent.
fn rename_entry(source: &Path, target: &Path, link: bool) -> Result<(), ProfileError> {
    if link { rename_at(source, target) } else { durable_rename(source, target) }
}
/// Presence without following a final link (a dangling passthrough link is present).
fn present(path: &Path, link: bool) -> Result<bool, ProfileError> {
    if link {
        return Ok(fs::symlink_metadata(path).is_ok());
    }
    Ok(path.try_exists()?)
}
fn rename_at(source: &Path, target: &Path) -> Result<(), ProfileError> {
    let from = directory(
        source
            .parent()
            .ok_or(ProfileError::Invalid("rename parent"))?,
        false,
    )?;
    let to = directory(
        target
            .parent()
            .ok_or(ProfileError::Invalid("rename parent"))?,
        true,
    )?;
    nix::fcntl::renameat(
        Some(from.0),
        Path::new(
            source
                .file_name()
                .ok_or(ProfileError::Invalid("rename name"))?,
        ),
        Some(to.0),
        Path::new(
            target
                .file_name()
                .ok_or(ProfileError::Invalid("rename name"))?,
        ),
    )?;
    from.sync()?;
    to.sync()
}
#[derive(Debug, Clone)]
pub struct InstallRequest {
    pub name: String,
    pub source: String,
    /// Local repositories require the configured signing authority for this identity.
    pub source_id: String,
    /// `refs/tags/*`, `refs/heads/*`, a full object id, or `range:<semver>`/`range:latest`
    /// (`gitops::RANGE_PREFIX`), re-resolved on every sync. Ignored by an unsigned permissive
    /// local path install, which pins `state_sha256` instead.
    pub ref_spec: String,
    pub directory: String,
    pub config: MachineConfig,
    pub enabled_mask: u32,
}
#[derive(Debug, Clone)]
pub struct InstallReport {
    pub name: String,
    pub lock: ContextLock,
    pub lock_sha256: String,
    pub emitted_order: Vec<String>,
    /// Declared skill commands, reported and never installed (`HW-SKILL-002`).
    pub skill_commands: Vec<CommandDiag>,
    /// `context_system_module_dropped` diagnostics under `transitive_system_modules: drop`.
    pub warnings: Vec<String>,
    /// Built-in native MCP rows of the admitted stdio `requires.mcp` servers (`HW-PARITY-005`).
    pub mcp: Vec<McpRow>,
}
/// `profile mcp` actions over an installed profile's locked `mcp` members.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpAction {
    Status,
    Install,
    Repair,
}
/// `haligward skill exec` inputs. None of them carries authority (`HW-CORE-011`): the script,
/// its digest, interpreter and capabilities all come from the installed lock's pinned commit.
#[derive(Debug, Clone, Default)]
pub struct SkillExecInput {
    pub profile: String,
    pub skill: String,
    pub command: String,
    pub project_root: String,
    pub cwd: String,
    pub timeout_seconds: u32,
    pub max_output_bytes: u32,
    pub env: BTreeMap<String, String>,
    pub args: Vec<String>,
}
#[derive(Debug, Clone)]
pub struct SavedInstallInputs {
    pub source: String,
    pub source_id: String,
    pub ref_spec: String,
    pub directory: String,
}
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyRequirement {
    #[serde(default)]
    range: String,
    #[serde(default)]
    tag: String,
    #[serde(default)]
    revision: String,
}
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyProfileSource {
    kind: String,
    #[serde(default)]
    git: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    directory: String,
    #[serde(default)]
    requirement: LegacyRequirement,
    #[serde(default)]
    #[allow(dead_code)]
    imported_from_native: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Metadata {
    name: String,
    source: String,
    source_id: String,
    ref_spec: String,
    directory: String,
    enabled_mask: u32,
    lock_sha256: String,
    stores: BTreeMap<String, String>,
}
#[derive(Debug, Clone)]
pub struct ProfileStatus {
    pub name: String,
    pub lock_sha256: String,
    pub homes: homes::HomeMaterializeReport,
}
#[derive(Debug, Clone)]
pub struct ProfileManager {
    pub home: PathBuf,
    /// Source of the opt-in `providers.skill_runtime` decision; without one every skill is inert.
    pub store: Option<ConfigStore>,
    /// Operator home holding the native harness directories (credential passthrough and seed
    /// sources); defaults to the parent of `home`, so a temporary manager never reads `$HOME`.
    pub native_home: Option<PathBuf>,
}
struct Member {
    lock: LockMember,
    files: BTreeMap<String, Vec<u8>>,
    manifest: Value,
}
struct Closure<'a> {
    request: &'a InstallRequest,
    store: Option<&'a ConfigStore>,
    source: SourceId,
    commit: String,
    members: BTreeMap<String, Member>,
    active: BTreeSet<String>,
    edges: u32,
    weights: Value,
    /// Explicit `requires.contexts.<name>.weight` per member key, with its requirer; the raw value
    /// is range-checked by `weigh`.
    edge_weights: BTreeMap<String, Vec<(String, Value)>>,
    diags: Vec<CommandDiag>,
}
fn value_string<'a>(v: &'a Value, key: &str, context: &str) -> Result<&'a str, ProfileError> {
    v.get(key).and_then(Value::as_str).ok_or_else(|| {
        ProfileError::Detail(format!(
            "missing required string field '{key}' in {context}"
        ))
    })
}
fn selection(value: &Value) -> Result<FileSelection, ProfileError> {
    let filter = value.get("files").cloned().unwrap_or_else(|| {
        json!({
            "include": value.get("include").cloned().unwrap_or(json!([])),
            "exclude": value.get("exclude").cloned().unwrap_or(json!([]))
        })
    });
    Ok(json_ccj::decode(&json_ccj::canonical(&filter)?)?)
}
fn config_posture(config: &MachineConfig) -> Result<Posture, ProfileError> {
    posture_value(config.raw(), config.0.schema_version())
}
fn posture_value(raw: &Value, schema: u16) -> Result<Posture, ProfileError> {
    match raw.get("security_posture") {
        Some(Value::String(value)) if value == "hardened" => Ok(Posture::Hardened),
        Some(Value::String(value)) if value == "permissive" => Ok(Posture::Permissive),
        None if schema < 2 => Ok(Posture::Permissive),
        None => Ok(Posture::Hardened),
        _ => Err(ProfileError::Invalid("unknown effective security posture")),
    }
}
/// Merge an already authenticated system policy. Filesystem callers must establish
/// its ownership before calling this pure helper.
pub fn merge_profile_config(
    user: &MachineConfig,
    system: Option<&haligward_wire::config::SystemConfig>,
) -> Result<MachineConfig, ProfileError> {
    let floor = system
        .map(|s| posture_value(s.raw(), s.0.schema_version()))
        .transpose()?
        .unwrap_or(Posture::Permissive);
    let locked = system
        .and_then(|s| s.raw().get("locked"))
        .and_then(Value::as_array);
    let posture = core::policy::effective_posture(
        config_posture(user)?,
        user.0.schema_version(),
        system.is_some(),
        floor,
        locked.is_some_and(|keys| keys.iter().any(|k| k.as_str() == Some("security_posture"))),
    );
    fn merge(base: &mut Value, overlay: &Value) {
        if let (Some(base), Some(overlay)) = (base.as_object_mut(), overlay.as_object()) {
            for (key, value) in overlay {
                if let Some(previous) = base.get_mut(key) {
                    merge(previous, value);
                } else {
                    base.insert(key.clone(), value.clone());
                }
            }
        } else {
            *base = overlay.clone();
        }
    }
    let mut raw = system.map(|s| s.raw().clone()).unwrap_or(json!({}));
    if let Some(object) = raw.as_object_mut() {
        object.remove("locked");
    }
    merge(&mut raw, user.raw());
    // A system lock applies after the user overlay, including nested authority.
    for key in locked.into_iter().flatten() {
        let key = key.as_str().ok_or(ProfileError::Invalid("system lock"))?;
        let segments: Vec<_> = key.split('.').collect();
        let pointer = segments
            .iter()
            .map(|s| format!("/{}", s.replace('~', "~0").replace('/', "~1")))
            .collect::<String>();
        let value = system.and_then(|s| s.raw().pointer(&pointer)).cloned();
        let mut target = &mut raw;
        let (leaf, parents) = segments
            .split_last()
            .ok_or(ProfileError::Invalid("system lock"))?;
        for segment in parents {
            if !target.is_object() {
                *target = json!({});
            }
            target = target
                .as_object_mut()
                .ok_or(ProfileError::Invalid("system lock parent"))?
                .entry((*segment).to_owned())
                .or_insert(json!({}));
        }
        let object = target
            .as_object_mut()
            .ok_or(ProfileError::Invalid("system lock object"))?;
        if let Some(value) = value {
            object.insert((*leaf).into(), value);
        } else {
            object.remove(*leaf);
        }
    }
    let object = raw
        .as_object_mut()
        .ok_or(ProfileError::Invalid("effective config"))?;
    object.insert(
        "schema_version".into(),
        json!(
            user.0
                .schema_version()
                .max(system.map(|s| s.0.schema_version()).unwrap_or(1))
        ),
    );
    object.insert(
        "security_posture".into(),
        json!(match posture {
            Posture::Hardened => "hardened",
            Posture::Permissive => "permissive",
        }),
    );
    Ok(MachineConfig::parse(&json_ccj::canonical(&raw)?)?)
}
fn effective_profile_config(user: &MachineConfig) -> Result<MachineConfig, ProfileError> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let path = Path::new(crate::config_store::SYSTEM_CONFIG_PATH);
    let system = match OpenOptions::new()
        .read(true)
        .custom_flags((nix::fcntl::OFlag::O_NOFOLLOW | nix::fcntl::OFlag::O_NONBLOCK).bits())
        .open(path)
    {
        Ok(file) => {
            let meta = file.metadata()?;
            core::policy::system_policy_gate(
                core::ObservationKind::Present,
                meta.is_file() && meta.uid() == 0,
                meta.mode() & 0o022 != 0,
            )?;
            let mut bytes = Vec::new();
            file.take(64 * 1024 * 1024 + 1).read_to_end(&mut bytes)?;
            if bytes.len() > 64 * 1024 * 1024 {
                return Err(ProfileError::Invalid("system policy budget"));
            }
            Some(haligward_wire::config::SystemConfig::parse(&bytes)?)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => return Err(CoreError::PolicyPathUntrusted.into()),
    };
    let effective = merge_profile_config(user, system.as_ref())?;
    core::policy::evaluate_system_path_override(
        config_posture(&effective)?,
        [
            "HALIGWARD_SYSTEM_CONFIG",
            "ARCHON_SYSTEM_CONFIG",
            "CURATOR_SYSTEM_CONFIG",
        ]
        .iter()
        .any(|name| std::env::var_os(name).is_some()),
    )?;
    Ok(effective)
}
fn trust(
    config: &MachineConfig,
    source: &SourceId,
) -> Result<(Posture, bool, bool, Vec<PublicKey>), ProfileError> {
    let raw = config.raw();
    let posture = config_posture(config)?;
    // `HW-PARITY-006` (`P1-4`): an empty or absent allowlist admits every source only when permissive.
    let allowed = match raw.get("allowed_sources").and_then(Value::as_array) {
        Some(items) if !items.is_empty() => items
            .iter()
            .filter_map(Value::as_str)
            .any(|prefix| source.matches_prefix(prefix)),
        _ => matches!(posture, Posture::Permissive),
    };
    let env = raw.get("environments").unwrap_or(&Value::Null);
    let explicit = env.get("require_source_signers").and_then(Value::as_bool);
    let required =
        core::evaluate_require_signers(posture, explicit.is_some(), explicit.unwrap_or(false))?;
    let mut keys = Vec::new();
    if let Some(signers) = env
        .get("source_signers")
        .and_then(|v| v.get(source.as_str()))
        .and_then(Value::as_array)
    {
        if signers.is_empty() {
            return Err(CoreError::SourceSignersMissing.into());
        }
        for signer in signers {
            if signer.get("type").and_then(Value::as_str) != Some("ssh") {
                return Err(CoreError::SignerAlgUnsupported.into());
            }
            keys.push(parse_public_key(value_string(
                signer,
                "key",
                "environments.source_signers",
            )?)?);
        }
    }
    // Admission before network I/O, with cryptographic evidence still to follow.
    if !allowed {
        return Err(CoreError::SourceNotAllowed.into());
    }
    if required && keys.is_empty() {
        return Err(CoreError::SourceSignersMissing.into());
    }
    Ok((posture, allowed, required, keys))
}
fn open_source(
    home: &Path,
    raw: &str,
    source: &SourceId,
    reference: &str,
    config: &MachineConfig,
) -> Result<(PathBuf, String), ProfileError> {
    let (posture, allowed, required, signers) = trust(config, source)?;
    let local = gitops::is_local_source(raw);
    if local && signers.is_empty() {
        return Err(CoreError::SourceSignersMissing.into());
    }
    let repo = gitops::fetch_or_open_repo(&gitops::repo_cache_dir(home, source), raw, source)?;
    gitops::verify_cached_origin(&repo, source)?;
    let resolved = gitops::resolve_reference(&repo, reference)?;
    gitops::verify_git_object_trust(
        &repo,
        &resolved,
        posture,
        allowed,
        required || local,
        &signers,
    )?;
    Ok((repo, resolved.commit))
}
/// `HW-PARITY-006` (`P1-3`/`P1-4`): an unsigned `state_sha256` path package is admitted only after
/// full source admission, under `permissive`, with no signer required or configured for its
/// identity. A refused admission (`source_not_allowed`, `source_signers_missing`) propagates; with
/// signers the signed local Git route applies instead.
fn path_admitted(config: &MachineConfig, source: &SourceId) -> Result<bool, ProfileError> {
    let (posture, allowed, required, signers) = trust(config, source)?;
    Ok(matches!(posture, Posture::Permissive) && allowed && !required && signers.is_empty())
}
/// The working tree of an unsigned path package. `.git` is never content; links, special files,
/// depth and size overflow refuse like any managed surface.
fn path_tree(root: &Path) -> Result<BTreeMap<String, Vec<u8>>, ProfileError> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>, total: &mut usize, depth: u32) -> Result<(), ProfileError> {
        if depth > 64 {
            return Err(CoreError::PathDepthExceeded.into());
        }
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let (path, kind) = (entry.path(), entry.file_type()?);
            if entry.file_name() == ".git" {
                continue;
            } else if kind.is_dir() {
                walk(root, &path, out, total, depth + 1)?;
            } else if kind.is_file() {
                let relative = path.strip_prefix(root).map_err(|_| ProfileError::Invalid("path package"))?;
                let relative = relative.to_str().ok_or(ProfileError::Invalid("path package UTF-8"))?;
                RepoRelPath::parse(relative)?;
                let bytes = read_file(&path)?;
                *total = total.saturating_add(bytes.len());
                if out.len() >= 16384 || *total > 64 * 1024 * 1024 {
                    return Err(CoreError::ClosureBudgetExceeded.into());
                }
                out.insert(relative.to_owned(), bytes);
            } else {
                return Err(CoreError::PathEscapeRefused.into());
            }
        }
        Ok(())
    }
    let mut files = BTreeMap::new();
    walk(root, root, &mut files, &mut 0, 0)?;
    Ok(files)
}
/// One requirement selector: exact `revision`, `refs/tags/*` `tag`, or a SemVer `range`.
fn declared_reference(declaration: &Value) -> Result<Option<String>, ProfileError> {
    let text = |key| declaration.get(key).map(|v| v.as_str().ok_or(ProfileError::Invalid("ref")));
    match (text("revision"), text("tag"), text("range")) {
        (Some(revision), None, None) => Ok(Some(revision?.to_owned())),
        (None, Some(tag), None) if tag.as_ref().is_ok_and(|t| t.starts_with("refs/tags/")) => Ok(Some(tag?.to_owned())),
        (None, Some(_), None) => Err(ProfileError::Invalid("tag requires refs/tags/")),
        (None, None, Some(range)) => Ok(Some(format!("{}{}", gitops::RANGE_PREFIX, range?))),
        (None, None, None) => Ok(None),
        _ => Err(ProfileError::Invalid("ambiguous revision and tag")),
    }
}
/// One class character (Go `getEsc`): `\c`, or any character except an unescaped `-` or `]`.
fn class_char(p: &[char]) -> Option<(char, &[char])> {
    match p.split_first()? {
        ('\\', rest) => rest.split_first().map(|(c, rest)| (*c, rest)),
        ('-' | ']', _) => None,
        (c, rest) => Some((*c, rest)),
    }
}
/// A non-empty `[...]` body after `[`: whether `c` is in it and the pattern after `]`. Only `^`
/// negates (matching Go `filepath.Match`, where `!` is literal); `lo-hi` is an inclusive range.
fn glob_class(p: &[char], c: char) -> Option<(bool, &[char])> {
    let (negated, mut p) = match p.split_first() {
        Some(('^', rest)) => (true, rest),
        _ => (false, p),
    };
    let (mut hit, mut first) = (false, true);
    loop {
        if let Some((']', rest)) = p.split_first()
            && !first
        {
            return Some((hit != negated, rest));
        }
        let (lo, rest) = class_char(p)?;
        let (hi, rest) = match rest.split_first() {
            Some(('-', rest)) => class_char(rest)?,
            _ => (lo, rest),
        };
        (hit, first, p) = (hit || (lo..=hi).contains(&c), false, rest);
    }
}
/// Go `filepath.Match` grammar for `source:` revocations: `*` spans no `/`, `?` is one non-`/`
/// character, `[...]` a character class and `\c` the literal `c`. The pattern is pre-validated.
fn glob(p: &[char], t: &[char]) -> bool {
    match (p.split_first(), t.split_first()) {
        (None, _) => t.is_empty(),
        (Some(('*', rest)), next) => glob(rest, t) || next.is_some_and(|(c, tail)| *c != '/' && glob(p, tail)),
        (Some(('?', rest)), Some((c, tail))) => *c != '/' && glob(rest, tail),
        (Some(('[', rest)), Some((c, tail))) => glob_class(rest, *c).is_some_and(|(hit, rest)| hit && glob(rest, tail)),
        (Some(('\\', rest)), Some((c, tail))) => rest.split_first().is_some_and(|(e, rest)| e == c && glob(rest, tail)),
        (Some((e, rest)), Some((c, tail))) => e == c && glob(rest, tail),
        (Some(_), None) => false,
    }
}
/// Go `ErrBadPattern` cases: an unterminated or empty class, a bare `-`/`]` inside a class, or a
/// trailing `\`.
fn glob_valid(p: &[char]) -> bool {
    match p.split_first() {
        None => true,
        Some(('[', rest)) => glob_class(rest, '\0').is_some_and(|(_, rest)| glob_valid(rest)),
        Some(('\\', rest)) => rest.split_first().is_some_and(|(_, rest)| glob_valid(rest)),
        Some((_, rest)) => glob_valid(rest),
    }
}
/// `HW-PARITY-004` (`P0-4`): `audit.revocations` refuses a member when an entry names its content
/// hash (`sha256:<hex>` or bare hex, any listed tree hash), its commit, or `source:<glob>` over any
/// of its identities: the canonical source, a raw clone URL, and for a path package its local id,
/// path and state hash (Go `RevocationFor`). A malformed glob refuses instead of matching nothing.
/// Object entries carry `sha256`/`digest`/`commit`/`source`, optionally narrowed by `name`.
fn check_revoked(config: &MachineConfig, kind: &str, name: &str, sources: &[&str], commit: &str, hashes: &[String]) -> Result<(), ProfileError> {
    let entries = config.raw().pointer("/audit/revocations").and_then(Value::as_array);
    let patterns = entries.into_iter().flatten().filter_map(|e| match e {
        Value::String(entry) => entry.trim().strip_prefix("source:"),
        _ => e.get("source").and_then(Value::as_str),
    });
    for pattern in patterns {
        if !glob_valid(&pattern.trim().chars().collect::<Vec<_>>()) {
            return Err(refusal(CoreError::InvalidKnobValue, "audit.revocations holds a malformed source: glob"));
        }
    }
    let hit = |entry: &str| match entry.trim().strip_prefix("source:") {
        Some(pattern) => {
            let pattern: Vec<char> = pattern.trim().chars().collect();
            sources.iter().filter(|s| !s.is_empty()).any(|s| glob(&pattern, &s.chars().collect::<Vec<_>>()))
        }
        None => {
            let wanted = entry.trim().trim_start_matches("sha256:").to_ascii_lowercase();
            !wanted.is_empty()
                && (hashes.iter().any(|h| h.trim_start_matches("sha256:") == wanted) || wanted == commit)
        }
    };
    for entry in entries.into_iter().flatten() {
        let revoked = match entry {
            Value::String(entry) => hit(entry),
            Value::Object(fields) => {
                let field = |key| fields.get(key).and_then(Value::as_str);
                field("name").is_none_or(|n| n == name)
                    && (["sha256", "digest", "commit"].into_iter().filter_map(field).any(&hit)
                        || field("source").is_some_and(|p| hit(&format!("source:{p}"))))
            }
            _ => false,
        };
        if revoked {
            let detail = format!("{kind} package '{name}' is revoked by audit.revocations");
            return Err(shell(ShellError::from(WireError::PackageRevoked).with_detail(detail)));
        }
    }
    Ok(())
}
type CommitKey = (PathBuf, String, Option<String>, u8, bool, bool, Vec<Vec<u8>>);
type TreeKey = (PathBuf, String, String);
/// In-memory per-invocation cache for `validate_installed_policy_cached` (never persisted).
#[derive(Default, Debug)]
pub struct PolicyVerifyCache {
    verified_commits: BTreeMap<CommitKey, bool>,
    skill_tree_hashes: BTreeMap<TreeKey, Option<String>>,
}
fn has_non_source_revocations(config: &MachineConfig) -> bool {
    config.raw().pointer("/audit/revocations").and_then(Value::as_array).into_iter().flatten().any(|entry| match entry {
        Value::String(s) => !s.trim().is_empty() && !s.trim().starts_with("source:"),
        Value::Object(f) => ["sha256", "digest", "commit"].into_iter().filter_map(|k| f.get(k).and_then(Value::as_str)).any(|s| !s.trim().is_empty()),
        _ => false,
    })
}
/// `audit.revocations` over one installed member: its source identities (canonical, the raw clone
/// URLs in `raws`, and for a path member the local id and state hash), its commit, its stored
/// content digest (a skill's selected files) and `extra` hashes.
fn check_member_revoked(
    config: &MachineConfig,
    member: &LockMember,
    metadata: Option<&Metadata>,
    raws: &BTreeMap<String, BTreeSet<String>>,
    extra: &[String],
) -> Result<(), ProfileError> {
    let path = member.commit.is_empty();
    let id = if path { metadata.map_or("", |m| m.source_id.as_str()) } else { member.source.as_str() };
    let state = format!("sha256:{}", member.state_sha256);
    let mut sources = vec![id];
    sources.extend(raws.get(id).into_iter().flatten().map(String::as_str));
    let mut hashes = extra.to_vec();
    hashes.extend(metadata.and_then(|m| m.stores.get(&format!("{}:{}", member.kind, member.name))).map(|key| format!("sha256:{key}")));
    if path {
        sources.extend([member.state_sha256.as_str(), state.as_str()]);
        hashes.push(state.clone());
    }
    check_revoked(config, &member.kind, &member.name, &sources, &member.commit, &hashes)
}
/// A core refusal re-issued with the detail of the installed member it concerns.
fn member_refusal(error: ProfileError, detail: &str) -> ProfileError {
    match error {
        ProfileError::Core(error) => refusal(error, detail),
        other => other,
    }
}
/// A pinned skill subtree, Git executable bits kept as provenance only.
fn skill_tree(repo: &Path, commit: &str, directory: &str) -> Result<BTreeMap<String, SkillFile>, ProfileError> {
    let tree = gitops::tree_files(repo, commit, directory)?.into_iter();
    Ok(tree.map(|(p, (bytes, executable))| (p.to_string(), SkillFile { bytes, executable, symlink: false })).collect())
}
/// `HW-SKILL-001/004`: the one declaration of a skill tree, shared by install, exec and `skill
/// check`. A named skill's manifest `name` must match first; then every declaration file present
/// must parse; `agent-skill.json` beside `csk-skill.json` is ambiguous; and a co-present
/// `agents/runtime.json` declares nothing, but its scripts stay withheld.
pub fn skill_declaration(
    files: &BTreeMap<String, SkillFile>,
    name: Option<&str>,
) -> Result<(Value, SkillRuntimeSpec), ProfileError> {
    let sources = [ManifestSource::AgentSkill, ManifestSource::LegacyCsk, ManifestSource::RuntimeJson];
    let present = sources.into_iter().filter_map(|s| files.get(s.id()).map(|f| (s, f)));
    let raws = present.map(|(s, f)| Ok((s, json_ccj::parse(&f.bytes)?))).collect::<Result<Vec<_>, ProfileError>>()?;
    let absent = name.map_or_else(|| json!({"schema_version": 1}), |n| json!({"schema_version": 1, "name": n}));
    let (source, raw) = raws.first().map_or((ManifestSource::Absent, &absent), |(s, r)| (*s, r));
    if let (Some(name), Some(declared)) = (name, raw.get("name")) {
        let detail = || ProfileError::Detail(format!("field 'name' must be a string in skill '{name}' manifest"));
        if declared.as_str().ok_or_else(detail)? != name {
            return Err(ProfileError::Invalid("skill name mismatch"));
        }
    }
    let mut spec = SkillRuntimeSpec::from_value(source, raw)?;
    let extra = raws.iter().skip(1).map(|(s, r)| SkillRuntimeSpec::from_value(*s, r)).collect::<Result<Vec<_>, _>>()?;
    if [ManifestSource::AgentSkill, ManifestSource::LegacyCsk].iter().all(|s| files.contains_key(s.id())) {
        return Err(ProfileError::Invalid("agent-skill.json and csk-skill.json both declare the skill"));
    }
    spec.bind(files)?;
    spec.withheld.extend(extra.into_iter().flat_map(|e| e.withheld));
    spec.withheld.sort();
    spec.withheld.dedup();
    Ok((raw.clone(), spec))
}
const OPT_IN: &str = "skill requests runtime commands without an enabled providers.skill_runtime provider (SPEC-023)";
/// `HW-SKILL-002`: a runtime consumer needs a live handshake with the opt-in provider (absent
/// store, entry or `enabled: false` stays inert), and every requested command the advertised
/// support bit of its mode; `System` commands stay inert.
fn admit_runtime(store: Option<&ConfigStore>, spec: &SkillRuntimeSpec, req: &SkillRequirement) -> Result<(), ProfileError> {
    let caps = match store.map(|s| ProviderRunner::new(s.clone()).skill_runtime_capabilities(None)) {
        Some(Ok(caps)) => caps,
        Some(Err(e)) if !matches!(e.core_error(), CoreError::UnsupportedExecutableSkill | CoreError::ProviderDisabled) => {
            return Err(shell(e));
        }
        _ => {
            let absent = core::evaluate_skill_admission(SkillRuntimeMode::ScriptV1, ObservationKind::Absent, 0, true);
            return absent.map_err(|e| refusal(e, OPT_IN));
        }
    };
    let advertised = caps.advertised_mask()?;
    for command in spec.commands.iter().filter(|c| req.commands.is_empty() || req.commands.contains(&c.name)) {
        let mode = match &command.kind {
            SkillCommandKind::Script { .. } => SkillRuntimeMode::ScriptV1,
            SkillCommandKind::Compiled { driver: CompiledDriver::CargoV1 } => SkillRuntimeMode::BuildCargoV1,
            SkillCommandKind::Compiled { .. } => SkillRuntimeMode::BuildGoV1,
            SkillCommandKind::System { .. } => SkillRuntimeMode::Inert,
        };
        core::evaluate_skill_admission(mode, ObservationKind::Present, advertised, true).map_err(|e| {
            refusal(e, format!("command '{}' needs a mode providers.skill_runtime does not advertise", command.name))
        })?;
    }
    Ok(())
}
struct Pin<'a> {
    directory: &'a str,
    source: &'a SourceId,
    commit: &'a str,
    repo: &'a Path,
    /// The clone URL or path as written, a revocation identity beside the canonical source.
    raw: &'a str,
}
impl Closure<'_> {
    fn visit(
        &mut self,
        home: &Path,
        expected_name: Option<&str>,
        pin: Pin<'_>,
        consumer: Option<&str>,
    ) -> Result<String, ProfileError> {
        if let Some(name) = self.admit_context(expected_name, &pin, consumer)? {
            return Ok(name);
        }
        // Everything not needed across the recursion lives in helper frames (closure depth 256).
        let member = self.read_context(expected_name, &pin, consumer)?;
        let name = member.lock.name.clone();
        let key = format!("context:{name}");
        if self.active.contains(&key) {
            core::check_cycle_detected(0, 1)?;
        }
        self.active.insert(key.clone());
        if consumer.is_none() {
            self.weights = member.manifest.get("weights").cloned().unwrap_or(json!({}));
        }
        if let Some(requires) = member.manifest.get("requires").and_then(Value::as_object) {
            for (family, declarations) in requires {
                for (child, declaration) in declarations
                    .as_object()
                    .ok_or(ProfileError::Invalid("requires"))?
                {
                    let (source, commit, repo, raw) = self.resolve_child(home, &name, &pin, child, declaration)?;
                    let directory = declaration.get("directory").and_then(Value::as_str).unwrap_or("");
                    let child_pin = Pin { directory, source: &source, commit: &commit, repo: &repo, raw: &raw };
                    match family.as_str() {
                        "contexts" => {
                            if let Some(weight) = declaration.get("weight") {
                                let entry = self.edge_weights.entry(format!("context:{child}"));
                                entry.or_default().push((name.clone(), weight.clone()));
                            }
                            self.visit(home, Some(child), child_pin, Some(&name))?;
                        }
                        "skills" => self.skill(child, child_pin, &name, declaration)?,
                        _ => self.mcp(child, child_pin, &name)?,
                    }
                }
            }
        }
        self.active.remove(&key);
        self.members.insert(key, member);
        Ok(name)
    }
    /// Budget, cycle and same-pin admission; `Some` when the named member is already resolved.
    fn admit_context(&mut self, expected_name: Option<&str>, pin: &Pin<'_>, consumer: Option<&str>) -> Result<Option<String>, ProfileError> {
        let (source, commit) = (pin.source, pin.commit);
        if let Some(expected) = expected_name {
            ProfileId::parse(expected)?;
            if self.active.contains(&format!("context:{expected}")) {
                core::check_cycle_detected(0, 1)?;
            }
            self.edges += u32::from(consumer.is_some());
        }
        core::admit_member_pin(
            source == &self.source,
            0,
            0,
            u64::from(source != &self.source),
            u64::from(commit != self.commit),
            (self.members.len() + self.active.len() + 1) as u32,
            self.edges,
        )?;
        let Some(member) = expected_name.and_then(|e| self.members.get_mut(&format!("context:{e}"))) else {
            return Ok(None);
        };
        if member.lock.source != source.as_str() || member.lock.commit != commit || member.lock.directory != pin.directory {
            return Err(CoreError::SameRepoCommitMismatch.into());
        }
        if let Some(parent) = consumer {
            member.lock.required_by.push(parent.into());
            member.lock.required_by.sort();
            member.lock.required_by.dedup();
        }
        Ok(Some(member.lock.name.clone()))
    }
    /// One context package read, validated, revocation-checked and locked. An empty commit is an
    /// unsigned `state_sha256` path package rooted at `repo` (`P1-3`).
    fn read_context(&self, expected_name: Option<&str>, pin: &Pin<'_>, consumer: Option<&str>) -> Result<Member, ProfileError> {
        let Pin { directory, source, commit, repo, raw: clone_url } = *pin;
        let files: BTreeMap<_, _> = if commit.is_empty() {
            if !directory.is_empty() {
                RepoRelPath::parse(directory)?;
            }
            path_tree(&repo.join(directory))?
        } else {
            gitops::extract_tree_files(repo, commit, directory)?
                .into_iter()
                .map(|(p, b)| (p.to_string(), b))
                .collect()
        };
        let manifest = ContextManifest::parse(
            files
                .get("agent-context.json")
                .ok_or(ProfileError::Invalid("agent-context.json missing"))?,
        )?;
        let root = consumer.is_none();
        core::check_non_root_weights(root, manifest.raw().get("weights").is_some())?;
        manifest.validate_root(root)?;
        let raw = manifest.raw().clone();
        let name = value_string(&raw, "name", "agent-context.json")?.to_owned();
        ProfileId::parse(&name)?;
        if expected_name.is_some_and(|expected| name != expected) {
            return Err(ProfileError::Invalid("context name mismatch"));
        }
        let content = tree_hash(&files, 2)?;
        let path = commit.is_empty();
        let locked_source = if path { String::new() } else { source.to_string() };
        let state = content.strip_prefix("sha256:").ok_or(ProfileError::Invalid("store digest"))?;
        // A path member's identities include its local id, path and state hash (`P1-3`).
        let sources = if path { vec![source.as_str(), clone_url, state, content.as_str()] } else { vec![source.as_str(), clone_url] };
        check_revoked(&self.request.config, "context", &name, &sources, commit, std::slice::from_ref(&content))?;
        // Effective weights are settled by `weigh` once the closure is complete.
        let lock = LockMember {
            kind: "context".into(),
            name,
            source: locked_source,
            directory: if path { String::new() } else { directory.into() },
            version: value_string(&raw, "version", "agent-context.json")?.into(),
            commit: commit.into(),
            state_sha256: if path { state.into() } else { String::new() },
            weight: raw.get("weight").and_then(Value::as_i64).unwrap_or(0),
            required_by: consumer.into_iter().map(str::to_owned).collect(),
            overlay: false,
        };
        Ok(Member { lock, files, manifest: raw })
    }
    /// The pin of one `requires` entry: a relative selector (a SemVer range included) must name
    /// the parent's own commit; an external one is opened under full source trust.
    fn resolve_child(&self, home: &Path, parent: &str, pin: &Pin<'_>, child: &str, declaration: &Value) -> Result<(SourceId, String, PathBuf, String), ProfileError> {
        let same = declaration.get("git").and_then(Value::as_str).is_none_or(|s| s == "self");
        let reference = declared_reference(declaration)?;
        if !same {
            let url = value_string(declaration, "git", "requires declaration")?;
            let id = SourceId::parse(url)?;
            let reference = reference.ok_or(ProfileError::Invalid("explicit revision, tag or range required"))?;
            let (repo, commit) = open_source(home, url, &id, &reference, &self.request.config)?;
            return Ok((id, commit, repo, url.to_owned()));
        }
        if pin.commit.is_empty() {
            return Err(ProfileError::Detail(format!(
                "unsigned path package '{parent}' requires '{child}' from itself; name an explicit git source"
            )));
        }
        if let Some(reference) = &reference
            && gitops::resolve_reference(pin.repo, reference)?.commit != pin.commit
        {
            return Err(CoreError::SameRepoCommitMismatch.into());
        }
        Ok((pin.source.clone(), pin.commit.to_owned(), pin.repo.to_owned(), pin.raw.to_owned()))
    }
    fn skill(
        &mut self,
        name: &str,
        pin: Pin<'_>,
        consumer: &str,
        declaration: &Value,
    ) -> Result<(), ProfileError> {
        ProfileId::parse(name)?;
        let Pin { directory, source, commit, repo, raw: clone_url } = pin;
        self.edges += 1;
        core::admit_member_pin(
            source == &self.source,
            0,
            0,
            u64::from(source != &self.source),
            u64::from(commit != self.commit),
            (self.members.len() + self.active.len() + 1) as u32,
            self.edges,
        )?;
        let files = skill_tree(repo, commit, directory)?;
        let (raw, spec) = skill_declaration(&files, Some(name))?;
        // `HW-PARITY-006` (`P1-10`): a skill-to-skill dependency is never silently dropped.
        if raw.pointer("/dependencies/skills").and_then(Value::as_object).is_some_and(|d| !d.is_empty()) {
            let detail = format!("skill '{name}' declares dependencies.skills, which is not supported");
            return Err(shell(ShellError::from(WireError::UnsupportedSkillDependency).with_detail(detail)));
        }
        let requirement = SkillRequirement::parse(declaration)?;
        if let Some(missing) = requirement.commands.iter().find(|c| !spec.commands.iter().any(|s| &&s.name == c)) {
            return Err(ProfileError::Detail(format!(
                "requires.skills.{name}.commands names '{missing}', which skill '{name}' does not declare"
            )));
        }
        if requirement.mode == SkillInstallMode::Runtime || !requirement.commands.is_empty() {
            admit_runtime(self.store, &spec, &requirement)?;
        }
        self.diags.extend(spec.command_diags(name, requirement.mode));
        let filter = SkillFilter {
            producer: spec.files.clone(),
            consumer: selection(declaration)?,
            withheld: spec.withheld.iter().map(|p| p.as_str().to_owned()).collect(),
        };
        let issues = filter.check(&files)?;
        if let Some(issue) = issues.iter().find(|i| i.severity == "error") {
            return Err(ProfileError::Detail(format!(
                "skill '{name}' refused by guard {} ({})",
                issue.code, issue.path
            )));
        }
        let skill_md = files
            .get("SKILL.md")
            .ok_or(CoreError::RequiredSkillFileMissing)?;
        if context::quick_validate(&skill_md.bytes) != QuickValidateExit::Valid {
            return Err(ProfileError::Detail(format!(
                "skill '{name}' SKILL.md failed codex-quick-validate-v1"
            )));
        }
        let selected = filter.select(&files)?;
        let selected_files: BTreeMap<_, _> = selected
            .iter()
            .map(|p| {
                Ok((
                    p.clone(),
                    files
                        .get(p)
                        .ok_or(CoreError::RequiredSkillFileMissing)?
                        .bytes
                        .clone(),
                ))
            })
            .collect::<Result<_, ProfileError>>()?;
        let whole: BTreeMap<_, _> = files.iter().map(|(p, f)| (p.clone(), f.bytes.clone())).collect();
        let hashes = [tree_hash(&selected_files, 2)?, tree_hash(&whole, 2)?];
        check_revoked(&self.request.config, "skill", name, &[source.as_str(), clone_url], commit, &hashes)?;
        let records: Vec<_> = selected
            .iter()
            .map(|path| {
                let file = files.get(path).ok_or(CoreError::RequiredSkillFileMissing)?;
                Ok(
                    json!({"path": path, "size": file.bytes.len(), "executable": file.executable,
                "sha256": format!("sha256:{}",sha256_hex(&file.bytes))}),
                )
            })
            .collect::<Result<_, ProfileError>>()?;
        let lock = LockMember {
            kind: "skill".into(),
            name: name.into(),
            source: source.to_string(),
            directory: directory.into(),
            version: spec.version.clone().unwrap_or_default(),
            commit: commit.into(),
            state_sha256: String::new(),
            weight: 0,
            required_by: vec![consumer.into()],
            overlay: false,
        };
        let integrity = json!({
            "schema": "curator.skill-integrity/1", "name": name, "source": source, "commit": commit,
            "state_sha256": "", "directory": directory,
            "manifest_kind": if spec.source == ManifestSource::Absent {"skill-md"} else {"agent-skill"},
            "declaration_path": spec.source.id(),
            "declaration_sha256": format!("sha256:{}",sha256_hex(&json_ccj::canonical(&raw)?)),
            "declaration": raw, "hash_version": 2,
            "content_sha256": tree_hash(&selected_files,2)?, "files": records
        });
        let key = format!("skill:{name}");
        if let Some(prior) = self.members.get_mut(&key) {
            if prior.files != selected_files
                || prior.lock.source != lock.source
                || prior.lock.commit != lock.commit
                || prior.lock.directory != lock.directory
            {
                return Err(ProfileError::Invalid("conflicting skill"));
            }
            prior.lock.required_by.push(consumer.into());
            prior.lock.required_by.sort();
            prior.lock.required_by.dedup();
        } else {
            self.members.insert(
                key,
                Member {
                    lock,
                    files: selected_files,
                    manifest: integrity,
                },
            );
        }
        Ok(())
    }
}
impl Closure<'_> {
    /// `HW-PARITY-005` (`P1-1`): an admitted `requires.mcp` package becomes a pinned `mcp` lock
    /// member whose tree is stored for the native writers; allowlist and revocations apply first.
    fn mcp(&mut self, name: &str, pin: Pin<'_>, consumer: &str) -> Result<(), ProfileError> {
        ProfileId::parse(name)?;
        let Pin { directory, source, commit, repo, raw: clone_url } = pin;
        self.edges += 1;
        core::admit_member_pin(
            source == &self.source,
            0,
            0,
            u64::from(source != &self.source),
            u64::from(commit != self.commit),
            (self.members.len() + self.active.len() + 1) as u32,
            self.edges,
        )?;
        let config = self.request.config.raw();
        let allowlist: Vec<_> = config
            .pointer("/environments/mcp_package_allowlist")
            .and_then(Value::as_array)
            .map(|items| items.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let refused = if allowlist.is_empty() {
            matches!(config_posture(&self.request.config)?, Posture::Hardened)
                .then_some("the hardened posture requires a non-empty environments.mcp_package_allowlist")
        } else {
            (!allowlist.iter().any(|prefix| source.matches_prefix(prefix)))
                .then_some("its source is outside environments.mcp_package_allowlist")
        };
        if let Some(reason) = refused {
            let detail = format!("mcp package '{name}' refused: {reason}");
            return Err(shell(ShellError::from(WireError::McpPolicyRefused).with_detail(detail)));
        }
        let files: BTreeMap<_, _> = gitops::extract_tree_files(repo, commit, directory)?
            .into_iter()
            .map(|(p, b)| (p.to_string(), b))
            .collect();
        let invalid = |what: &str| ProfileError::Detail(format!("mcp package '{name}' agent-mcp.json: {what}"));
        let manifest = json_ccj::parse(files.get("agent-mcp.json").ok_or_else(|| invalid("missing"))?)?;
        if manifest.get("name").and_then(Value::as_str) != Some(name) {
            return Err(invalid("name must match the requires.mcp key"));
        }
        manifest.get("schema_version").and_then(Value::as_u64).ok_or_else(|| invalid("schema_version is required"))?;
        let version = manifest.get("version").and_then(Value::as_str).ok_or_else(|| invalid("version is required"))?;
        let server = manifest.get("server").ok_or_else(|| invalid("server is required"))?;
        let field = |key| server.get(key).and_then(Value::as_str).unwrap_or("");
        let admitted = match field("transport") {
            "stdio" => {
                let command = field("command");
                !command.is_empty() && command.len() <= 255 && !matches!(command, "." | "..") && !command.contains(['/', '\\', '\0'])
            }
            "http" => field("url").strip_prefix("https://").is_some_and(|rest| !rest.contains(['@', '?', '#']) && !rest.is_empty()),
            _ => false,
        };
        if !admitted {
            return Err(invalid("server must be stdio with a bare command or http with an https URL"));
        }
        check_revoked(&self.request.config, "mcp", name, &[source.as_str(), clone_url], commit, &[tree_hash(&files, 2)?])?;
        let key = format!("mcp:{name}");
        if let Some(prior) = self.members.get_mut(&key) {
            if prior.files != files || prior.lock.source != source.as_str() || prior.lock.commit != commit || prior.lock.directory != directory {
                return Err(ProfileError::Invalid("conflicting mcp package"));
            }
            prior.lock.required_by.push(consumer.into());
            prior.lock.required_by.sort();
            prior.lock.required_by.dedup();
            return Ok(());
        }
        let lock = LockMember {
            kind: "mcp".into(),
            name: name.into(),
            source: source.to_string(),
            directory: directory.into(),
            version: version.into(),
            commit: commit.into(),
            state_sha256: String::new(),
            weight: 0,
            required_by: vec![consumer.into()],
            overlay: false,
        };
        self.members.insert(key, Member { lock, files, manifest });
        Ok(())
    }
    /// `HW-PARITY-006` (`P1-5`): Go weight rules over the finished closure. Root `weights` keys
    /// must name a member and must not repeat (case-folded) or restate a root edge weight; edge
    /// weights that disagree refuse unless the root names the member; root weights win last. Every
    /// root and edge weight must be an integer in `0..=2147483647` (`weight_invalid`).
    fn weigh(&mut self, root: &str) -> Result<(), ProfileError> {
        let diagnostic = |code: &str, detail: String| refusal(CoreError::InvalidKnobValue, format!("{code}: {detail}"));
        let checked = |what: String, weight: &Value| {
            let range = 0..=i64::from(i32::MAX);
            let detail = || diagnostic("weight_invalid", format!("{what} must be an integer in 0..=2147483647"));
            weight.as_i64().filter(|w| range.contains(w)).ok_or_else(detail)
        };
        let manifest = &self.members.get(&format!("context:{root}")).ok_or(ProfileError::Invalid("root member"))?.manifest;
        let mut root_map = BTreeMap::new();
        for declarations in manifest.get("requires").and_then(Value::as_object).into_iter().flat_map(|r| r.values()) {
            for (child, declaration) in declarations.as_object().into_iter().flatten() {
                if let Some(weight) = declaration.get("weight") {
                    root_map.insert(child.clone(), checked(format!("requires weight of '{child}'"), weight)?);
                }
            }
        }
        let mut folded = BTreeSet::new();
        for (name, weight) in self.weights.as_object().into_iter().flatten() {
            if root_map.contains_key(name) || !folded.insert(name.to_lowercase()) {
                return Err(diagnostic("weights_duplicate", format!("root weights name '{name}' more than once")));
            }
            if !self.members.values().any(|m| m.lock.name == *name) {
                return Err(diagnostic("weight_unknown", format!("root weights name '{name}', which is not in the closure")));
            }
            root_map.insert(name.clone(), checked(format!("weight of '{name}'"), weight)?);
        }
        for (key, member) in &mut self.members {
            let mut edges = Vec::new();
            for (requirer, weight) in self.edge_weights.get(key).into_iter().flatten() {
                let what = format!("weight of '{}' required by '{requirer}'", member.lock.name);
                edges.push((requirer.clone(), checked(what, weight)?));
            }
            edges.sort();
            if let Some((_, first)) = edges.first() {
                if edges.iter().all(|(_, w)| w == first) {
                    member.lock.weight = *first;
                } else if !root_map.contains_key(&member.lock.name) {
                    let requirers: Vec<_> = edges.iter().map(|(r, w)| format!("{r}={w}")).collect();
                    let detail = format!("'{}' is required with different weights ({})", member.lock.name, requirers.join(", "));
                    return Err(diagnostic("weight_conflict", detail));
                }
            }
            if let Some(weight) = root_map.get(&member.lock.name) {
                member.lock.weight = *weight;
            }
        }
        Ok(())
    }
}
impl ProfileManager {
    pub fn new(home: impl Into<PathBuf>) -> Self {
        Self { home: home.into(), store: None, native_home: None }
    }
    pub fn with_native_home(self, native_home: impl Into<PathBuf>) -> Self {
        Self { native_home: Some(native_home.into()), ..self }
    }
    pub fn with_store(self, store: ConfigStore) -> Self {
        Self { store: Some(store), ..self }
    }
    fn guard(&self) -> Result<nix::fcntl::Flock<File>, ProfileError> {
        reject_symlinks(&self.home)?;
        private_dir(&self.home)?;
        let path = self.home.join(".publication-lock");
        reject_symlinks(&path)?;
        let file = open_regular(&path, true)?;
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        nix::fcntl::Flock::lock(file, nix::fcntl::FlockArg::LockExclusiveNonblock)
            .map_err(|_| refusal(CoreError::ConfigPreimageChanged, "profile publication busy"))
    }
    pub fn install_profile(&self, req: InstallRequest) -> Result<InstallReport, ProfileError> {
        self.install_profile_inner(req, None)
    }
    pub fn install_profile_checked(
        &self,
        req: InstallRequest,
        allow_replace: bool,
        confirmed: bool,
    ) -> Result<InstallReport, ProfileError> {
        self.install_profile_inner(req, Some((allow_replace, confirmed)))
    }
    fn install_profile_inner(
        &self,
        mut req: InstallRequest,
        replace_gate: Option<(bool, bool)>,
    ) -> Result<InstallReport, ProfileError> {
        let _guard = self.guard()?;
        self.recover()?;
        req.config = effective_profile_config(&req.config)?;
        let initial_state = if !req.name.is_empty() {
            let name = ProfileId::parse(&req.name)?;
            if let Some((allow_replace, confirmed)) = replace_gate {
                let existing = self.home.join("profiles").join(name.as_str());
                reject_symlinks(&existing)?;
                if existing.try_exists()? {
                    if !allow_replace {
                        return Err(ProfileError::Invalid(
                            "profile already exists; pass --replace --confirm",
                        ));
                    }
                    if !confirmed {
                        return Err(ProfileError::ConfirmationRequired);
                    }
                }
            }
            // Validate LIVE surfaces before staging; runtime entries are never read.
            let targets = self.publication_targets(name.as_str(), req.enabled_mask, None)?;
            let preimages = self.preimages(&targets)?;
            Some((targets, preimages))
        } else {
            None
        };
        let source = SourceId::parse(&req.source_id)?;
        let (repo, commit) = if gitops::is_local_source(&req.source) && path_admitted(&req.config, &source)? {
            (fs::canonicalize(&req.source)?, String::new())
        } else {
            open_source(&self.home, &req.source, &source, &req.ref_spec, &req.config)?
        };
        let mut closure = Closure {
            request: &req,
            store: self.store.as_ref(),
            source: source.clone(),
            commit: commit.clone(),
            members: BTreeMap::new(),
            active: BTreeSet::new(),
            edges: 0,
            weights: json!({}),
            edge_weights: BTreeMap::new(),
            diags: Vec::new(),
        };
        let root_pkg = closure.visit(
            &self.home,
            None,
            Pin {
                directory: &req.directory,
                source: &source,
                commit: &commit,
                repo: &repo,
                raw: &req.source,
            },
            None,
        )?;
        closure.weigh(&root_pkg)?;
        let closure_members = closure.members;
        let closure_edges = closure.edges;
        let mut skill_commands = closure.diags;
        skill_commands.sort();
        // A skill required twice reports once; `external_path_expected` sorts before `not_requested`.
        skill_commands.dedup_by(|a, b| (&a.skill, &a.command, a.kind) == (&b.skill, &b.command, b.kind));
        if req.name.is_empty() {
            req.name = root_pkg.clone();
        }
        let (mut targets, initial_preimages) = match initial_state {
            Some(state) => state,
            None => {
                let name = ProfileId::parse(&req.name)?;
                if let Some((allow_replace, confirmed)) = replace_gate {
                    let existing = self.home.join("profiles").join(name.as_str());
                    reject_symlinks(&existing)?;
                    if existing.try_exists()? {
                        if !allow_replace {
                            return Err(ProfileError::Invalid(
                                "profile already exists; pass --replace --confirm",
                            ));
                        }
                        if !confirmed {
                            return Err(ProfileError::ConfirmationRequired);
                        }
                    }
                }
                let targets = self.publication_targets(name.as_str(), req.enabled_mask, None)?;
                let preimages = self.preimages(&targets)?;
                (targets, preimages)
            }
        };
        core::check_closure_budget(closure_members.len() as u32, closure_edges)?;
        let precedence: Precedence = req
            .config
            .raw()
            .get("environments")
            .and_then(|v| v.get("precedence"))
            .filter(|v| !v.is_null())
            .map(|v| json_ccj::decode(&json_ccj::canonical(v)?))
            .transpose()?
            .unwrap_or_default();
        let integrity: Vec<_> = closure_members
            .values()
            .filter(|m| m.lock.kind == "skill")
            .map(|m| {
                Ok(json!({"manifest": m.manifest,
                "manifest_sha256": format!("sha256:{}",sha256_hex(&json_ccj::canonical(&m.manifest)?))}))
            })
            .collect::<Result<_, ProfileError>>()?;
        let lock = ContextLock {
            schema_version: 6,
            hash_version: Some(2),
            root: root_pkg.clone(),
            members: closure_members.values().map(|m| m.lock.clone()).collect(),
            precedence: Some(precedence.clone()),
            codex_settings: Some(BTreeMap::new()),
            codex_settings_contributions: Some(Vec::new()),
            skill_plan: None,
            skill_plan_sha256: None,
            skill_integrity: Some(integrity),
            startup_verification_level: closure_members
                .get(&format!("context:{root_pkg}"))
                .and_then(|m| m.manifest.get("startup_verification"))
                .and_then(|v| v.get("level"))
                .and_then(Value::as_u64)
                .map(|level| level as u8),
        };
        let lock_bytes = lock.canonical()?;
        let hash = lock.hash()?;
        let (winner, placement) = precedence.rules()?;
        let order = context::emitted_order(&lock.members, winner, placement)?;
        core::check_cycle_detected(
            order.len() as u32,
            lock.members.iter().filter(|m| m.kind == "context").count() as u32,
        )?;
        let stores = closure_members
            .iter()
            .map(|(key, member)| Ok((key.clone(), self.store(&member.files)?)))
            .collect::<Result<_, ProfileError>>()?;
        let metadata = Metadata {
            name: req.name.clone(),
            source: req.source.clone(),
            source_id: source.to_string(),
            ref_spec: req.ref_spec.clone(),
            directory: req.directory.clone(),
            enabled_mask: req.enabled_mask,
            lock_sha256: hash.clone(),
            stores,
        };
        let packages = self.packages(&lock, &metadata)?;
        let warnings = admit_system_modules(&req.config, &lock, &packages, req.enabled_mask)?;
        let contexts = self.render(&lock, &packages, req.enabled_mask)?;
        let skills = self.skills(&lock, &metadata)?;
        let stage = self.home.join(".publication");
        reject_symlinks(&stage)?;
        private_dir(&stage)?;
        atomic_write(&stage.join("profile/lock.json"), &lock_bytes)?;
        atomic_write(&stage.join("profile/metadata.json"), &json_ccj::canonical(&metadata)?)?;
        let native = self.native_home.clone().or_else(|| self.home.parent().map(Path::to_path_buf));
        let live = self.home.join("environments").join(&req.name);
        homes::materialize_staged(
            (&stage.join("environment"), &live, native.as_deref()),
            &req.name,
            &lock,
            &contexts,
            &skills,
            req.enabled_mask,
            (&credential_stores(&req.config, &req.name), &per_harness(&req.config, "isolation", &req.name)),
            self.managed_specs(req.enabled_mask).as_ref(),
        )?;
        let servers = closure_members
            .values()
            .filter(|m| m.lock.kind == "mcp")
            .map(|m| mcp_native::server_from_manifest(&m.manifest, &m.lock.source, &tree_hash(&m.files, 2)?))
            .filter(|s| s.as_ref().is_ok_and(|s| s.transport == "stdio") || s.is_err())
            .collect::<Result<Vec<_>, _>>()?;
        let (mcp, mcp_targets) = self.stage_mcp(&req.name, &req.config, req.enabled_mask, &servers, &stage)?;
        let mut planned = self.publication_targets(&req.name, req.enabled_mask, Some(&stage))?;
        for (path, source) in mcp_targets {
            planned.insert(sha256_hex(path.as_bytes()), PublicationTarget { path, source: Some(source), link: false });
        }
        for (key, target) in planned {
            if !targets.contains_key(&key)
                && target.path.contains("/skills/")
                && self.home.join(&target.path).try_exists()?
            {
                return Err(ProfileError::Invalid("unmanaged skill entry collision"));
            }
            targets.insert(key, target);
        }
        let mut folded = BTreeMap::new();
        for target in targets.values() {
            if let Some(previous) = folded.insert(target.path.to_lowercase(), &target.path)
                && previous != &target.path
            {
                return Err(ProfileError::Invalid(
                    "managed surface case-fold collision refused",
                ));
            }
        }
        let mut preimages = self.preimages(&targets)?;
        for (key, value) in initial_preimages {
            core::begin_publication(true, preimages.get(&key) == Some(&value))?;
            preimages.insert(key, value);
        }
        self.publish(&req.name, req.enabled_mask, targets, preimages)?;
        Ok(InstallReport {
            name: req.name,
            lock,
            lock_sha256: hash,
            emitted_order: order.iter().map(|m| m.name.clone()).collect(),
            skill_commands,
            warnings,
            mcp,
        })
    }
    /// `HW-CORE-011`/`HW-SKILL-005`: runs one declared command of an installed skill. Authority is
    /// the hash-verified lock, a locked consumer's `mode: "runtime"` grant read from its locked Git
    /// tree (never mutable `metadata.stores`), and strict cryptographic source trust (never bypassed
    /// by permissive posture) re-verified at the locked commit or its bound signed tag.
    pub fn exec_skill_command(&self, input: &SkillExecInput) -> Result<SkillRuntimeExecResponse, ProfileError> {
        let store = self.store.as_ref().ok_or_else(|| refusal(CoreError::UnsupportedExecutableSkill, OPT_IN))?;
        let (lock, metadata) = self.load(&input.profile)?;
        let locked = lock.members.iter().find(|m| m.kind == "skill" && m.name == input.skill);
        let member = locked.ok_or(ProfileError::Invalid("skill is not in the installed profile lock"))?;
        let config = effective_profile_config(&store.load_effective().map_err(shell)?.effective)?;
        // `P0-4`: a revocation added after install stops execution: the granting consumers here,
        // the skill by selected and whole-tree hash once its locked tree is read.
        let raws = self.raw_sources(&input.profile, &lock, Some(&metadata))?;
        for consumer in lock.members.iter().filter(|m| m.kind == "context" && member.required_by.contains(&m.name)) {
            check_member_revoked(&config, consumer, Some(&metadata), &raws, &[])?;
        }
        let member_repo = |m: &LockMember| -> Result<(SourceId, PathBuf), ProfileError> {
            let src = SourceId::parse(&m.source)?;
            let raw = if m.source == metadata.source_id { metadata.source.as_str() } else { m.source.as_str() };
            let repo = if gitops::is_local_source(raw) { gitops::local_cache_dir(&self.home, raw)? } else { gitops::repo_cache_dir(&self.home, &src) };
            gitops::verify_cached_origin(&repo, &src)?;
            Ok((src, repo))
        };
        let verify_exec_trust = |repo: &Path, src: &SourceId, commit: &str, refs: &[&str]| -> bool {
            trust(&config, src).is_ok_and(|(_, allowed, _, signers)| {
                refs.iter().any(|reference| {
                    gitops::resolve_reference(repo, reference).is_ok_and(|resolved| {
                        resolved.commit == commit
                            && gitops::verify_git_object_trust(repo, &resolved, Posture::Hardened, allowed, true, &signers).is_ok()
                    })
                })
            })
        };
        let (mut granted, mut consumer_verified, mut skill_tags) = (false, false, Vec::<String>::new());
        for consumer in &member.required_by {
            let cm = lock.members.iter().find(|m| m.kind == "context" && m.name == *consumer)
                .ok_or(ProfileError::Invalid("context member missing from lock"))?;
            let (csrc, crepo) = member_repo(cm)?;
            let cfiles = gitops::tree_files(&crepo, &cm.commit, &cm.directory)?;
            let ctx_path = RepoRelPath::parse("agent-context.json")?;
            let raw_ctx = cfiles.get(&ctx_path).ok_or(ProfileError::Invalid("agent-context.json missing"))?;
            let manifest = json_ccj::parse(&raw_ctx.0)?;
            let Some(req_val) = manifest.pointer(&format!("/requires/skills/{}", input.skill)) else { continue };
            let grant = SkillRequirement::parse(req_val)?;
            let git = req_val.get("git").and_then(Value::as_str);
            let dir = req_val.get("directory").and_then(Value::as_str).unwrap_or("");
            let binds = if git.is_none() || git == Some("self") {
                cm.source == member.source && cm.commit == member.commit && dir == member.directory
            } else {
                git.and_then(|g| SourceId::parse(g).ok()).is_some_and(|s| s.as_str() == member.source) && dir == member.directory
            };
            if binds && grant.mode == SkillInstallMode::Runtime && (grant.commands.is_empty() || grant.commands.contains(&input.command)) {
                granted = true;
                let mut crefs = vec![cm.commit.as_str()];
                if cm.source == metadata.source_id { crefs.push(metadata.ref_spec.as_str()); }
                if verify_exec_trust(&crepo, &csrc, &cm.commit, &crefs) {
                    consumer_verified = true;
                    if let Some(tag) = req_val.get("tag").and_then(Value::as_str) { skill_tags.push(tag.to_owned()); }
                }
            }
        }
        if !granted {
            let detail = format!("no consumer of skill '{}' grants command '{}' mode: runtime", input.skill, input.command);
            return Err(refusal(CoreError::UnsupportedExecutableSkill, detail));
        }
        let (source, repo) = member_repo(member)?;
        let mut refs: Vec<&str> = vec![member.commit.as_str()];
        if member.source == metadata.source_id { refs.push(metadata.ref_spec.as_str()); }
        refs.extend(skill_tags.iter().map(String::as_str));
        let verified = consumer_verified && verify_exec_trust(&repo, &source, &member.commit, &refs);
        let files = skill_tree(&repo, &member.commit, &member.directory)?;
        let whole: BTreeMap<_, _> = files.iter().map(|(p, f)| (p.clone(), f.bytes.clone())).collect();
        check_member_revoked(&config, member, Some(&metadata), &raws, &[tree_hash(&whole, 2)?])?;
        let (_, spec) = skill_declaration(&files, Some(&input.skill))?;
        let command = spec.commands.iter().find(|c| c.name == input.command);
        let kind = &command.ok_or(ProfileError::Invalid("skill does not declare the command"))?.kind;
        let (mode, interpreter, script) = match kind {
            SkillCommandKind::Script { unix: Some(path), policy: Some(SkillInterpreter::Python3V1), .. } => {
                (SkillMode::ScriptV1, RuntimeInterpreter::Python3V1, path.as_str())
            }
            SkillCommandKind::Script { unix: Some(path), policy: Some(SkillInterpreter::ShV1), .. } => {
                (SkillMode::ScriptV1, RuntimeInterpreter::ShV1, path.as_str())
            }
            // Phase 1 advertises no driver, so core refuses these at admission (`HW-PROV-012`).
            SkillCommandKind::Compiled { driver: CompiledDriver::CargoV1 } => (SkillMode::BuildCargoV1, RuntimeInterpreter::ShV1, ""),
            SkillCommandKind::Compiled { .. } => (SkillMode::BuildGoV1, RuntimeInterpreter::ShV1, ""),
            _ => {
                let detail = "only script-worker-v1 python3-v1/sh-v1 commands are executable";
                return Err(refusal(CoreError::UnsupportedExecutableSkill, detail));
            }
        };
        let stage = tempfile::Builder::new().prefix("haligward-skill-").tempdir()?;
        for (path, file) in &files {
            atomic_write(&stage.path().join(path), &file.bytes)?;
        }
        let declared = spec.capabilities.clone().map_or_else(|| SkillCapabilities::parse(&json!({})), Ok)?;
        let request = SkillRuntimeExecRequest {
            mode,
            interpreter,
            interpreter_path: String::new(),
            skill_root: stage.path().to_str().ok_or(ProfileError::Invalid("stage path"))?.into(),
            script: script.into(),
            script_sha256: files.get(script).map(|f| sha256_hex(&f.bytes)).unwrap_or_default(),
            args: input.args.clone(),
            cwd: input.cwd.clone(),
            project_root: input.project_root.clone(),
            env: input.env.clone(),
            capabilities: RuntimeCapabilities::from_declared(declared),
            timeout_seconds: input.timeout_seconds,
            max_output_bytes: input.max_output_bytes,
        };
        ProviderRunner::new(store.clone()).skill_runtime_exec(&request, verified, None).map_err(shell)
    }
    fn store(&self, files: &BTreeMap<String, Vec<u8>>) -> Result<String, ProfileError> {
        let digest = tree_hash(files, 2)?;
        let key = digest
            .strip_prefix("sha256:")
            .ok_or(ProfileError::Invalid("store digest"))?;
        let destination = self.home.join("store").join(key);
        reject_symlinks(&destination)?;
        if destination.exists() {
            if self.read_store(key)? != *files {
                return Err(ProfileError::Invalid("store tampered"));
            }
            return Ok(key.into());
        }
        private_dir(&self.home.join("store"))?;
        let stage = tempfile::tempdir_in(self.home.join("store"))?;
        for (path, bytes) in files {
            RepoRelPath::parse(path)?;
            atomic_write(&stage.path().join(path), bytes)?;
        }
        durable_rename(stage.path(), &destination)?;
        sync_dir(&self.home.join("store"))?;
        Ok(key.into())
    }
    fn read_store(&self, key: &str) -> Result<BTreeMap<String, Vec<u8>>, ProfileError> {
        if key.len() != 64
            || !key
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(ProfileError::Invalid("store key"));
        }
        let files = homes::read_surface_tree(&self.home.join("store").join(key))?;
        if tree_hash(&files, 2)? != format!("sha256:{key}") {
            return Err(ProfileError::Invalid("store integrity mismatch"));
        }
        Ok(files)
    }
    fn load_lock(&self, name: &str) -> Result<ContextLock, ProfileError> {
        ProfileId::parse(name)?;
        let lock = ContextLock::parse(&read_file(
            &self.home.join("profiles").join(name).join("lock.json"),
        )?)?;
        core::lock_schema_readable(lock.schema_version)?;
        Ok(lock)
    }
    fn load(&self, name: &str) -> Result<(ContextLock, Metadata), ProfileError> {
        let lock = self.load_lock(name)?;
        let metadata: Metadata = json_ccj::decode(&read_file(
            &self.home.join("profiles").join(name).join("metadata.json"),
        )?)?;
        if metadata.name != name || lock.hash()? != metadata.lock_sha256 {
            return Err(ProfileError::Invalid("profile integrity mismatch"));
        }
        Ok((lock, metadata))
    }
    /// Read saved install inputs from Rust `metadata.json` or legacy Go `source.json` + `lock.json`.
    pub fn saved_install_inputs(&self, name: &str) -> Result<SavedInstallInputs, ProfileError> {
        ProfileId::parse(name)?;
        let dir = self.home.join("profiles").join(name);
        let meta_path = dir.join("metadata.json");
        reject_symlinks(&meta_path)?;
        if meta_path.try_exists()? {
            let (_, m) = self.load(name)?;
            return Ok(SavedInstallInputs {
                source: m.source,
                source_id: m.source_id,
                ref_spec: m.ref_spec,
                directory: m.directory,
            });
        }
        let source_path = dir.join("source.json");
        reject_symlinks(&source_path)?;
        if !source_path.try_exists()? {
            return Err(CoreError::EvidenceUnavailable.into());
        }
        let lock = self.load_lock(name)?;
        let legacy: LegacyProfileSource = json_ccj::decode(&read_file(&source_path)?)?;
        if !legacy.directory.is_empty() {
            RepoRelPath::parse(&legacy.directory)?;
        }
        match legacy.kind.as_str() {
            "git" => {
                let source_id = SourceId::parse(&legacy.git)?;
                let source = if legacy.git.contains("://")
                    || legacy
                        .git
                        .split_once(':')
                        .is_some_and(|(host, _)| !host.contains('/'))
                {
                    legacy.git
                } else {
                    format!("https://{source_id}")
                };
                let req = legacy.requirement;
                let forms = [
                    !req.revision.is_empty(),
                    !req.tag.is_empty(),
                    !req.range.is_empty(),
                ]
                .into_iter()
                .filter(|b| *b)
                .count();
                if forms > 1 {
                    return Err(ProfileError::Invalid("ambiguous legacy source requirement"));
                }
                let ref_spec = if !req.revision.is_empty() {
                    req.revision
                } else if !req.tag.is_empty() {
                    if req.tag.starts_with("refs/tags/") {
                        req.tag
                    } else {
                        format!("refs/tags/{}", req.tag)
                    }
                } else if !req.range.is_empty() {
                    format!("{}{}", gitops::RANGE_PREFIX, req.range)
                } else {
                    lock.members
                        .iter()
                        .find(|m| m.kind == "context" && m.name == lock.root)
                        .map(|m| m.commit.clone())
                        .filter(|c| !c.is_empty())
                        .ok_or(CoreError::EvidenceUnavailable)?
                };
                Ok(SavedInstallInputs {
                    source,
                    source_id: source_id.to_string(),
                    ref_spec,
                    directory: legacy.directory,
                })
            }
            "path" => {
                if legacy.path.is_empty() {
                    return Err(ProfileError::Invalid("legacy path source missing path"));
                }
                Ok(SavedInstallInputs {
                    source: legacy.path,
                    source_id: String::new(),
                    ref_spec: "refs/heads/main".into(),
                    directory: legacy.directory,
                })
            }
            _ => Err(ProfileError::Invalid(
                "profile source kind cannot be synced",
            )),
        }
    }
    /// Go `Package` per context member from the verified store; a module is read at
    /// `context/<path>`, falling back to the package root.
    fn packages(&self, lock: &ContextLock, metadata: &Metadata) -> Result<BTreeMap<String, ContextPackage>, ProfileError> {
        let mut packages = BTreeMap::new();
        for member in lock.members.iter().filter(|m| m.kind == "context") {
            let key = metadata.stores.get(&format!("context:{}", member.name));
            let files = self.read_store(key.ok_or(ProfileError::Invalid("context store missing"))?)?;
            let manifest = files.get("agent-context.json").ok_or(ProfileError::Invalid("context manifest missing"))?;
            let mut missing = None;
            let package = ContextPackage::from_manifest(&ContextManifest::parse(manifest)?, |path| {
                let bytes = files.get(&format!("context/{path}")).or_else(|| files.get(path)).cloned();
                if bytes.is_none() {
                    missing.get_or_insert_with(|| path.to_owned());
                }
                bytes
            });
            if let Some(path) = missing {
                return Err(refusal(CoreError::EvidenceUnavailable, format!("context '{}' missing module '{path}'", member.name)));
            }
            packages.insert(member.name.clone(), package?);
        }
        Ok(packages)
    }
    /// `HW-PARITY-002`: Go `Monolithic` bytes per enabled harness, keyed by canonical name; a root
    /// without a `context` section renders nothing (no root-context file is written).
    fn render(&self, lock: &ContextLock, packages: &BTreeMap<String, ContextPackage>, mask: u32) -> Result<BTreeMap<String, Vec<u8>>, ProfileError> {
        let (hash, precedence) = (lock.hash()?, lock.precedence.clone().unwrap_or_default());
        let mut rendered = BTreeMap::new();
        for h in enabled_harnesses(mask) {
            for (name, package) in packages {
                for module in context::applicable_modules(package, "root", h) {
                    context::validate_module_bytes(&module.bytes).map_err(|_| {
                        let detail = format!("context '{name}' module '{}' must be UTF-8, LF-only, with exactly one trailing LF", module.path);
                        refusal(CoreError::InvalidKnobValue, detail)
                    })?;
                }
            }
            if let Some(bytes) = context::render_monolithic_for_harness(lock, &hash, &precedence, h, packages)? {
                rendered.insert(h.canonical().to_owned(), bytes);
            }
        }
        Ok(rendered)
    }
    /// Optional `providers.runtime_provider` `managed_spec` overrides, asked only when the role is
    /// configured; an absent, failing or mismatched provider leaves the built-in table in force.
    fn managed_specs(&self, mask: u32) -> Option<BTreeMap<String, Value>> {
        let store = self.store.as_ref()?;
        store.load_effective().ok()?.effective.raw().pointer("/providers/runtime_provider")?;
        let runner = ProviderRunner::new(store.clone());
        let specs: BTreeMap<_, _> = enabled_harnesses(mask)
            .filter_map(|h| {
                let request = HomePlanRequest { harness: h.canonical().into(), op: "managed_spec".into(), scope: None, form: None, probe_output: None };
                runner.runtime_home_plan(&request).ok().map(|plan| (h.canonical().to_owned(), plan.result))
            })
            .collect();
        (!specs.is_empty()).then_some(specs)
    }
    /// `HW-PARITY-005`: stdio `requires.mcp` servers planned against the live homes and ownership
    /// records and staged for the same journaled publication, so S4, the allowlist and foreign
    /// conflicts refuse before anything is published. Returns rows and `(target, source)` paths.
    #[allow(clippy::type_complexity)]
    fn stage_mcp(&self, name: &str, config: &MachineConfig, mask: u32, servers: &[McpServerSpec], stage: &Path) -> Result<(Vec<McpRow>, Vec<(String, String)>), ProfileError> {
        if servers.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }
        let (harnesses, policy) = (enabled_harnesses(mask).collect::<Vec<_>>(), mcp_policy(config)?);
        let env_root = self.home.join("environments").join(name);
        let batch = McpBatch { manager_home: &self.home, env_root: &env_root, profile: name, harnesses: &harnesses, servers, policy: &policy, dry_run: false };
        let (report, staged) = mcp_native::stage_install_mcp_batch(&batch, &stage.join("environment"), &stage.join("mcp"))?;
        let relative = |path: &Path, base: &Path| -> Result<String, ProfileError> {
            Ok(path.strip_prefix(base).ok().and_then(Path::to_str).ok_or(ProfileError::Invalid("MCP target path"))?.to_owned())
        };
        let targets = staged.iter().map(|(live, dest)| Ok((relative(live, &self.home)?, relative(dest, stage)?)));
        Ok((report.rows, targets.collect::<Result<_, ProfileError>>()?))
    }
    /// `profile mcp status|install|repair`: the locked `mcp` members of an installed profile, each
    /// revocation-checked against the live config, through the built-in native writers (S4,
    /// `mcp_package_allowlist`, `passable_env_names`). `harnesses` must be enabled for the profile.
    pub fn profile_mcp(
        &self,
        name: &str,
        action: McpAction,
        harnesses: Option<&[Harness]>,
        config: &MachineConfig,
        dry_run: bool,
    ) -> Result<McpBatchReport, ProfileError> {
        let config = effective_profile_config(config)?;
        let _guard = if action == McpAction::Status || dry_run { None } else { Some(self.guard()?) };
        if _guard.is_some() {
            self.recover()?;
        }
        let (lock, metadata) = self.load(name)?;
        let selected = match harnesses {
            Some(list) => {
                list.iter().try_for_each(|h| core::harness_effect_allowed(metadata.enabled_mask, *h))?;
                list.to_vec()
            }
            None => enabled_harnesses(metadata.enabled_mask).collect(),
        };
        let raws = self.raw_sources(name, &lock, Some(&metadata))?;
        let (mut servers, mut unqualified) = (Vec::new(), Vec::new());
        for member in lock.members.iter().filter(|m| m.kind == "mcp") {
            let key = metadata.stores.get(&format!("mcp:{}", member.name)).ok_or(ProfileError::Invalid("mcp store missing"))?;
            let files = self.read_store(key)?;
            check_member_revoked(&config, member, Some(&metadata), &raws, &[])?;
            let manifest = json_ccj::parse(files.get("agent-mcp.json").ok_or(ProfileError::Invalid("agent-mcp.json missing"))?)?;
            let server = mcp_native::server_from_manifest(&manifest, &member.source, &format!("sha256:{key}"))?;
            // As at install, only stdio servers reach the native writers (`P1-1`).
            if server.transport == "stdio" { servers.push(server) } else { unqualified.push(server) }
        }
        let policy = mcp_policy(&config)?;
        let env_root = self.home.join("environments").join(name);
        let batch = McpBatch { manager_home: &self.home, env_root: &env_root, profile: name, harnesses: &selected, servers: &servers, policy: &policy, dry_run };
        let mut report = match action {
            McpAction::Status => mcp_native::status_mcp_batch(&batch),
            McpAction::Install => mcp_native::install_mcp_batch(&batch),
            McpAction::Repair => mcp_native::repair_mcp_batch(&batch),
        }?;
        for server in &unqualified {
            for h in selected.iter().filter(|h| server.environments.as_ref().is_none_or(|l| l.iter().any(|e| e == h.canonical()))) {
                let path = homes::harness_env_spec(*h).mcp_path.into();
                report.rows.push(McpRow { name: server.name.clone(), environment: h.canonical().into(), path, state: "unqualified".into() });
            }
        }
        report.rows.sort_by(|a, b| (&a.name, &a.environment).cmp(&(&b.name, &b.environment)));
        Ok(report)
    }
    /// Raw clone URLs per canonical source named by an installed closure: the install source (or
    /// legacy `source.json`) and every explicit `requires.*.*.git` of a stored context manifest.
    fn raw_sources(&self, profile: &str, lock: &ContextLock, metadata: Option<&Metadata>) -> Result<BTreeMap<String, BTreeSet<String>>, ProfileError> {
        let mut raws: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let Some(metadata) = metadata else {
            let legacy = self.home.join("profiles").join(profile).join("source.json");
            if legacy.try_exists()?
                && !fs::symlink_metadata(&legacy)?.file_type().is_symlink()
                && let Ok(doc) = json_ccj::parse(&read_file(&legacy)?)
                && let Some(url) = doc.get("source").and_then(Value::as_str)
                && let Ok(id) = SourceId::parse(url)
            {
                raws.entry(id.to_string()).or_default().insert(url.to_owned());
            }
            return Ok(raws);
        };
        raws.entry(metadata.source_id.clone()).or_default().insert(metadata.source.clone());
        for member in lock.members.iter().filter(|m| m.kind == "context") {
            let key = metadata.stores.get(&format!("context:{}", member.name)).ok_or(ProfileError::Invalid("context store missing"))?;
            let files = self.read_store(key)?;
            let manifest = json_ccj::parse(files.get("agent-context.json").ok_or(ProfileError::Invalid("context manifest missing"))?)?;
            let declarations = manifest.get("requires").and_then(Value::as_object).into_iter().flat_map(|r| r.values());
            let urls = declarations.filter_map(Value::as_object).flat_map(|d| d.values()).filter_map(|d| d.get("git").and_then(Value::as_str));
            for (url, id) in urls.filter_map(|url| SourceId::parse(url).ok().map(|id| (url, id))) {
                raws.entry(id.to_string()).or_default().insert(url.to_owned());
            }
        }
        Ok(raws)
    }
    /// `HW-PARITY-004`/`006`: re-admits an installed lock under the live effective policy before
    /// `env resolve`/`launch` hand out a managed home. Any member `audit.revocations` names (incl.
    /// whole-skill tree hashes and legacy `source.json` URLs) refuses `package_revoked`; hardened
    /// refuses an unsigned path member; git members re-verify signatures against live signers when
    /// cached and verification is active.
    pub fn validate_installed_policy(&self, profile: &str, config: &MachineConfig) -> Result<(), ProfileError> {
        self.validate_installed_policy_cached(profile, config, &mut PolicyVerifyCache::default())
    }
    pub fn validate_installed_policy_cached(&self, profile: &str, config: &MachineConfig, cache: &mut PolicyVerifyCache) -> Result<(), ProfileError> {
        let config = effective_profile_config(config)?;
        let lock = self.load_lock(profile)?;
        let meta_path = self.home.join("profiles").join(profile).join("metadata.json");
        reject_symlinks(&meta_path)?;
        let metadata = if meta_path.try_exists()? { Some(self.load(profile)?.1) } else { None };
        let raws = self.raw_sources(profile, &lock, metadata.as_ref())?;
        let cached_repo = |member: &LockMember| -> Option<(SourceId, PathBuf, bool)> {
            let src = SourceId::parse(&member.source).ok()?;
            let root_raw = metadata.as_ref().filter(|m| m.source_id == member.source).map(|m| m.source.as_str());
            let raw = root_raw.unwrap_or(member.source.as_str());
            let local = gitops::is_local_source(raw);
            let repo = if local { gitops::local_cache_dir(&self.home, raw).ok()? } else { gitops::repo_cache_dir(&self.home, &src) };
            repo.is_dir().then_some((src, repo, local))
        };
        let need_skill_trees = has_non_source_revocations(&config);
        for member in &lock.members {
            let mut extra = Vec::new();
            if need_skill_trees && member.kind == "skill" && !member.commit.is_empty()
                && let Some((_, repo, _)) = cached_repo(member)
            {
                let key = (fs::canonicalize(&repo).unwrap_or_else(|_| repo.clone()), member.commit.clone(), member.directory.clone());
                let whole = cache.skill_tree_hashes.entry(key).or_insert_with(|| {
                    let bytes: BTreeMap<_, _> = skill_tree(&repo, &member.commit, &member.directory).ok()?.into_iter().map(|(k, v)| (k, v.bytes)).collect();
                    tree_hash(&bytes, 2).ok()
                });
                if let Some(whole) = whole { extra.push(whole.clone()); }
            }
            check_member_revoked(&config, member, metadata.as_ref(), &raws, &extra)?;
        }
        let hardened = matches!(config_posture(&config)?, Posture::Hardened);
        for member in &lock.members {
            let what = format!("installed {} package '{}'", member.kind, member.name);
            if !member.commit.is_empty() {
                let detail = format!("{what} is no longer admitted by the effective source policy");
                let src = SourceId::parse(&member.source)?;
                let (posture, allowed, required, signers) = trust(&config, &src).map_err(|e| member_refusal(e, &detail))?;
                if (matches!(posture, Posture::Hardened) || required || !signers.is_empty())
                    && let Some((_, repo, local)) = cached_repo(member)
                {
                    let root_ref = metadata.as_ref().filter(|m| m.source_id == member.source).map(|m| m.ref_spec.as_str());
                    let mut blobs: Vec<Vec<u8>> = signers.iter().map(|k| k.blob().to_vec()).collect();
                    blobs.sort();
                    let key = (fs::canonicalize(&repo).unwrap_or_else(|_| repo.clone()), member.commit.clone(), root_ref.map(str::to_owned), u8::from(matches!(posture, Posture::Hardened)), allowed, required || local, blobs);
                    let ok = *cache.verified_commits.entry(key).or_insert_with(|| {
                        [Some(member.commit.as_str()), root_ref].into_iter().flatten().any(|r| {
                            gitops::resolve_commit(&repo, r).is_ok_and(|res| {
                                res.commit == member.commit && gitops::verify_git_object_trust(&repo, &res, posture, allowed, required || local, &signers).is_ok()
                            })
                        })
                    });
                    if !ok { return Err(refusal(CoreError::SignerNotAuthorized, detail)); }
                }
                continue;
            }
            if hardened {
                let detail = format!("{what} is an unsigned path package; the hardened posture admits signed sources only");
                return Err(refusal(CoreError::HardenedFloorViolation, detail));
            }
            // A Go-era lock without metadata records no identity; the reserved local id stands in.
            let legacy = format!("local.invalid/legacy/{}", member.name);
            let id = SourceId::parse(metadata.as_ref().map_or(legacy.as_str(), |m| m.source_id.as_str()))?;
            let detail = format!("{what} is an unsigned path package the effective source policy no longer admits");
            if !path_admitted(&config, &id).map_err(|e| member_refusal(e, &detail))? {
                return Err(refusal(CoreError::SignerNotAuthorized, detail));
            }
        }
        Ok(())
    }
    fn skills(
        &self,
        lock: &ContextLock,
        metadata: &Metadata,
    ) -> Result<homes::ManagedSkills, ProfileError> {
        let mut skills = BTreeMap::new();
        for member in lock.members.iter().filter(|m| m.kind == "skill") {
            let files = self.read_store(
                metadata
                    .stores
                    .get(&format!("skill:{}", member.name))
                    .ok_or(ProfileError::Invalid("skill store missing"))?,
            )?;
            if lock.schema_version == 6 {
                let manifest = lock
                    .skill_integrity
                    .iter()
                    .flatten()
                    .filter_map(|entry| entry.get("manifest"))
                    .find(|manifest| {
                        manifest.get("name").and_then(Value::as_str) == Some(&member.name)
                    })
                    .ok_or(CoreError::EvidenceUnavailable)?;
                if manifest.get("content_sha256").and_then(Value::as_str)
                    != Some(tree_hash(&files, 2)?.as_str())
                {
                    return Err(WireError::LockDigestMismatch.into());
                }
            }
            skills.insert(member.name.clone(), files);
        }
        Ok(skills)
    }
    pub fn sync_profile(
        &self,
        name: &str,
        config: MachineConfig,
    ) -> Result<InstallReport, ProfileError> {
        let (_, m) = self.load(name)?;
        self.install_profile(InstallRequest {
            name: m.name,
            source: m.source,
            source_id: m.source_id,
            ref_spec: m.ref_spec,
            directory: m.directory,
            enabled_mask: m.enabled_mask,
            config,
        })
    }
    pub fn list_profiles(&self) -> Result<Vec<String>, ProfileError> {
        let root = self.home.join("profiles");
        reject_symlinks(&root)?;
        if !root.exists() {
            return Ok(Vec::new());
        }
        let mut names = Vec::new();
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| ProfileError::Invalid("profile name"))?;
            ProfileId::parse(&name)?;
            if entry.path().join("lock.json").try_exists()? {
                if entry.path().join("metadata.json").try_exists()? {
                    self.load(&name)?;
                } else {
                    self.load_lock(&name)?;
                }
                names.push(name);
            }
        }
        names.sort();
        Ok(names)
    }
    pub fn current_profile(&self) -> Result<Option<String>, ProfileError> {
        match read_file(&self.home.join("current")) {
            Ok(bytes) => {
                let name = String::from_utf8(bytes)
                    .map_err(|_| ProfileError::Invalid("current profile"))?;
                let name = name.trim();
                self.load(name)?;
                Ok(Some(name.into()))
            }
            Err(ProfileError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }
    pub fn use_profile(&self, name: &str) -> Result<(), ProfileError> {
        let _guard = self.guard()?;
        self.recover()?;
        self.load(name)?;
        atomic_write(&self.home.join("current"), format!("{name}\n").as_bytes())
    }
    pub fn remove_profile(&self, name: &str) -> Result<(), ProfileError> {
        let _guard = self.guard()?;
        self.recover()?;
        let (_, metadata) = self.load(name)?;
        if self.current_profile()?.as_deref() == Some(name) {
            return Err(ProfileError::Invalid("current profile cannot be removed"));
        }
        let targets = self.publication_targets(name, metadata.enabled_mask, None)?;
        let preimages = self.preimages(&targets)?;
        private_dir(&self.home.join(".publication"))?;
        self.publish(name, metadata.enabled_mask, targets, preimages)?;
        let _ = fs::remove_dir(self.home.join("profiles").join(name));
        let _ = sync_dir(&self.home.join("profiles"));
        Ok(())
    }
    /// The document of the first enabled harness (`claude_code` when none is enabled).
    pub fn compose_profile(&self, name: &str) -> Result<Vec<u8>, ProfileError> {
        let (_, metadata) = self.load(name)?;
        let harness = enabled_harnesses(metadata.enabled_mask).next().unwrap_or(Harness::ClaudeCode);
        self.compose_profile_for(name, harness)
    }
    /// Offline per-harness render from the verified store; empty when the root has no context.
    pub fn compose_profile_for(&self, name: &str, harness: Harness) -> Result<Vec<u8>, ProfileError> {
        let (lock, metadata) = self.load(name)?;
        let packages = self.packages(&lock, &metadata)?;
        Ok(self.render(&lock, &packages, core::harness_bit(harness))?.remove(harness.canonical()).unwrap_or_default())
    }
    pub fn profile_status(&self, name: &str) -> Result<ProfileStatus, ProfileError> {
        let (lock, metadata) = self.load(name)?;
        let expected_contexts = self.render(&lock, &self.packages(&lock, &metadata)?, metadata.enabled_mask)?;
        let expected_skills: BTreeMap<_, _> = self
            .skills(&lock, &metadata)?
            .into_iter()
            .flat_map(|(name, files)| {
                files
                    .into_iter()
                    .map(move |(path, bytes)| (format!("{name}/{path}"), bytes))
            })
            .collect();
        let env_root = self.home.join("environments").join(name);
        let mut homes = homes::inspect_managed_homes(&env_root, metadata.enabled_mask)?;
        let lock_digest = sha256_hex(&lock.canonical()?);
        for inspection in &mut homes.homes {
            let h = core::Harness::parse(&inspection.harness)?;
            core::harness_effect_allowed(metadata.enabled_mask, h)?;
            let home = env_root.join(&inspection.harness);
            let (context_path, skills_path) = homes::layout(h);
            let context_matches = match (read_file(&home.join(context_path)), expected_contexts.get(&inspection.harness)) {
                (Ok(bytes), Some(expected)) => &bytes == expected,
                (Err(ProfileError::Io(e)), None) => e.kind() == std::io::ErrorKind::NotFound,
                _ => false,
            };
            if !context_matches {
                inspection
                    .drift
                    .push("root-context: differs from installed lock and store".into());
            }
            let skills_match = match homes::read_surface_tree(&home.join(skills_path)) {
                Ok(files) => files == expected_skills,
                Err(ProfileError::Io(e))
                    if e.kind() == std::io::ErrorKind::NotFound && expected_skills.is_empty() =>
                {
                    true
                }
                Err(_) => false,
            };
            if !skills_match {
                inspection
                    .drift
                    .push("skills: differ from installed lock and store".into());
            }
            homes::locked_mode_drift(&lock, &home.join(skills_path), &mut inspection.drift);
            let marker = read_file(&home.join(".agent-environment.json"))
                .and_then(|b| context::EnvMarker::parse(&b).map_err(Into::into));
            if marker.is_ok_and(|marker| {
                marker
                    .raw()
                    .get("profile")
                    .and_then(|v| v.get("lock_sha256"))
                    .and_then(Value::as_str)
                    != Some(lock_digest.as_str())
            }) {
                inspection
                    .drift
                    .push("marker: installed lock digest mismatch".into());
            }
        }
        Ok(ProfileStatus {
            name: name.into(),
            lock_sha256: lock.hash()?,
            homes,
        })
    }
    pub fn profile_status_with_mask(
        &self,
        name: &str,
        fallback_mask: u32,
    ) -> Result<ProfileStatus, ProfileError> {
        ProfileId::parse(name)?;
        let meta = self.home.join("profiles").join(name).join("metadata.json");
        reject_symlinks(&meta)?;
        if meta.try_exists()? {
            return self.profile_status(name);
        }
        let lock = self.load_lock(name)?;
        let env_root = self.home.join("environments").join(name);
        let mut homes = homes::inspect_managed_homes(&env_root, fallback_mask)?;
        let lock_digest = sha256_hex(&lock.canonical()?);
        for inspection in &mut homes.homes {
            let home = env_root.join(&inspection.harness);
            let (_, skills_path) = homes::layout(core::Harness::parse(&inspection.harness)?);
            homes::locked_mode_drift(&lock, &home.join(skills_path), &mut inspection.drift);
            let marker = read_file(&home.join(".agent-environment.json"))
                .and_then(|b| context::EnvMarker::parse(&b).map_err(Into::into));
            if marker.is_ok_and(|marker| {
                marker
                    .raw()
                    .get("profile")
                    .and_then(|v| v.get("lock_sha256"))
                    .and_then(Value::as_str)
                    != Some(lock_digest.as_str())
            }) {
                inspection
                    .drift
                    .push("marker: installed lock digest mismatch".into());
            }
        }
        Ok(ProfileStatus {
            name: name.into(),
            lock_sha256: lock.hash()?,
            homes,
        })
    }
    pub fn profile_graph(&self, name: &str) -> Result<Vec<u8>, ProfileError> {
        let (_, metadata) = self.load(name)?;
        self.profile_graph_with_mask(name, metadata.enabled_mask)
    }
    pub fn profile_graph_with_mask(
        &self,
        name: &str,
        fallback_mask: u32,
    ) -> Result<Vec<u8>, ProfileError> {
        let meta = self.home.join("profiles").join(name).join("metadata.json");
        reject_symlinks(&meta)?;
        let (lock, enabled_mask) = if meta.try_exists()? {
            let (lock, metadata) = self.load(name)?;
            (lock, metadata.enabled_mask)
        } else {
            (self.load_lock(name)?, fallback_mask)
        };
        let bytes = lock.canonical()?;
        let inputs = json!([{"root":name,"path":"lock.json","sha256":sha256_hex(&bytes),"bytes":bytes.len()}]);
        let id = |tuple: &[String]| {
            let framed: String = tuple.iter().map(|s| format!("{}:{s}", s.len())).collect();
            format!("n:{}", sha256_hex(framed.as_bytes()))
        };
        let mut identities = BTreeMap::new();
        for m in &lock.members {
            let tuple = vec![
                m.kind.clone(),
                m.name.clone(),
                m.source.clone(),
                m.commit.clone(),
                m.directory.clone(),
            ];
            identities.insert(format!("{}:{}", m.kind, m.name), (id(&tuple), tuple));
        }
        let precedence = lock.precedence.clone().unwrap_or_default();
        let (winner, placement) = precedence.rules()?;
        let order = context::emitted_order(&lock.members, winner, placement)?;
        let mut nodes = Vec::new();
        let mut edges = Vec::new();
        for m in &lock.members {
            let (node_id, tuple) = identities
                .get(&format!("{}:{}", m.kind, m.name))
                .ok_or(ProfileError::Invalid("graph identity"))?;
            let kind = if m.kind == "skill" {
                "skill"
            } else if m.kind == "mcp" {
                "mcp-package"
            } else if m.name == lock.root {
                "root-package"
            } else {
                "context-package"
            };
            let source = json!({
                "locator": if m.source.is_empty() {"local"} else {&m.source}, "directory": m.directory,
                "version": if m.version.is_empty() {None} else {Some(&m.version)},
                "revision": {"kind": if m.commit.is_empty() {"state-sha256"} else {"commit"},
                    "value": if m.commit.is_empty() {&m.state_sha256} else {&m.commit}},
                "path": null, "authoring_source": null, "ownership": "UNKNOWN"
            });
            let mut node = json!({
                "id": node_id, "identity": tuple, "kind": kind, "label": m.name, "source": source, "layer": null,
                "content": {"status": "unread", "bytes": null, "lines": null, "sha256": null},
                "emissions": [], "loads": []
            });
            let fields = node
                .as_object_mut()
                .ok_or(ProfileError::Invalid("graph node"))?;
            if m.kind == "skill" {
                fields.insert(
                    "skill".into(),
                    json!({"origin":"lock","materialization":"UNKNOWN"}),
                );
            } else if m.kind == "context" {
                let index = order
                    .iter()
                    .position(|item| item.name == m.name)
                    .ok_or(ProfileError::Invalid("graph order"))?;
                fields.insert("composition".into(), json!({
                    "requirement": {"form": "revision", "value": if m.commit.is_empty() {&m.state_sha256} else {&m.commit}},
                    "weight": m.weight, "order": index, "declaration": "lock.json"
                }));
            }
            nodes.push(node);
            for (index, parent) in m.required_by.iter().enumerate() {
                let (parent_id, _) = identities
                    .get(&format!("context:{parent}"))
                    .ok_or(ProfileError::Invalid("graph parent"))?;
                let kind = match m.kind.as_str() { "skill" => "requires-skill", "mcp" => "requires-mcp", _ => "requires-context" };
                edges.push(json!({"from":parent_id,"to":node_id,"kind":kind,"order":index}));
            }
        }
        let mut environments = Vec::new();
        environments.extend(enabled_harnesses(enabled_mask).map(|h| h.canonical()));
        if environments.is_empty() {
            environments.push("none");
        }
        Ok(json_ccj::canonical(&json!({
            "schema_version": "curator-profile-graph/1",
            "generator": {"name": "curator", "version": env!("CARGO_PKG_VERSION")},
            "scope": {"profile": name, "mode": "installed", "environments": environments},
            "inputs_digest": sha256_hex(&json_ccj::canonical(&inputs)?),
            "inputs": inputs, "nodes": nodes, "edges": edges, "documents": [],
            "diagnostics": [{"class": "graph_load_unknown", "node": null,
                "message": "Lock projection only; runtime loading and emitted documents were not inspected."}]
        }))?)
    }
}
fn enabled_harnesses(mask: u32) -> impl Iterator<Item = Harness> {
    homes::CATALOG.into_iter().filter(move |h| core::harness_effect_allowed(mask, *h).is_ok())
}
fn mcp_policy(config: &MachineConfig) -> Result<McpPolicy, ProfileError> {
    let hardened = matches!(config_posture(config)?, Posture::Hardened);
    Ok(McpPolicy::from_environments(config.raw().get("environments"), hardened))
}
/// `HW-PARITY-002` (E2): an applicable `class: "system"` module of a transitive, unwaived member
/// refuses under `transitive_system_modules: error` (the hardened default) and is reported as
/// `context_system_module_dropped` under `drop`; system modules never enter the monolithic file.
fn admit_system_modules(
    config: &MachineConfig,
    lock: &ContextLock,
    packages: &BTreeMap<String, ContextPackage>,
    mask: u32,
) -> Result<Vec<String>, ProfileError> {
    let invalid = || refusal(CoreError::InvalidKnobValue, "environments.transitive_system_modules must be \"drop\" or \"error\"");
    let policy = TransitiveSystemPolicy::from_config(config.raw()).map_err(|_| invalid())?;
    let (precedence, waivers) = (lock.precedence.clone().unwrap_or_default(), context::system_module_waivers(config.raw()));
    let mut dropped = BTreeSet::new();
    for h in enabled_harnesses(mask) {
        let check = |policy| context::check_system_modules_with_waivers(lock, &precedence, h, packages, policy, &waivers);
        match check(policy) {
            Ok(list) => dropped.extend(list.into_iter().map(|(m, p)| format!("context_system_module_dropped: {m} {p}"))),
            Err(WireError::InvalidKnobValue) if policy == TransitiveSystemPolicy::Error => {
                let (member, path) = check(TransitiveSystemPolicy::Drop)?.into_iter().next().unwrap_or_default();
                let detail = format!(
                    "context_system_module_transitive: transitive package '{member}' declares system module '{path}' for {}",
                    h.canonical()
                );
                return Err(refusal(CoreError::HardenedFloorViolation, detail));
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(dropped.into_iter().collect())
}
pub fn credential_stores(config: &MachineConfig, name: &str) -> BTreeMap<String, String> {
    per_harness(config, "credential_store", name)
}
pub fn isolations(config: &MachineConfig, name: &str) -> BTreeMap<String, String> {
    per_harness(config, "isolation", name)
}
/// `environments.<knob>.<profile|*>.<harness>`: the profile entry wins over `*` per harness.
fn per_harness(config: &MachineConfig, knob: &str, name: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let all = config.raw().get("environments").and_then(|v| v.get(knob));
    for selector in ["*", name] {
        for (h, value) in all.and_then(|a| a.get(selector)).and_then(Value::as_object).into_iter().flatten() {
            if let Some(value) = value.as_str() {
                out.insert(h.clone(), value.into());
            }
        }
    }
    out
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicationTarget {
    /// Confined paths relative to the managed root, independent of current masks.
    path: String,
    source: Option<String>,
    /// A recorded credential passthrough path: its symlink is hashed and moved as itself.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    link: bool,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    name: String,
    enabled_mask: u32,
    committed: bool,
    preimages: BTreeMap<String, Option<String>>,
    #[serde(default)]
    targets: BTreeMap<String, PublicationTarget>,
}
impl ProfileManager {
    /// Live managed surfaces and passthrough links (removed unless republished) plus, with a
    /// `stage`, every staged entry: context, marker, Claude settings, seeds, skills and links.
    fn publication_targets(
        &self,
        name: &str,
        mask: u32,
        stage: Option<&Path>,
    ) -> Result<BTreeMap<String, PublicationTarget>, ProfileError> {
        ProfileId::parse(name)?;
        let mut targets = BTreeMap::new();
        let mut add = |path: String, source: Option<String>, link: bool| {
            targets.insert(sha256_hex(path.as_bytes()), PublicationTarget { path, source, link });
        };
        for file in ["lock.json", "metadata.json"] {
            add(format!("profiles/{name}/{file}"), stage.map(|_| format!("profile/{file}")), false);
        }
        let old_skills: BTreeSet<_> = if self
            .home
            .join("profiles")
            .join(name)
            .join("lock.json")
            .try_exists()?
        {
            self.load_lock(name)?
                .members
                .into_iter()
                .filter(|m| m.kind == "skill")
                .map(|m| m.name)
                .collect()
        } else {
            BTreeSet::new()
        };
        for h in homes::CATALOG {
            match core::harness_effect_allowed(mask, h) {
                Ok(()) => {}
                Err(CoreError::HarnessDisabled) => continue,
                Err(e) => return Err(e.into()),
            }
            let harness = h.canonical();
            let base = format!("environments/{name}/{harness}");
            let home = self.home.join(&base);
            for path in homes::managed_paths(&home, h, &old_skills)? {
                add(format!("{base}/{path}"), None, false);
            }
            let mut links: BTreeSet<String> = homes::live_links(&home)?.into_iter().collect();
            for path in &links {
                add(format!("{base}/{path}"), None, true);
            }
            let Some(stage) = stage else { continue };
            let staged = stage.join("environment").join(harness);
            links.extend(homes::live_links(&staged)?);
            let (context, skills) = homes::layout(h);
            let seeds = [context, ".agent-environment.json", "settings.json", ".claudememory.json", ".claude.json", "config.toml"];
            let mut paths: BTreeSet<String> = seeds.into_iter().map(str::to_owned).chain(links.iter().cloned()).collect();
            if staged.join(skills).is_dir() {
                for entry in fs::read_dir(staged.join(skills))? {
                    let entry = entry?.file_name().into_string().map_err(|_| ProfileError::Invalid("staged skill name"))?;
                    paths.insert(format!("{skills}/{entry}"));
                }
            }
            for path in paths.into_iter().filter(|p| fs::symlink_metadata(staged.join(p)).is_ok()) {
                let link = links.contains(&path);
                add(format!("{base}/{path}"), Some(format!("environment/{harness}/{path}")), link);
            }
        }
        Ok(targets)
    }
    fn preimage(path: &Path, link: bool) -> Result<Option<String>, ProfileError> {
        if link && fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
            use std::os::unix::ffi::OsStrExt;
            let parent = path.parent().ok_or(ProfileError::Invalid("link parent"))?;
            directory(parent, false)?;
            return Ok(Some(format!("link:{}", sha256_hex(fs::read_link(path)?.as_os_str().as_bytes()))));
        }
        reject_symlinks(path)?;
        if !path.try_exists()? {
            return Ok(None);
        }
        let files = if path.is_dir() {
            homes::read_surface_tree(path)?
        } else {
            BTreeMap::from([("file".into(), read_file(path)?)])
        };
        Ok(Some(tree_hash(&files, 2)?))
    }
    fn preimages(
        &self,
        targets: &BTreeMap<String, PublicationTarget>,
    ) -> Result<BTreeMap<String, Option<String>>, ProfileError> {
        targets
            .iter()
            .map(|(key, target)| Ok((key.clone(), Self::preimage(&self.home.join(&target.path), target.link)?)))
            .collect()
    }
    fn publish(
        &self,
        name: &str,
        mask: u32,
        targets: BTreeMap<String, PublicationTarget>,
        preimages: BTreeMap<String, Option<String>>,
    ) -> Result<(), ProfileError> {
        let stage = self.home.join(".publication");
        private_dir(&stage.join("backup"))?;
        private_dir(&stage.join("graveyard"))?;
        // Persist every staged directory before making the journal visible.
        fn sync_tree(path: &Path) -> Result<(), ProfileError> {
            for entry in fs::read_dir(path)? {
                let entry = entry?;
                if entry.file_type()?.is_dir() {
                    sync_tree(&entry.path())?;
                }
            }
            sync_dir(path)
        }
        sync_tree(&stage)?;
        let staged = core::begin_staged_publication(true, preimages == self.preimages(&targets)?)?;
        let mut journal = Journal {
            name: name.into(),
            enabled_mask: mask,
            committed: false,
            preimages,
            targets,
        };
        atomic_write(
            &self.home.join(".publication.json"),
            &json_ccj::canonical(&journal)?,
        )?;
        let result = (|| {
            for (key, target) in &journal.targets {
                let path = self.home.join(&target.path);
                core::commit_staged_publication(
                    staged,
                    journal.preimages.get(key) == Some(&Self::preimage(&path, target.link)?),
                )?;
                if present(&path, target.link)? {
                    rename_entry(&path, &stage.join("backup").join(key), target.link)?;
                }
                if let Some(source) = &target.source {
                    rename_entry(&stage.join(source), &path, target.link)?;
                }
            }
            core::commit_staged_publication(staged, true)?;
            journal.committed = true;
            atomic_write(
                &self.home.join(".publication.json"),
                &json_ccj::canonical(&journal)?,
            )?;
            self.recover()
        })();
        if result.is_err() {
            self.recover()?;
        }
        result
    }
    /// Recover an interrupted rename journal before any profile mutation.
    pub fn recover_publication(&self) -> Result<(), ProfileError> {
        let _guard = self.guard()?;
        self.recover()
    }
    fn recover(&self) -> Result<(), ProfileError> {
        let stage = self.home.join(".publication");
        let path = self.home.join(".publication.json");
        reject_symlinks(&stage)?;
        if path.try_exists()? {
            let mut journal: Journal = json_ccj::decode(&read_file(&path)?)?;
            ProfileId::parse(&journal.name)?;
            // Old journals recover only their recorded keys, never a new mask.
            if journal.targets.is_empty() {
                for key in journal.preimages.keys() {
                    ProfileId::parse(key)?;
                    let target = if key == "profile" {
                        format!("profiles/{}", journal.name)
                    } else {
                        format!("environments/{}/{key}", journal.name)
                    };
                    journal.targets.insert(
                        key.clone(),
                        PublicationTarget {
                            path: target,
                            source: None,
                            link: false,
                        },
                    );
                }
            }
            let mut seen = BTreeSet::new();
            for (key, target) in &journal.targets {
                ProfileId::parse(key)?;
                RepoRelPath::parse(&target.path)?;
                let profile = format!("profiles/{}", journal.name);
                let environment = format!("environments/{}/", journal.name);
                if !(target.path == profile
                    || target.path.starts_with(&format!("{profile}/"))
                    || target.path.starts_with(&environment)
                    || target.path.starts_with("mcp-native-v1/ownership/"))
                    || !seen.insert(&target.path)
                {
                    return Err(ProfileError::Invalid("journal target path"));
                }
                if !journal.preimages.contains_key(key) {
                    return Err(ProfileError::Invalid("journal preimage"));
                }
            }
            let phase = core::recover_publication(if journal.committed {
                PublicationPhase::Committed
            } else {
                PublicationPhase::Staged
            });
            if matches!(phase, PublicationPhase::Recovered) {
                private_dir(&stage.join("graveyard"))?;
                for (key, target) in &journal.targets {
                    let (backup, link) = (stage.join("backup").join(key), target.link);
                    let target = self.home.join(&target.path);
                    if !link {
                        reject_symlinks(&backup)?;
                        reject_symlinks(&target)?;
                    }
                    if present(&backup, link)? {
                        if present(&target, link)? {
                            rename_entry(&target, &stage.join("graveyard").join(key), link)?;
                        }
                        rename_entry(&backup, &target, link)?;
                    } else if journal.preimages.get(key) == Some(&None) && present(&target, link)? {
                        rename_entry(&target, &stage.join("graveyard").join(key), link)?;
                    }
                }
            }
            fs::remove_file(&path)?;
            sync_dir(&self.home)?;
        }
        if stage.try_exists()? {
            fs::remove_dir_all(&stage)?;
            sync_dir(&self.home)?;
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::{CoreError, ProfileError, glob, glob_valid, read_file, reject_symlinks};
    use std::{fs, os::unix::fs::{PermissionsExt, symlink}};

    #[test]
    fn reject_symlinks_and_read_file_refuse_symlinks_and_traverse_search_only_parent()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir_in(fs::canonicalize(std::env::temp_dir())?)?;
        let parent = root.path().join("restricted-parent");
        let child = parent.join("seat-a");
        fs::create_dir_all(&child)?;
        let leaf = child.join("launch.json");
        fs::write(&leaf, b"{\"ok\":true}\n")?;
        let link_leaf = child.join("link.json");
        symlink(&leaf, &link_leaf)?;
        let link_dir = child.join("link-dir");
        symlink(&child, &link_dir)?;

        struct RestorePerm(std::path::PathBuf);
        impl Drop for RestorePerm {
            fn drop(&mut self) {
                let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
            }
        }
        let _guard = RestorePerm(parent.clone());

        #[cfg(target_os = "macos")]
        {
            // Execute-only (0o111) parent denies `readdir` (O_RDONLY) even for owner
            // while still permitting O_SEARCH traversal.
            fs::set_permissions(&parent, fs::Permissions::from_mode(0o111))?;
            assert!(
                fs::read_dir(&parent).is_err(),
                "0o111 parent must deny readdir"
            );
        }

        // Positive: reject_symlinks and read_file succeed across the restricted parent.
        reject_symlinks(&leaf)?;
        assert_eq!(read_file(&leaf)?, b"{\"ok\":true}\n");

        // Negative 1: leaf symlink fails closed with PathEscapeRefused.
        assert!(matches!(
            reject_symlinks(&link_leaf),
            Err(ProfileError::Core(CoreError::PathEscapeRefused))
        ));
        assert!(read_file(&link_leaf).is_err());

        // Negative 2: ancestor symlink fails closed with PathEscapeRefused.
        assert!(matches!(
            reject_symlinks(&link_dir.join("launch.json")),
            Err(ProfileError::Core(CoreError::PathEscapeRefused))
        ));
        assert!(matches!(
            read_file(&link_dir.join("launch.json")),
            Err(ProfileError::Core(CoreError::PathEscapeRefused))
        ));
        Ok(())
    }
    fn chars(text: &str) -> Vec<char> {
        text.chars().collect()
    }
    fn matches(pattern: &str, text: &str) -> bool {
        glob_valid(&chars(pattern)) && glob(&chars(pattern), &chars(text))
    }

    // Claim (P1, Go `filepath.Match`): `source:` globs support classes, ranges, `^` negation (`!`
    // is a literal character inside `[...]`, matching Go `filepath.Match`), and `\` escapes per
    // character; `*`/`?` never cross `/` (a class may match it, as in Go); and Go's
    // `ErrBadPattern` cases are malformed. Each operator has a non-matching counterpart.
    #[test]
    fn source_globs_follow_the_go_match_grammar() {
        for (pattern, text) in [
            ("example.com/team/[ab]", "example.com/team/a"),
            ("example.com/team/[a-c]x", "example.com/team/bx"),
            ("example.com/team/[!a]", "example.com/team/!"),
            ("example.com/team/[!a]", "example.com/team/a"),
            ("example.com/team/[^a]", "example.com/team/b"),
            ("example.com/\\*", "example.com/*"),
            ("example.com/*/r", "example.com/t/r"),
            ("a[/]b", "a/b"),
            ("ex?mple", "example"),
            ("[\\]]", "]"),
            ("[a\\-z]", "-"),
            ("[!]", "!"),
        ] {
            assert!(matches(pattern, text), "{pattern} vs {text}");
        }
        for (pattern, text) in [
            ("example.com/team/[ab]", "example.com/team/c"),
            ("example.com/team/[ab]", "example.com/team/ab"),
            ("example.com/team/[!a]", "example.com/team/b"),
            ("example.com/team/[^a]", "example.com/team/a"),
            ("example.com/\\*", "example.com/x"),
            ("example.com/*", "example.com/t/r"),
            ("ex?mple", "ex/mple"),
            ("[a-c]", "d"),
            ("[a\\-z]", "m"),
        ] {
            assert!(!matches(pattern, text), "{pattern} vs {text}");
        }
        for bad in ["[", "[]", "[]a]", "[a", "[a-", "[-a]", "a\\", "[^]"] {
            assert!(!glob_valid(&chars(bad)), "{bad}");
        }
    }
}
