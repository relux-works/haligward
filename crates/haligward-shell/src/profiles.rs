//! Profile closure resolution, content-addressed storage and journaled publication.
#![forbid(unsafe_code)]
use crate::{ShellError, config_store::ConfigStore, gitops, homes, providers::ProviderRunner};
use haligward_core::{self as core, CoreError, ObservationKind, Posture, PublicationPhase, SkillRuntimeMode};
use haligward_wire::{
    WireError,
    config::MachineConfig,
    context::{
        self, ContextLock, ContextManifest, FileSelection, LockMember, Precedence,
        QuickValidateExit, SkillFile, SkillFilter,
    },
    ident::{ProfileId, RepoRelPath, SourceId},
    json_ccj::{self, sha256_hex, tree_hash},
    providers_wire::{RuntimeCapabilities, RuntimeInterpreter, SkillMode, SkillRuntimeExecRequest, SkillRuntimeExecResponse},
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
fn refusal(error: CoreError, detail: impl Into<String>) -> ProfileError {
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
    let mut dir = Descriptor(open(
        Path::new("/"),
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
        Mode::empty(),
    )?);
    let mut owned = false;
    for component in absolute.components() {
        let part = match component {
            std::path::Component::RootDir | std::path::Component::CurDir => continue,
            std::path::Component::Normal(part) => Path::new(part),
            _ => return Err(CoreError::PathEscapeRefused.into()),
        };
        let mut flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW;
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
        let next = Descriptor(openat(Some(dir.0), part, flags, Mode::empty())?);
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
fn open_regular(path: &Path, create: bool) -> Result<File, ProfileError> {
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
    let fd = Descriptor(openat(
        Some(dir.0),
        name,
        flags | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK,
        Mode::from_bits_truncate(0o600),
    )?);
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
    let allowed = raw
        .get("allowed_sources")
        .and_then(Value::as_array)
        .is_some_and(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .any(|prefix| source.matches_prefix(prefix))
        });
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
    let resolved = gitops::resolve_commit(&repo, reference)?;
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
}
impl Closure<'_> {
    fn visit(
        &mut self,
        home: &Path,
        expected_name: Option<&str>,
        pin: Pin<'_>,
        consumer: Option<&str>,
        requirement: &Value,
    ) -> Result<String, ProfileError> {
        let Pin {
            directory,
            source,
            commit,
            repo,
        } = pin;
        if let Some(expected) = expected_name {
            ProfileId::parse(expected)?;
            let key = format!("context:{expected}");
            if self.active.contains(&key) {
                core::check_cycle_detected(0, 1)?;
            }
            self.edges += u32::from(consumer.is_some());
            core::admit_member_pin(
                source == &self.source,
                0,
                0,
                u64::from(source != &self.source),
                u64::from(commit != self.commit),
                (self.members.len() + self.active.len() + 1) as u32,
                self.edges,
            )?;
            if let Some(member) = self.members.get_mut(&key) {
                if member.lock.source != source.as_str()
                    || member.lock.commit != commit
                    || member.lock.directory != directory
                {
                    return Err(CoreError::SameRepoCommitMismatch.into());
                }
                if let Some(parent) = consumer {
                    member.lock.required_by.push(parent.into());
                    member.lock.required_by.sort();
                    member.lock.required_by.dedup();
                }
                return Ok(expected.to_owned());
            }
        } else {
            core::admit_member_pin(
                source == &self.source,
                0,
                0,
                u64::from(source != &self.source),
                u64::from(commit != self.commit),
                (self.members.len() + self.active.len() + 1) as u32,
                self.edges,
            )?;
        }
        let files: BTreeMap<_, _> = gitops::extract_tree_files(repo, commit, directory)?
            .into_iter()
            .map(|(p, b)| (p.to_string(), b))
            .collect();
        let manifest = ContextManifest::parse(
            files
                .get("agent-context.json")
                .ok_or(ProfileError::Invalid("agent-context.json missing"))?,
        )?;
        let root = consumer.is_none();
        core::check_non_root_weights(root, manifest.raw().get("weights").is_some())?;
        manifest.validate_root(root)?;
        let name = value_string(manifest.raw(), "name", "agent-context.json")?.to_owned();
        ProfileId::parse(&name)?;
        if let Some(expected) = expected_name
            && name != expected
        {
            return Err(ProfileError::Invalid("context name mismatch"));
        }
        let key = format!("context:{name}");
        if self.active.contains(&key) {
            core::check_cycle_detected(0, 1)?;
        }
        self.active.insert(key.clone());
        if root {
            self.weights = manifest.raw().get("weights").cloned().unwrap_or(json!({}));
        }
        let raw = manifest.raw().clone();
        if let Some(requires) = raw.get("requires").and_then(Value::as_object) {
            for (family, declarations) in requires {
                for (child, declaration) in declarations
                    .as_object()
                    .ok_or(ProfileError::Invalid("requires"))?
                {
                    let same = declaration
                        .get("git")
                        .and_then(Value::as_str)
                        .is_none_or(|s| s == "self");
                    let child_directory = declaration
                        .get("directory")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    if let Some(tag) = declaration.get("tag") {
                        if !tag
                            .as_str()
                            .is_some_and(|value| value.starts_with("refs/tags/"))
                        {
                            return Err(ProfileError::Invalid("tag requires refs/tags/"));
                        }
                        if declaration.get("revision").is_some() {
                            return Err(ProfileError::Invalid("ambiguous revision and tag"));
                        }
                    }

                    let (child_source, child_commit, child_repo) = if same {
                        if let Some(selected) = declaration
                            .get("revision")
                            .or_else(|| declaration.get("tag"))
                        {
                            let selected = gitops::resolve_commit(
                                repo,
                                selected.as_str().ok_or(ProfileError::Invalid("ref"))?,
                            )?;
                            if selected.commit != commit {
                                return Err(CoreError::SameRepoCommitMismatch.into());
                            }
                        }
                        if declaration.get("range").is_some() {
                            return Err(ProfileError::Invalid("relative ranges unsupported"));
                        }
                        (source.clone(), commit.to_owned(), repo.to_owned())
                    } else {
                        let url = value_string(declaration, "git", "requires declaration")?;
                        let id = SourceId::parse(url)?;
                        let reference = declaration
                            .get("revision")
                            .or_else(|| declaration.get("tag"))
                            .and_then(Value::as_str)
                            .ok_or(ProfileError::Invalid("explicit revision or tag required"))?;
                        let (repo, pin) =
                            open_source(home, url, &id, reference, &self.request.config)?;
                        (id, pin, repo)
                    };
                    match family.as_str() {
                        "contexts" => {
                            self.visit(
                                home,
                                Some(child),
                                Pin {
                                    directory: child_directory,
                                    source: &child_source,
                                    commit: &child_commit,
                                    repo: &child_repo,
                                },
                                Some(&name),
                                declaration,
                            )?;
                        }
                        "skills" => self.skill(
                            child,
                            Pin {
                                directory: child_directory,
                                source: &child_source,
                                commit: &child_commit,
                                repo: &child_repo,
                            },
                            &name,
                            declaration,
                        )?,
                        _ => {
                            return Err(ProfileError::Invalid(
                                "MCP materialization requires a provider",
                            ));
                        }
                    }
                }
            }
        }
        let weight = self
            .weights
            .get(&name)
            .and_then(Value::as_i64)
            .or_else(|| requirement.get("weight").and_then(Value::as_i64))
            .or_else(|| raw.get("weight").and_then(Value::as_i64))
            .unwrap_or(0);
        let member = LockMember {
            kind: "context".into(),
            name: name.clone(),
            source: source.to_string(),
            directory: directory.into(),
            version: value_string(&raw, "version", "agent-context.json")?.into(),
            commit: commit.into(),
            state_sha256: String::new(),
            weight,
            required_by: consumer.into_iter().map(str::to_owned).collect(),
            overlay: false,
        };
        self.active.remove(&key);
        self.members.insert(
            key,
            Member {
                lock: member,
                files,
                manifest: raw,
            },
        );
        Ok(name)
    }
    fn skill(
        &mut self,
        name: &str,
        pin: Pin<'_>,
        consumer: &str,
        declaration: &Value,
    ) -> Result<(), ProfileError> {
        ProfileId::parse(name)?;
        let Pin {
            directory,
            source,
            commit,
            repo,
        } = pin;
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
impl ProfileManager {
    pub fn new(home: impl Into<PathBuf>) -> Self {
        Self { home: home.into(), store: None }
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
            .map_err(|_| ProfileError::Invalid("profile publication busy"))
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
        let (repo, commit) =
            open_source(&self.home, &req.source, &source, &req.ref_spec, &req.config)?;
        let mut closure = Closure {
            request: &req,
            store: self.store.as_ref(),
            source: source.clone(),
            commit: commit.clone(),
            members: BTreeMap::new(),
            active: BTreeSet::new(),
            edges: 0,
            weights: json!({}),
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
            },
            None,
            &json!({}),
        )?;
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
        let root_context = self.compose(&lock, &metadata)?;
        let skills = self.skills(&lock, &metadata)?;
        let planned = self.publication_targets(&req.name, req.enabled_mask, Some(&lock))?;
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
        let stage = self.home.join(".publication");
        reject_symlinks(&stage)?;
        private_dir(&stage)?;
        atomic_write(&stage.join("profile/lock.json"), &lock_bytes)?;
        atomic_write(
            &stage.join("profile/metadata.json"),
            &json_ccj::canonical(&metadata)?,
        )?;
        let credential_stores = credential_stores(&req.config, &req.name);
        homes::materialize_managed_homes(
            &stage.join("environment"),
            &req.name,
            &lock,
            &root_context,
            &skills,
            req.enabled_mask,
            &credential_stores,
        )?;
        self.publish(&req.name, req.enabled_mask, targets, preimages)?;
        Ok(InstallReport {
            name: req.name,
            lock,
            lock_sha256: hash,
            emitted_order: order.iter().map(|m| m.name.clone()).collect(),
            skill_commands,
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
                    gitops::resolve_commit(repo, reference).is_ok_and(|resolved| {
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
                    String::new()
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
    fn compose(&self, lock: &ContextLock, metadata: &Metadata) -> Result<Vec<u8>, ProfileError> {
        let precedence = lock.precedence.clone().unwrap_or_default();
        let mut rendered =
            context::render_root_context_v2(lock, &lock.hash()?, &precedence)?.into_bytes();
        let (winner, placement) = precedence.rules()?;
        for member in context::emitted_order(&lock.members, winner, placement)? {
            let files = self.read_store(
                metadata
                    .stores
                    .get(&format!("context:{}", member.name))
                    .ok_or(ProfileError::Invalid("context store missing"))?,
            )?;
            let manifest = ContextManifest::parse(
                files
                    .get("agent-context.json")
                    .ok_or(ProfileError::Invalid("context manifest missing"))?,
            )?;
            if let Some(modules) = manifest
                .raw()
                .get("context")
                .and_then(|v| v.get("modules"))
                .and_then(Value::as_array)
            {
                for module in modules {
                    let path = value_string(module, "path", "context.modules")?;
                    RepoRelPath::parse(path)?;
                    let bytes = files
                        .get(&format!("context/{path}"))
                        .or_else(|| files.get(path))
                        .ok_or_else(|| {
                            ProfileError::Detail(format!(
                                "context '{}' missing module '{path}'",
                                member.name
                            ))
                        })?;
                    rendered.push(b'\n');
                    rendered.extend(bytes);
                    if rendered.last() != Some(&b'\n') {
                        rendered.push(b'\n');
                    }
                }
            }
        }
        Ok(rendered)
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
    pub fn compose_profile(&self, name: &str) -> Result<Vec<u8>, ProfileError> {
        let (l, m) = self.load(name)?;
        self.compose(&l, &m)
    }
    pub fn profile_status(&self, name: &str) -> Result<ProfileStatus, ProfileError> {
        let (lock, metadata) = self.load(name)?;
        let expected_context = self.compose(&lock, &metadata)?;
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
            use haligward_wire::ident::HarnessExt;
            let h = core::Harness::parse(&inspection.harness)?;
            core::harness_effect_allowed(metadata.enabled_mask, h)?;
            let home = env_root.join(&inspection.harness);
            let (context_path, skills_path) = homes::layout(h);
            if !read_file(&home.join(context_path)).is_ok_and(|bytes| bytes == expected_context) {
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
            use haligward_wire::ident::HarnessExt;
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
            } else {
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
                edges.push(json!({"from":parent_id,"to":node_id,"kind":if m.kind=="skill"{"requires-skill"}else{"requires-context"},"order":index}));
            }
        }
        let mut environments = Vec::new();
        for h in homes::CATALOG {
            if core::harness_effect_allowed(enabled_mask, h).is_ok() {
                use haligward_wire::ident::HarnessExt;
                environments.push(h.canonical());
            }
        }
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
pub(crate) fn credential_stores(config: &MachineConfig, name: &str) -> BTreeMap<String, String> {
    let mut stores = BTreeMap::new();
    if let Some(all) = config
        .raw()
        .get("environments")
        .and_then(|v| v.get("credential_store"))
    {
        for selector in ["*", name] {
            if let Some(entries) = all.get(selector).and_then(Value::as_object) {
                for (h, value) in entries {
                    if let Some(value) = value.as_str() {
                        stores.insert(h.clone(), value.into());
                    }
                }
            }
        }
    }
    stores
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicationTarget {
    /// Confined paths relative to the managed root, independent of current masks.
    path: String,
    source: Option<String>,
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
    fn publication_targets(
        &self,
        name: &str,
        mask: u32,
        planned: Option<&ContextLock>,
    ) -> Result<BTreeMap<String, PublicationTarget>, ProfileError> {
        ProfileId::parse(name)?;
        let mut targets = BTreeMap::new();
        let mut add = |path: String, source: Option<String>| {
            targets.insert(
                sha256_hex(path.as_bytes()),
                PublicationTarget { path, source },
            );
        };
        for file in ["lock.json", "metadata.json"] {
            add(
                format!("profiles/{name}/{file}"),
                planned.map(|_| format!("profile/{file}")),
            );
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
            use haligward_wire::ident::HarnessExt;
            let harness = h.canonical();
            let base = format!("environments/{name}/{harness}");
            let home = self.home.join(&base);
            for path in homes::managed_paths(&home, h, &old_skills)? {
                add(format!("{base}/{path}"), None);
            }
            if let Some(lock) = planned {
                let (context, skills) = homes::layout(h);
                let mut paths = vec![context.to_owned(), ".agent-environment.json".into()];
                if matches!(h, core::Harness::ClaudeCode) {
                    paths.extend(["settings.json".into(), ".claudememory.json".into()]);
                }
                paths.extend(
                    lock.members
                        .iter()
                        .filter(|m| m.kind == "skill")
                        .map(|m| format!("{skills}/{}", m.name)),
                );
                for path in paths {
                    add(
                        format!("{base}/{path}"),
                        Some(format!("environment/{harness}/{path}")),
                    );
                }
            }
        }
        Ok(targets)
    }
    fn preimage(path: &Path) -> Result<Option<String>, ProfileError> {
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
            .map(|(key, target)| Ok((key.clone(), Self::preimage(&self.home.join(&target.path))?)))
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
                    journal.preimages.get(key) == Some(&Self::preimage(&path)?),
                )?;
                if path.try_exists()? {
                    durable_rename(&path, &stage.join("backup").join(key))?;
                }
                if let Some(source) = &target.source {
                    durable_rename(&stage.join(source), &path)?;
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
                    || target.path.starts_with(&environment))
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
                    let backup = stage.join("backup").join(key);
                    let target = self.home.join(&target.path);
                    reject_symlinks(&backup)?;
                    reject_symlinks(&target)?;
                    if backup.try_exists()? {
                        if target.try_exists()? {
                            durable_rename(&target, &stage.join("graveyard").join(key))?;
                        }
                        durable_rename(&backup, &target)?;
                    } else if journal.preimages.get(key) == Some(&None) && target.try_exists()? {
                        durable_rename(&target, &stage.join("graveyard").join(key))?;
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
