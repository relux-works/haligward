//! Lossless configuration snapshots and transactional edits over the core policy gates.
use crate::{
    Result,
    fs_safe::{self, Observation},
};
use haligward_core::{
    CoreError, Harness, KnobKind, Posture, ProfileSelKind, ProviderRole, knob, policy,
};
use haligward_wire::{
    WireError,
    config::{MachineConfig, SystemConfig},
    ident::{HarnessExt, ProfileId, SourceId},
    json_ccj,
    knob::{KnobAddress, KnobValue, ProfileSel, parse_knob_value, render_knob_path},
    providers_wire::ProviderEntry,
};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

pub const SYSTEM_CONFIG_PATH: &str = "/etc/haligward/config.json";
const SYSTEM_ENV: [&str; 3] = [
    "HALIGWARD_SYSTEM_CONFIG",
    "ARCHON_SYSTEM_CONFIG",
    "CURATOR_SYSTEM_CONFIG",
];

#[derive(Debug, Clone)]
pub struct ConfigPaths {
    pub home_dir: PathBuf,
    pub config_path: Option<PathBuf>,
    /// Explicit embedding/test seam; never sourced from an environment variable.
    pub system_config_path: PathBuf,
}
impl ConfigPaths {
    pub fn new(home_dir: impl Into<PathBuf>, config_path: Option<PathBuf>) -> Self {
        Self {
            home_dir: home_dir.into(),
            config_path,
            system_config_path: SYSTEM_CONFIG_PATH.into(),
        }
    }
    pub fn write_path(&self) -> PathBuf {
        self.config_path
            .clone()
            .unwrap_or_else(|| self.home_dir.join(".haligward/config.json"))
    }
    pub fn read_paths(&self) -> Vec<PathBuf> {
        match &self.config_path {
            Some(p) => vec![p.clone()],
            None => [".haligward", ".archon", ".curator"]
                .iter()
                .map(|p| self.home_dir.join(p).join("config.json"))
                .collect(),
        }
    }
}
#[derive(Debug, Clone)]
pub struct ConfigStore {
    pub paths: ConfigPaths,
}
#[derive(Debug, Clone)]
pub struct LoadedConfig {
    pub user_raw: Value,
    pub effective: MachineConfig,
    pub system_locks: Vec<String>,
    /// Includes absent discovery candidates and the destination, not only the selected source.
    pub preimage_sha256: BTreeMap<PathBuf, Option<String>>,
    pub source_path: Option<PathBuf>,
    system_raw: Value,
}
impl LoadedConfig {
    pub fn posture(&self) -> Posture {
        posture(self.effective.raw())
    }
}
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct EditOutcome {
    pub user_raw: Value,
    pub effective: MachineConfig,
    pub source_path: PathBuf,
}
#[derive(Debug, Clone)]
pub enum ConfigOp {
    SetEnv(KnobAddress, KnobValue),
    UnsetEnv(KnobAddress),
    SetSourceSigners(SourceId, Value),
    UnsetSourceSigner(SourceId),
    SetCredentialStore(ProfileSel, Harness, String),
    UnsetCredentialStore(ProfileSel, Harness),
    SetRuntime {
        harness: Harness,
        enabled: Option<bool>,
        binary: Option<String>,
        credential_store: Option<String>,
        notes: Option<String>,
    },
    UnsetRuntime(Harness),
    SetProvider(ProviderRole, ProviderEntry),
    UnsetProvider(ProviderRole),
    SetTop(String, Value),
    UnsetTop(String),
    SetStartupVerification(u8),
    UseProfile(String),
}

pub fn posture(raw: &Value) -> Posture {
    if raw.get("security_posture").and_then(Value::as_str) == Some("hardened") {
        Posture::Hardened
    } else {
        Posture::Permissive
    }
}
fn schema(raw: &Value) -> Result<u16> {
    raw.get("schema_version")
        .and_then(Value::as_u64)
        .and_then(|n| u16::try_from(n).ok())
        .ok_or_else(|| WireError::UnsupportedSchemaVersion.into())
}
fn at<'a>(raw: &'a Value, path: &[String]) -> Option<&'a Value> {
    path.iter().try_fold(raw, |v, key| v.get(key))
}
fn put(raw: &mut Value, path: &[String], value: Option<Value>) -> Result<()> {
    let Some((key, rest)) = path.split_first() else {
        return Err(WireError::UnknownKnob.into());
    };
    let obj = raw.as_object_mut().ok_or(WireError::InvalidKnobValue)?;
    if rest.is_empty() {
        if let Some(value) = value {
            obj.insert(key.clone(), value);
        } else {
            obj.remove(key);
        }
    } else if value.is_some() {
        put(
            obj.entry(key.clone()).or_insert_with(|| json!({})),
            rest,
            value,
        )?;
    } else if let Some(child) = obj.get_mut(key) {
        put(child, rest, None)?;
    }
    Ok(())
}
fn segments(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| (*s).to_owned()).collect()
}
fn lock_path(key: &str) -> Vec<String> {
    key.split('.').map(str::to_owned).collect()
}
fn overlaps(a: &[String], b: &[String]) -> bool {
    a.starts_with(b) || b.starts_with(a)
}
fn merge(base: &mut Value, overlay: &Value) {
    if let (Some(a), Some(b)) = (base.as_object_mut(), overlay.as_object()) {
        for (k, v) in b {
            if let Some(prev) = a.get_mut(k) {
                merge(prev, v);
            } else {
                a.insert(k.clone(), v.clone());
            }
        }
    } else {
        *base = overlay.clone();
    }
}
fn merged(user: &Value, system: &Value, locks: &[String]) -> Result<MachineConfig> {
    let present = system.get("schema_version").is_some();
    let effective_posture = policy::effective_posture(
        posture(user),
        schema(user)?,
        present,
        posture(system),
        locks.iter().any(|s| s == "security_posture"),
    );
    policy::evaluate_system_path_override(
        effective_posture,
        SYSTEM_ENV.iter().any(|key| std::env::var_os(key).is_some()),
    )?;
    let user_signers = user.pointer("/environments/require_source_signers");
    policy::evaluate_require_signers(
        effective_posture,
        user_signers.is_some(),
        user_signers.and_then(Value::as_bool).unwrap_or(false),
    )?;
    let mut raw = system.clone();
    if let Some(obj) = raw.as_object_mut() {
        obj.remove("locked");
    }
    merge(&mut raw, user);
    for key in locks {
        let path = lock_path(key);
        put(&mut raw, &path, at(system, &path).cloned())?;
    }
    let version = schema(user)?.max(if present { schema(system)? } else { 1 });
    put(
        &mut raw,
        &segments(&["schema_version"]),
        Some(json!(version)),
    )?;
    put(
        &mut raw,
        &segments(&["security_posture"]),
        Some(json!(match effective_posture {
            Posture::Hardened => "hardened",
            Posture::Permissive => "permissive",
        })),
    )?;
    let explicit = raw.pointer("/environments/require_source_signers");
    let required = policy::evaluate_require_signers(
        effective_posture,
        explicit.is_some(),
        explicit.and_then(Value::as_bool).unwrap_or(false),
    )?;
    put(
        &mut raw,
        &segments(&["environments", "require_source_signers"]),
        Some(json!(required)),
    )?;
    // Resolve old mirror disagreement without changing the lossless user document.
    for index in 0..4 {
        let harness = haligward_core::homes_txn::harness_from_index(index)?;
        let authority = segments(&["environments", "credential_store", "*", harness.canonical()]);
        let mirror = segments(&["runtimes", harness.canonical(), "credential_store"]);
        if let Some(value) = at(&raw, &authority).cloned() {
            put(&mut raw, &mirror, Some(value))?;
        } else if let Some(value) = at(&raw, &mirror).cloned() {
            put(&mut raw, &authority, Some(value))?;
        }
    }
    Ok(MachineConfig::parse(&json_ccj::canonical(&raw)?)?)
}

impl ConfigStore {
    pub fn new(paths: ConfigPaths) -> Self {
        Self { paths }
    }
    pub fn load_effective(&self) -> Result<LoadedConfig> {
        let mut preimages = BTreeMap::new();
        let mut source_path = None;
        let mut user_raw = json!({"schema_version":1,"skills_root":self.paths.home_dir.join(".haligward/skills"),"projects":{}});
        for path in self.paths.read_paths() {
            match fs_safe::read_state_observation(&path) {
                Observation::Present(bytes) => {
                    preimages.insert(path.clone(), Some(json_ccj::sha256_hex(&bytes)));
                    if source_path.is_none() {
                        user_raw = MachineConfig::parse(&bytes)?.raw().clone();
                        source_path = Some(path);
                    }
                }
                Observation::Absent => {
                    preimages.insert(path, None);
                }
                Observation::Unavailable(_) => return Err(CoreError::ConfigUnavailable.into()),
            }
            // Lower-priority legacy files are irrelevant once a source is selected.
            if source_path.is_some() {
                break;
            }
        }
        let path = &self.paths.system_config_path;
        let (system_raw, digest) = match fs::symlink_metadata(path) {
            Err(e) if e.raw_os_error() == Some(nix::libc::ENOENT) => {
                policy::system_policy_gate(haligward_core::ObservationKind::Absent, false, false)?;
                (json!({}), None)
            }
            Err(_) => {
                policy::system_policy_gate(
                    haligward_core::ObservationKind::Unavailable,
                    false,
                    false,
                )?;
                return Err(CoreError::PolicyPathUntrusted.into());
            }
            Ok(meta) => {
                let obs = if meta.is_file() && !meta.file_type().is_symlink() {
                    haligward_core::ObservationKind::Present
                } else {
                    haligward_core::ObservationKind::Unavailable
                };
                policy::system_policy_gate(obs, meta.uid() == 0, meta.mode() & 0o022 != 0)?;
                let Observation::Present(bytes) = fs_safe::read_state_observation(path) else {
                    return Err(CoreError::PolicyPathUntrusted.into());
                };
                let after =
                    fs::symlink_metadata(path).map_err(|_| CoreError::PolicyPathUntrusted)?;
                policy::system_policy_gate(
                    haligward_core::ObservationKind::Present,
                    after.uid() == 0 && after.ino() == meta.ino() && after.dev() == meta.dev(),
                    after.mode() & 0o022 != 0,
                )?;
                let raw = SystemConfig::parse(&bytes)?.raw().clone();
                knob::validate_system_schema(schema(&raw)?)?;
                (raw, Some(json_ccj::sha256_hex(&bytes)))
            }
        };
        preimages.insert(path.clone(), digest);
        let system_locks = system_raw
            .get("locked")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect::<Vec<_>>();
        let effective = merged(&user_raw, &system_raw, &system_locks)?;
        Ok(LoadedConfig {
            user_raw,
            effective,
            system_locks,
            preimage_sha256: preimages,
            source_path,
            system_raw,
        })
    }
    pub fn verify_preimages(&self, loaded: &LoadedConfig) -> Result<()> {
        for (path, expected) in &loaded.preimage_sha256 {
            let current = match fs_safe::sha256_file_observation(path) {
                Observation::Present(digest) => Some(digest),
                Observation::Absent => None,
                Observation::Unavailable(_) => return Err(CoreError::ConfigPreimageChanged.into()),
            };
            if &current != expected {
                return Err(CoreError::ConfigPreimageChanged.into());
            }
        }
        // Content alone cannot detect a chmod/chown which invalidated system trust.
        if self
            .load_effective()
            .map_err(|_| CoreError::ConfigPreimageChanged)?
            .preimage_sha256
            != loaded.preimage_sha256
        {
            return Err(CoreError::ConfigPreimageChanged.into());
        }
        Ok(())
    }
    pub fn apply_edit(&self, op: ConfigOp, dry_run: bool) -> Result<EditOutcome> {
        let destination = self.paths.write_path();
        let parent = destination
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if !dry_run {
            fs_safe::ensure_private_dir(parent)?;
        }
        // A dry run locks the nearest existing directory without creating any files.
        let lock_parent = parent
            .ancestors()
            .find(|p| p.is_dir())
            .unwrap_or_else(|| Path::new("."));
        let _directory_lock = fs_safe::lock_directory(lock_parent)?;
        let loaded = self.load_effective()?;
        let user_raw = candidate(&loaded, op, dry_run)?;
        MachineConfig::parse(&json_ccj::canonical(&user_raw)?)?;
        let effective = merged(&user_raw, &loaded.system_raw, &loaded.system_locks)?;
        let outcome = EditOutcome {
            user_raw,
            effective,
            source_path: destination,
        };
        if !dry_run {
            self.commit_candidate(&loaded, &outcome)?;
        }
        Ok(outcome)
    }
    fn commit_candidate(&self, loaded: &LoadedConfig, outcome: &EditOutcome) -> Result<()> {
        let bytes = json_ccj::canonical(&outcome.user_raw)?;
        self.verify_preimages(loaded)?;
        fs_safe::atomic_write_file(&outcome.source_path, &bytes, 0o600)
    }
    pub fn show_env_configured(&self, address: Option<&KnobAddress>) -> Result<Value> {
        let loaded = self.load_effective()?;
        Ok(show_env(&loaded.user_raw, address))
    }
    pub fn show_env_effective(&self, address: Option<&KnobAddress>) -> Result<Value> {
        let loaded = self.load_effective()?;
        Ok(show_env(loaded.effective.raw(), address))
    }
    pub fn show_source_signers(&self, source: Option<SourceId>) -> Result<Value> {
        let addr = source
            .map(|source| KnobAddress::SourceSignersFor { source })
            .unwrap_or(KnobAddress::SourceSignersAll);
        self.show_env_effective(Some(&addr))
    }
    pub fn show_runtimes(&self) -> Result<Value> {
        Ok(self
            .load_effective()?
            .effective
            .raw()
            .get("runtimes")
            .cloned()
            .unwrap_or_else(|| json!({})))
    }
    pub fn show_providers(&self) -> Result<Value> {
        Ok(self
            .load_effective()?
            .effective
            .raw()
            .get("providers")
            .cloned()
            .unwrap_or_else(|| json!({})))
    }
    pub fn show_status(&self) -> Result<Value> {
        let loaded = self.load_effective()?;
        Ok(
            json!({"path":self.paths.write_path(),"source_path":loaded.source_path,"exists":loaded.source_path.is_some(),"schema_version":loaded.effective.0.schema_version(),"security_posture":loaded.effective.raw().get("security_posture"),"system_config_path":self.paths.system_config_path,"locked_keys":loaded.system_locks}),
        )
    }
}
fn show_env(raw: &Value, address: Option<&KnobAddress>) -> Value {
    let value = address
        .map(address_path)
        .map_or_else(|| raw.get("environments"), |p| at(raw, &p));
    match value {
        Some(value) => json!({"observation":"present","value":value}),
        None => json!({"observation":"absent"}),
    }
}
pub fn address_path(address: &KnobAddress) -> Vec<String> {
    let mut path = render_knob_path(address);
    if !matches!(
        address,
        KnobAddress::AllowedSources
            | KnobAddress::SecurityPosture
            | KnobAddress::Provider { .. }
            | KnobAddress::Runtime { .. }
            | KnobAddress::StartupVerification
    ) {
        path.insert(0, "environments".into());
    }
    path
}
fn kind(address: &KnobAddress) -> KnobKind {
    use KnobAddress::*;
    match address {
        SourceSignersAll => KnobKind::SourceSignersAll,
        SourceSignersFor { .. } => KnobKind::SourceSignersFor,
        RequireSourceSigners => KnobKind::RequireSourceSigners,
        AllowedSources => KnobKind::AllowedSources,
        SecurityPosture => KnobKind::SecurityPosture,
        CurrentProfile => KnobKind::CurrentProfile,
        McpPackageAllowlist => KnobKind::McpPackageAllowlist,
        PassableEnvNames => KnobKind::PassableEnvNames,
        OverlaysAllowed => KnobKind::OverlaysAllowed,
        Overlays { .. } => KnobKind::OverlaysFor,
        Permissions { .. } => KnobKind::PermissionsFor,
        Isolation { .. } => KnobKind::IsolationFor,
        CredentialStoreDefault { .. } => KnobKind::CredentialStoreDefault,
        CredentialStoreProfile { .. } => KnobKind::CredentialStoreProfile,
        NativeHome { .. } => KnobKind::NativeHomeFor,
        Provider { .. } => KnobKind::ProviderRoleEntry,
        Runtime { .. } => KnobKind::RuntimeEntry,
        StartupVerification => KnobKind::StartupVerification,
    }
}
pub fn knob_value(value: KnobValue) -> Result<Value> {
    Ok(match value {
        KnobValue::Boolean(v) => json!(v),
        KnobValue::String(v) => json!(v),
        KnobValue::Strings(v) => json!(v),
        KnobValue::Null => Value::Null,
        KnobValue::SourceSigners(v) | KnobValue::Overlays(v) | KnobValue::Runtime(v) => v,
        KnobValue::Provider(v) => serde_json::to_value(v)?,
        KnobValue::StartupVerification(v) => json!({"level":v}),
    })
}
fn credential_address(profile: ProfileSel, harness: Harness) -> KnobAddress {
    match profile {
        ProfileSel::Default => KnobAddress::CredentialStoreDefault { harness },
        ProfileSel::Named(profile) => KnobAddress::CredentialStoreProfile { profile, harness },
    }
}
pub const TOP_KEYS: &[&str] = &[
    "security_posture",
    "adapter_mode",
    "default_agents",
    "preferred_locale",
    "skills_root",
    "worktree_alias_pattern",
    "allowed_sources",
    "disable_builtin_registries",
    "audit",
    "audit_registries",
    "execution",
    "script_interpreters",
    "script_diagnostics_dir",
];
fn candidate(loaded: &LoadedConfig, op: ConfigOp, dry_run: bool) -> Result<Value> {
    let mut raw = loaded.user_raw.clone();
    let (address, value) = match op {
        ConfigOp::SetEnv(a, v) => (a, Some(knob_value(v)?)),
        ConfigOp::UnsetEnv(a) => (a, None),
        ConfigOp::SetSourceSigners(source, v) => {
            (KnobAddress::SourceSignersFor { source }, Some(v))
        }
        ConfigOp::UnsetSourceSigner(source) => (KnobAddress::SourceSignersFor { source }, None),
        ConfigOp::SetCredentialStore(p, h, v) => (credential_address(p, h), Some(json!(v))),
        ConfigOp::UnsetCredentialStore(p, h) => (credential_address(p, h), None),
        ConfigOp::SetRuntime {
            harness,
            enabled,
            binary,
            credential_store,
            notes,
        } => {
            let a = KnobAddress::Runtime { harness };
            let mut entry = at(&raw, &address_path(&a))
                .cloned()
                .unwrap_or_else(|| json!({}));
            if credential_store.is_none()
                && let Some(store) = raw
                    .pointer(&format!(
                        "/environments/credential_store/*/{}",
                        harness.canonical()
                    ))
                    .cloned()
            {
                put(&mut entry, &segments(&["credential_store"]), Some(store))?;
            }
            for (k, v) in [
                ("enabled", enabled.map(Value::Bool)),
                ("binary", binary.map(Value::String)),
                ("credential_store", credential_store.map(Value::String)),
                ("notes", notes.map(Value::String)),
            ] {
                if let Some(v) = v {
                    put(&mut entry, &segments(&[k]), Some(v))?;
                }
            }
            (a, Some(entry))
        }
        ConfigOp::UnsetRuntime(harness) => (KnobAddress::Runtime { harness }, None),
        ConfigOp::SetProvider(role, entry) => (
            KnobAddress::Provider { role },
            Some(serde_json::to_value(entry)?),
        ),
        ConfigOp::UnsetProvider(role) => (KnobAddress::Provider { role }, None),
        ConfigOp::SetStartupVerification(level) => (
            KnobAddress::StartupVerification,
            Some(json!({"level":level})),
        ),
        ConfigOp::UseProfile(profile) => {
            ProfileId::parse(&profile)?;
            (KnobAddress::CurrentProfile, Some(json!(profile)))
        }
        ConfigOp::SetTop(key, value) => return edit_top(loaded, raw, key, Some(value), dry_run),
        ConfigOp::UnsetTop(key) => return edit_top(loaded, raw, key, None, dry_run),
    };
    if let Some(v) = &value {
        parse_knob_value(&address, v.clone())?;
    }
    let path = address_path(&address);
    let locked = loaded
        .system_locks
        .iter()
        .any(|k| overlaps(&path, &lock_path(k)));
    if let KnobAddress::Isolation { profile, .. } = &address {
        knob::validate_isolation_profile_sel(
            if matches!(profile, ProfileSel::Default) {
                ProfileSelKind::DefaultStar
            } else {
                ProfileSelKind::Named
            },
            locked,
        )?;
    }
    let promoted = knob::validate_knob_edit(kind(&address), schema(&raw)?, locked, dry_run)?
        .max(address.min_schema());
    put(
        &mut raw,
        &segments(&["schema_version"]),
        Some(json!(promoted)),
    )?;
    put(&mut raw, &path, value.clone())?;
    // The environment default is authoritative; synchronize its compatibility runtime mirror
    // on every operation that can modify either representation. Named profiles have no mirror.
    let mirror = match address {
        KnobAddress::CredentialStoreDefault { harness } => Some((
            segments(&["runtimes", harness.canonical(), "credential_store"]),
            value,
        )),
        KnobAddress::Runtime { harness } => Some((
            segments(&["environments", "credential_store", "*", harness.canonical()]),
            value.and_then(|v| v.get("credential_store").cloned()),
        )),
        _ => None,
    };
    if let Some((path, value)) = mirror {
        let locked = loaded
            .system_locks
            .iter()
            .any(|k| overlaps(&path, &lock_path(k)));
        policy::evaluate_locked_override(locked, at(&loaded.system_raw, &path) == value.as_ref())?;
        put(&mut raw, &path, value)?;
    }
    Ok(raw)
}
fn edit_top(
    loaded: &LoadedConfig,
    mut raw: Value,
    key: String,
    value: Option<Value>,
    dry_run: bool,
) -> Result<Value> {
    if !TOP_KEYS.contains(&key.as_str()) {
        return Err(WireError::UnknownKnob.into());
    }
    if matches!(key.as_str(), "security_posture" | "allowed_sources") {
        let a = haligward_wire::knob::parse_knob_string(&key)?;
        let op = match value {
            Some(v) => ConfigOp::SetEnv(a.clone(), parse_knob_value(&a, v)?),
            None => ConfigOp::UnsetEnv(a),
        };
        return candidate(loaded, op, dry_run);
    }
    policy::evaluate_locked_override(loaded.system_locks.contains(&key), false)?;
    // These closed top-level fields are v1 carriers; still pass the core edit gate.
    let promoted =
        knob::validate_knob_edit(KnobKind::CurrentProfile, schema(&raw)?, false, dry_run)?;
    put(
        &mut raw,
        &segments(&["schema_version"]),
        Some(json!(promoted)),
    )?;
    put(&mut raw, &[key], value)?;
    Ok(raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn concurrent_preimage_change_refuses_the_actual_commit_path() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let mut paths = ConfigPaths::new(temp.path(), None);
        paths.system_config_path = temp.path().join("system.json");
        let store = ConfigStore::new(paths);
        store.apply_edit(ConfigOp::UseProfile("before".into()), false)?;
        let loaded = store.load_effective()?;
        let raw = candidate(&loaded, ConfigOp::UseProfile("candidate".into()), false)?;
        let outcome = EditOutcome {
            effective: merged(&raw, &loaded.system_raw, &loaded.system_locks)?,
            user_raw: raw,
            source_path: store.paths.write_path(),
        };
        store.apply_edit(ConfigOp::UseProfile("concurrent".into()), false)?;
        let before = fs::read(store.paths.write_path())?;
        assert!(matches!(
            store.commit_candidate(&loaded, &outcome),
            Err(crate::ShellError::Core(CoreError::ConfigPreimageChanged))
        ));
        assert_eq!(fs::read(store.paths.write_path())?, before);
        Ok(())
    }
    #[test]
    fn system_v12_and_hardened_floor_dominate_schema_one() -> Result<()> {
        let user = json!({"schema_version":1,"skills_root":"/tmp/example","projects":{},"security_posture":"permissive"});
        let system = json!({"schema_version":12,"security_posture":"hardened","locked":["security_posture"]});
        SystemConfig::parse(&json_ccj::canonical(&system)?)?;
        let locks = vec!["security_posture".into()];
        let effective = merged(&user, &system, &locks)?;
        assert_eq!(effective.raw().get("schema_version"), Some(&json!(12)));
        assert_eq!(
            effective.raw().get("security_posture"),
            Some(&json!("hardened"))
        );
        assert_eq!(
            effective
                .raw()
                .pointer("/environments/require_source_signers"),
            Some(&json!(true))
        );
        let loaded = LoadedConfig {
            user_raw: user.clone(),
            effective,
            system_locks: locks,
            preimage_sha256: BTreeMap::new(),
            source_path: None,
            system_raw: system.clone(),
        };
        for dry in [true, false] {
            assert!(matches!(
                candidate(
                    &loaded,
                    ConfigOp::SetTop("security_posture".into(), json!("permissive")),
                    dry
                ),
                Err(crate::ShellError::Core(CoreError::LockedBySystem))
            ));
        }
        let mut invalid = user;
        put(
            &mut invalid,
            &segments(&["environments", "require_source_signers"]),
            Some(json!(false)),
        )?;
        assert!(matches!(
            merged(&invalid, &system, &loaded.system_locks),
            Err(crate::ShellError::Core(CoreError::HardenedFloorViolation))
        ));
        Ok(())
    }
    #[test]
    fn locked_parents_provider_entries_and_merged_edit_result() -> Result<()> {
        let user = json!({"schema_version":7,"skills_root":"/tmp/example","projects":{},"environments":{"overlays_allowed":false}});
        let system = json!({"schema_version":12,"environments":{"overlays_allowed":true,"isolation":{"*":{"codex_cli":"isolated"}}},"providers":{"runtime_provider":{"executable":"example-provider"}},"locked":["environments.overlays_allowed","environments.isolation","providers.runtime_provider"]});
        SystemConfig::parse(&json_ccj::canonical(&system)?)?;
        let locks = vec![
            "environments.overlays_allowed".into(),
            "environments.isolation".into(),
            "providers.runtime_provider".into(),
        ];
        let loaded = LoadedConfig {
            effective: merged(&user, &system, &locks)?,
            user_raw: user,
            system_raw: system,
            system_locks: locks,
            preimage_sha256: BTreeMap::new(),
            source_path: None,
        };
        for address in [
            KnobAddress::OverlaysAllowed,
            KnobAddress::Isolation {
                profile: ProfileSel::Default,
                harness: Harness::CodexCli,
            },
            KnobAddress::Provider {
                role: ProviderRole::RuntimeProvider,
            },
        ] {
            for dry in [true, false] {
                assert!(matches!(
                    candidate(&loaded, ConfigOp::UnsetEnv(address.clone()), dry),
                    Err(crate::ShellError::Core(CoreError::LockedBySystem))
                ));
            }
        }
        let user = candidate(&loaded, ConfigOp::UseProfile("team.prod".into()), true)?;
        let effective = merged(&user, &loaded.system_raw, &loaded.system_locks)?;
        assert_eq!(
            effective.raw().pointer("/environments/overlays_allowed"),
            Some(&json!(true))
        );
        assert_eq!(
            effective.raw().pointer("/environments/current_profile"),
            Some(&json!("team.prod"))
        );
        assert_eq!(effective.raw().get("schema_version"), Some(&json!(12)));
        Ok(())
    }
}
