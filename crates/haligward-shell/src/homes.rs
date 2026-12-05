//! Closed-catalog managed homes. Disabled harnesses are gated before path I/O.
//! `HW-PARITY-001`: credential passthrough is symlink-only, seeds are provisioned once.
#![forbid(unsafe_code)]
use crate::{
    mcp_native::{codex_native_store, strip_codex_seed},
    profiles::{ProfileError, atomic_write, durable_rename, private_dir, read_file, refusal, reject_symlinks},
};
use haligward_core::{self as core, CoreError, Harness};
use haligward_wire::{
    WireError,
    context::{ContextLock, EnvMarker},
    ident::{HarnessExt, ProfileId, RepoRelPath},
    json_ccj::{self, sha256_hex, tree_hash},
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{ErrorKind, Read},
    path::{Path, PathBuf},
};

pub const CATALOG: [Harness; 4] =
    [Harness::Antigravity, Harness::ClaudeCode, Harness::CodexCli, Harness::KimiCode];
pub type ManagedSkills = BTreeMap<String, BTreeMap<String, Vec<u8>>>;
#[derive(Debug, Clone, Default)]
pub struct HomeMaterializeReport {
    pub homes: Vec<HomeInspection>,
}
#[derive(Debug, Clone)]
pub struct HomeInspection {
    pub harness: String,
    pub marker_version: Option<u16>,
    pub drift: Vec<String>,
}

/// Enumerate only an explicitly admitted surface, refusing links and bounded by
/// the same file/byte limits as the skill integrity carrier.
pub(crate) fn read_surface_tree(root: &Path) -> Result<BTreeMap<String, Vec<u8>>, ProfileError> {
    fn walk(
        root: &Path,
        path: &Path,
        out: &mut BTreeMap<String, Vec<u8>>,
        total: &mut usize,
        depth: u32,
    ) -> Result<(), ProfileError> {
        reject_symlinks(path)?;
        if depth > 64 {
            return Err(CoreError::PathDepthExceeded.into());
        }
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            let path = entry.path();
            let kind = entry.file_type()?;
            if kind.is_symlink() {
                return Err(CoreError::PathEscapeRefused.into());
            }
            if kind.is_dir() {
                walk(root, &path, out, total, depth + 1)?;
            } else if kind.is_file() {
                let rel = path
                    .strip_prefix(root)
                    .map_err(|_| ProfileError::Invalid("surface path"))?
                    .to_str()
                    .ok_or(ProfileError::Invalid("surface UTF-8"))?
                    .replace('\\', "/");
                RepoRelPath::parse(&rel)?;
                let bytes = read_file(&path)?;
                *total += bytes.len();
                if out.len() >= 16384 || *total > 64 * 1024 * 1024 {
                    return Err(CoreError::ClosureBudgetExceeded.into());
                }
                out.insert(rel, bytes);
            } else {
                return Err(ProfileError::Invalid("special file refused"));
            }
        }
        Ok(())
    }
    reject_symlinks(root)?;
    let mut files = BTreeMap::new();
    walk(root, root, &mut files, &mut 0, 0)?;
    Ok(files)
}
/// `HW-SKILL-003`: an inert skill file carries no execute, set-id, sticky or group/other-write bit.
fn inert_mode(path: &Path) -> Result<(), ProfileError> {
    use std::os::unix::fs::MetadataExt;
    Ok(core::check_inert_file_mode(fs::symlink_metadata(path)?.mode() & 0o7777)?)
}
/// `HW-SKILL-003` from the installed lock, never the mutable marker: every locked skill file in
/// `skill_root` whose mode carries a forbidden bit is drift (a missing file is reported elsewhere).
pub(crate) fn locked_mode_drift(lock: &ContextLock, skill_root: &Path, drift: &mut Vec<String>) {
    for manifest in lock.skill_integrity.iter().flatten().filter_map(|entry| entry.get("manifest")) {
        let name = manifest.get("name").and_then(Value::as_str).filter(|n| ProfileId::parse(n).is_ok());
        let files = manifest.get("files").and_then(Value::as_array).into_iter().flatten();
        let paths = files.filter_map(|f| f.get("path").and_then(Value::as_str)).filter(|p| RepoRelPath::parse(p).is_ok());
        for path in paths.filter_map(|p| name.map(|n| format!("{n}/{p}"))) {
            if let Err(ProfileError::Core(error)) = inert_mode(&skill_root.join(&path)) {
                drift.push(format!("skills: {path}: mode {error:?}"));
            }
        }
    }
}
fn enabled(mask: u32, h: Harness) -> Result<bool, ProfileError> {
    match core::harness_effect_allowed(mask, h) {
        Ok(()) => Ok(true),
        Err(CoreError::HarnessDisabled) => Ok(false),
        Err(e) => Err(e.into()),
    }
}
pub(crate) fn layout(h: Harness) -> (&'static str, &'static str) {
    match h {
        Harness::Antigravity => ("config/AGENTS.md", "config/skills"),
        Harness::ClaudeCode => ("CLAUDE.md", "skills"),
        Harness::CodexCli | Harness::KimiCode => ("AGENTS.md", "skills"),
    }
}
fn surface(paths: Vec<String>, hash: String, root: bool) -> Value {
    if root {
        json!({"paths":paths,"content_sha256":hash,"copies":[],"form":"monolithic"})
    } else {
        json!({"paths":paths,"content_sha256":hash,"copies":[]})
    }
}
fn claude_exclusions() -> Vec<String> {
    // Paths are relative to the final managed home, never staging ancestors or
    // ambient HOME. Explicit relative parents do not match project-local memory.
    [
        "../CLAUDE.md",
        "../../CLAUDE.md",
        "../../../CLAUDE.md",
        "../../../../CLAUDE.md",
        "../../../../.claude/CLAUDE.md",
        "../../../../.claude/rules/**",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}
fn marker_version(marker: &EnvMarker) -> Result<u16, ProfileError> {
    let version = u16::try_from(
        marker.raw().get("version").and_then(Value::as_u64).ok_or(ProfileError::Invalid("marker version"))?,
    )
    .map_err(|_| ProfileError::Invalid("marker version overflow"))?;
    core::marker_schema_readable(version)?;
    Ok(version)
}
/// Validate the LIVE marker and skills root before staging. Legacy markers that
/// name the whole skills root get their admitted entries from the installed lock.
pub(crate) fn managed_paths(
    home: &Path,
    h: Harness,
    legacy_skills: &BTreeSet<String>,
) -> Result<BTreeSet<String>, ProfileError> {
    reject_symlinks(home)?;
    let (context, skills) = layout(h);
    let skill_root = home.join(skills);
    reject_symlinks(&skill_root)?;
    if skill_root.try_exists()? && !skill_root.is_dir() {
        return Err(ProfileError::Invalid("skills root is not a directory"));
    }
    let marker_path = home.join(".agent-environment.json");
    reject_symlinks(&marker_path)?;
    let mut paths = BTreeSet::new();
    if !marker_path.try_exists()? {
        return Ok(paths);
    }
    let marker = EnvMarker::parse(&read_file(&marker_path)?)?;
    marker_version(&marker)?;
    paths.insert(".agent-environment.json".into());
    for (kind, surface) in marker
        .raw()
        .get("surfaces")
        .and_then(Value::as_object)
        .ok_or(ProfileError::Invalid("marker surfaces"))?
    {
        for path in
            surface.get("paths").and_then(Value::as_array).ok_or(ProfileError::Invalid("marker paths"))?
        {
            let path = path.as_str().ok_or(ProfileError::Invalid("marker path"))?;
            RepoRelPath::parse(path)?;
            if kind == "skills" {
                if path == skills {
                    paths.extend(legacy_skills.iter().map(|name| format!("{skills}/{name}")));
                } else {
                    let alias = path
                        .strip_prefix(&format!("{skills}/"))
                        .ok_or(ProfileError::Invalid("managed skills path"))?;
                    ProfileId::parse(alias)?;
                    paths.insert(path.into());
                }
            } else if kind == "root-context"
                && (path == context
                    || matches!(h, Harness::ClaudeCode)
                        && ["settings.json", ".claudememory.json"].contains(&path))
            {
                paths.insert(path.into());
            } else {
                return Err(ProfileError::Invalid("unrecognized managed surface"));
            }
        }
    }
    Ok(paths)
}
/// `HW-PARITY-007` built-in launch table: the managed-home selector, forced launch env and the
/// home-relative context, skills and native MCP paths of each catalog harness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HarnessEnvSpec {
    pub env_var: &'static str,
    pub extra_env: &'static [(&'static str, &'static str)],
    pub context_path: &'static str,
    pub skills_path: &'static str,
    pub mcp_path: &'static str,
    /// Native default directory under the operator home; a `managed_spec` `NativeDefaultDir`
    /// override replaces it.
    pub native_dir: Option<&'static str>,
}
pub fn harness_env_spec(h: Harness) -> HarnessEnvSpec {
    let (context_path, skills_path) = layout(h);
    let (env_var, extra_env, mcp_path, native_dir): (_, &'static [(&str, &str)], _, _) = match h {
        Harness::Antigravity => {
            ("ANTIGRAVITY_HOME", &[("AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "true")], "config/mcp_config.json", Some(".gemini"))
        }
        Harness::ClaudeCode => ("CLAUDE_CONFIG_DIR", &[], ".agent-context/mcp/claude_code.json", Some(".claude")),
        Harness::CodexCli => ("CODEX_HOME", &[], "curator-mcp.config.toml", Some(".codex")),
        Harness::KimiCode => ("KIMI_CODE_HOME", &[], "mcp.json", Some(".kimi-code")),
    };
    HarnessEnvSpec { env_var, extra_env, context_path, skills_path, mcp_path, native_dir }
}
struct Link {
    path: String,
    target: String,
    strategy: String,
}
/// Effective managed-home spec: the built-in table, optionally overridden by a provider
/// `managed_spec` result (`NativeDefaultDir`, `VerifiedRelease`, `Passthrough`, `LaunchDir`).
struct HomeSpec {
    native_dir: Option<String>,
    release: String,
    links: Vec<Link>,
    launch_dir: Option<PathBuf>,
}
fn home_spec(h: Harness, overrides: Option<&Value>) -> Result<HomeSpec, ProfileError> {
    const CLAUDE: &[(&str, &str)] =
        if cfg!(target_os = "linux") { &[(".credentials.json", "file-link")] } else { &[] };
    let (release, links): (&str, &[(&str, &str)]) = match h {
        Harness::Antigravity => ("1.5.16", &[("antigravity-cli/antigravity-oauth-token", "file-link")]),
        Harness::ClaudeCode => ("2.1.261", CLAUDE),
        Harness::CodexCli => ("0.162.1", &[("auth.json", "keyring-preferred")]),
        Harness::KimiCode => {
            ("2.8.1", &[("credentials", "file-link"), ("config.toml", "file-link"), ("region", "file-link"), ("device_id", "file-link")])
        }
    };
    let link = |path: &str, target: &str, strategy: &str| Link { path: path.into(), target: target.into(), strategy: strategy.into() };
    let mut spec = HomeSpec {
        native_dir: harness_env_spec(h).native_dir.map(str::to_owned),
        release: release.into(),
        links: links.iter().map(|(path, strategy)| link(path, path, strategy)).collect(),
        launch_dir: None,
    };
    let Some(overrides) = overrides else { return Ok(spec) };
    let invalid = || ProfileError::Invalid("managed_spec override");
    let text = |key: &str| overrides.get(key).map(|v| v.as_str().filter(|s| !s.is_empty()).ok_or_else(invalid)).transpose();
    overrides.as_object().ok_or_else(invalid)?;
    if let Some(dir) = text("NativeDefaultDir")? {
        RepoRelPath::parse(dir)?;
        spec.native_dir = Some(dir.into());
    }
    if let Some(release) = text("VerifiedRelease")? {
        spec.release = release.into();
    }
    if let Some(dir) = text("LaunchDir")? {
        spec.launch_dir = Some(PathBuf::from(dir)).filter(|p| p.is_absolute());
        spec.launch_dir.as_ref().ok_or_else(invalid)?;
    }
    if let Some(table) = overrides.get("Passthrough") {
        let table = table.as_object().ok_or_else(invalid)?;
        let os = if cfg!(target_os = "macos") { "darwin" } else { std::env::consts::OS };
        spec.links = Vec::new();
        for entry in table.get(os).or_else(|| table.get("default")).map(|l| l.as_array().ok_or_else(invalid)).transpose()?.into_iter().flatten() {
            let field = |k: &str| entry.get(k).and_then(Value::as_str);
            let path = field("Path").ok_or_else(invalid)?;
            let target = field("FileLinkTarget").unwrap_or(path);
            let strategy = field("Strategy").ok_or_else(invalid)?;
            RepoRelPath::parse(path)?;
            RepoRelPath::parse(target)?;
            if !["file-link", "keyring-preferred", "ambient"].contains(&strategy) {
                return Err(CoreError::CredentialAuthorityUnsupported.into());
            }
            spec.links.push(link(path, target, strategy));
        }
    }
    Ok(spec)
}
/// Reads one native seed: absence is `None`; a link or special file refuses, never absence.
fn read_native(path: &Path) -> Result<Option<Vec<u8>>, ProfileError> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
        Ok(meta) if !meta.is_file() => Err(ProfileError::Invalid("native seed is not a regular file")),
        Ok(_) => {
            let mut bytes = Vec::new();
            fs::File::open(path)?.take(1_048_577).read_to_end(&mut bytes)?;
            if bytes.len() > 1_048_576 {
                return Err(ProfileError::Invalid("native seed budget"));
            }
            Ok(Some(bytes))
        }
    }
}
/// Symlinks `home/rel` to the native credential `native_dir/target` (never a copy). An absent
/// native source is skipped; a source resolving outside `native_dir` refuses; an existing
/// non-link entry at `live/rel` is tool-owned state and stays untouched (`false`).
fn link_native(home: &Path, live: &Path, rel: &str, native_dir: &Path, target: &str) -> Result<bool, ProfileError> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    RepoRelPath::parse(rel)?;
    RepoRelPath::parse(target)?;
    let source = native_dir.join(target);
    let real = match fs::canonicalize(&source) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
        other => other?,
    };
    if !native_dir.is_absolute() || !real.starts_with(fs::canonicalize(native_dir)?) {
        return Err(CoreError::PathEscapeRefused.into());
    }
    let kind = fs::metadata(&real)?;
    if !kind.is_file() && !kind.is_dir() {
        return Err(ProfileError::Invalid("native credential is not a file or directory"));
    }
    match fs::symlink_metadata(live.join(rel)) {
        Ok(meta) if meta.file_type().is_symlink() => {
            if home == live && fs::read_link(live.join(rel))? == source {
                return Ok(true);
            }
        }
        Ok(_) => return Ok(false),
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let dest = home.join(rel);
    private_dir(dest.parent().ok_or(ProfileError::Invalid("link parent"))?)?;
    let temp = dest.with_file_name(format!(".link-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
    std::os::unix::fs::symlink(&source, &temp)?;
    fs::rename(&temp, &dest).inspect_err(|_| drop(fs::remove_file(&temp)))?;
    Ok(true)
}
/// One marker `passthrough` record (Go `envmarker.Passthrough`); an isolated record is managed.
fn record(spec: &HomeSpec, isolation: &str, strategy: &str, backend: &str, path: Option<&str>) -> Value {
    let role = if isolation == "isolated" { "managed" } else { "native" };
    let mut r = json!({"isolation":isolation,"strategy":strategy,"source_role":role,"backend":backend,
        "backend_version":spec.release,"provenance":"provisioned"});
    if let (Some(path), Some(map)) = (path, r.as_object_mut()) {
        map.insert("path".into(), json!(path));
    }
    r
}
/// `environments.isolation` = `isolated`: nothing native is linked, and a stale passthrough link
/// left in `home` is removed (a staged home has none; publication retires the live ones). The one
/// linkless record states the isolation: Claude on macOS keeps a per-home Keychain item (Go
/// parity), every other harness authenticates inside its managed home.
fn isolated_passthrough(h: Harness, spec: &HomeSpec, home: &Path) -> Result<Vec<Value>, ProfileError> {
    for link in &spec.links {
        let path = home.join(&link.path);
        reject_symlinks(path.parent().ok_or(ProfileError::Invalid("link parent"))?)?;
        if fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink()) {
            fs::remove_file(&path)?;
        }
    }
    let keychain = matches!(h, Harness::ClaudeCode) && cfg!(target_os = "macos");
    let (strategy, backend) = if keychain { ("per-home-keychain", "keychain") } else { ("ambient", "ambient") };
    Ok(vec![record(spec, "isolated", strategy, backend, None)])
}
/// Marker `passthrough` records (Go `envmarker.Passthrough`) for every linked or ambient entry.
fn passthrough(
    spec: &HomeSpec,
    selection: &str,
    native_dir: Option<&Path>,
    native_store: &str,
    (home, live): (&Path, &Path),
) -> Result<Vec<Value>, ProfileError> {
    let shared = |strategy: &str, backend: &str, path: Option<&str>| record(spec, "shared", strategy, backend, path);
    if selection == "keychain" {
        return Ok(if spec.links.is_empty() { Vec::new() } else { vec![shared("ambient", "keychain", None)] });
    }
    let mut out = Vec::new();
    for link in &spec.links {
        let linked = match link.strategy.as_str() {
            "ambient" => {
                out.push(shared("ambient", "ambient", None));
                continue;
            }
            "keyring-preferred" if selection == "native" && native_store == "keyring" => {
                out.push(shared("keyring-preferred", "ambient", None));
                continue;
            }
            _ => match native_dir {
                Some(dir) => link_native(home, live, &link.path, dir, &link.target)?,
                None => false,
            },
        };
        if linked {
            out.push(shared(&link.strategy, "file", Some(&link.path)));
        }
    }
    Ok(out)
}
/// Codex seed revision C, provisioned once: an existing live `config.toml` is tool-owned and
/// never refreshed. Returns the stripped native MCP server names when a seed was written.
fn codex_seed(home: &Path, live: &Path, native_config: Option<&[u8]>) -> Result<Option<Vec<String>>, ProfileError> {
    reject_symlinks(&live.join("config.toml"))?;
    match native_config {
        Some(config) if !live.join("config.toml").try_exists()? => {
            let (stripped, names) = strip_codex_seed(config)?;
            atomic_write(&home.join("config.toml"), &stripped)?;
            Ok(Some(names))
        }
        _ => Ok(None),
    }
}
/// `.claude.json` onboarding and trust seed (Go `prepareClaudeSeed`). Tool-owned keys survive;
/// a satisfied file is not rewritten. A corrupt file refuses unless `repair` moves it aside.
/// Returns whether bytes were written and the sorted seeded project keys.
fn claude_seed(home: &Path, live: &Path, launch_dir: Option<&Path>, repair: bool) -> Result<(bool, Vec<String>), ProfileError> {
    let launch = launch_dir.map(|d| d.to_str().filter(|_| d.is_absolute()).ok_or(ProfileError::Invalid("launch directory")));
    let launch = launch.transpose()?;
    let path = live.join(".claude.json");
    reject_symlinks(&path)?;
    let existing = if path.try_exists()? { Some(read_file(&path)?) } else { None };
    let parsed = existing.as_deref().map(|b| serde_json::from_slice::<Value>(b).ok().filter(Value::is_object));
    let fresh = || json!({"hasCompletedOnboarding": true, "projects": {}});
    let (mut object, mut changed, merged) = match parsed {
        None => (fresh(), true, false),
        Some(Some(object)) => (object, false, true),
        Some(None) if repair => {
            durable_rename(&path, &live.join(".claude.json.corrupt"))?;
            (fresh(), true, false)
        }
        Some(None) => return Err(ProfileError::Invalid("managed .claude.json is not an object")),
    };
    let map = object.as_object_mut().ok_or(ProfileError::Invalid("claude seed"))?;
    if map.get("hasCompletedOnboarding") != Some(&Value::Bool(true)) {
        map.insert("hasCompletedOnboarding".into(), Value::Bool(true));
        changed = true;
    }
    if !map.get("projects").is_some_and(Value::is_object) {
        map.insert("projects".into(), json!({}));
        changed = true;
    }
    let projects = map.get_mut("projects").and_then(Value::as_object_mut).ok_or(ProfileError::Invalid("claude seed"))?;
    if let Some(key) = launch {
        let entry = projects.entry(key).or_insert_with(|| json!({}));
        if !entry.is_object() {
            *entry = json!({});
        }
        if entry.get("hasTrustDialogAccepted") != Some(&Value::Bool(true)) {
            if let Some(entry) = entry.as_object_mut() {
                entry.insert("hasTrustDialogAccepted".into(), Value::Bool(true));
            }
            changed = true;
        }
    }
    let seeded = projects.keys().cloned().collect();
    if changed {
        // Tool-owned state stays ordinary JSON; a manager-authored seed is CCJ-1.
        let mut bytes = if merged { serde_json::to_vec(&object).map_err(WireError::from)? } else { json_ccj::canonical(&object)? };
        bytes.push(b'\n');
        atomic_write(&home.join(".claude.json"), &bytes)?;
    }
    Ok((changed, seeded))
}
/// `claude-seed-repair`: idempotently restores a missing or corrupt managed `.claude.json`
/// (the corrupt bytes move to `.claude.json.corrupt`) and trusts `launch_dir`. Returns whether
/// anything was written; a satisfied seed is left byte-identical.
pub fn repair_claude_seed(home: &Path, launch_dir: &Path) -> Result<bool, ProfileError> {
    reject_symlinks(home)?;
    if !home.is_dir() {
        return Err(ProfileError::Invalid("managed home"));
    }
    Ok(claude_seed(home, home, Some(launch_dir), true)?.0)
}
/// Legacy entrypoint: one context for every harness and no native home, so no ambient
/// credential or seed source is read. Provisioning callers use
/// [`materialize_managed_homes_per_harness`].
pub fn materialize_managed_homes(
    env_root: &Path,
    profile_name: &str,
    lock: &ContextLock,
    root_context_md: &[u8],
    skills: &ManagedSkills,
    enabled_mask: u32,
    credential_stores: &BTreeMap<String, String>,
) -> Result<HomeMaterializeReport, ProfileError> {
    let contexts = CATALOG.iter().map(|h| (h.canonical().to_owned(), root_context_md.to_vec())).collect();
    let roots = (env_root, env_root, None);
    materialize(roots, profile_name, lock, &contexts, skills, enabled_mask, (credential_stores, &BTreeMap::new()), None)
}
/// Per-harness contexts plus `HW-PARITY-001` provisioning from `native_home`: symlink-only
/// credential passthrough, Codex seed C, the Claude trust seed and marker `v3`/`v7`. Maps are
/// keyed by canonical harness name (a harness without an entry gets no root-context file, Go
/// `Monolithic` `written=false`); `credentials` is `(credential_store, isolation)` per harness
/// (absent: `native`, `shared`); `overrides` holds provider `managed_spec` results.
#[allow(clippy::too_many_arguments)]
pub fn materialize_managed_homes_per_harness(
    stage_root: &Path,
    native_home: &Path,
    profile_name: &str,
    lock: &ContextLock,
    contexts: &BTreeMap<String, Vec<u8>>,
    skills: &ManagedSkills,
    enabled_mask: u32,
    credentials: (&BTreeMap<String, String>, &BTreeMap<String, String>),
    overrides: Option<&BTreeMap<String, Value>>,
) -> Result<HomeMaterializeReport, ProfileError> {
    let roots = (stage_root, stage_root, Some(native_home));
    materialize(roots, profile_name, lock, contexts, skills, enabled_mask, credentials, overrides)
}
/// [`materialize_managed_homes_per_harness`] into a publication stage: tool-owned state (prior
/// marker, seeds, non-link credential entries) is read from `live_root`, bytes go to `stage_root`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn materialize_staged(
    (stage_root, live_root, native_home): (&Path, &Path, Option<&Path>),
    profile_name: &str,
    lock: &ContextLock,
    contexts: &BTreeMap<String, Vec<u8>>,
    skills: &ManagedSkills,
    enabled_mask: u32,
    credentials: (&BTreeMap<String, String>, &BTreeMap<String, String>),
    overrides: Option<&BTreeMap<String, Value>>,
) -> Result<HomeMaterializeReport, ProfileError> {
    materialize((stage_root, live_root, native_home), profile_name, lock, contexts, skills, enabled_mask, credentials, overrides)
}
/// Live passthrough entries a marker records that are still links (stale links are retired on
/// republication; a tool-owned regular file at the same path is never a target).
pub(crate) fn live_links(home: &Path) -> Result<Vec<String>, ProfileError> {
    let marker = home.join(".agent-environment.json");
    reject_symlinks(&marker)?;
    if !marker.try_exists()? {
        return Ok(Vec::new());
    }
    let marker = EnvMarker::parse(&read_file(&marker)?)?;
    let records = marker.raw().get("passthrough").and_then(Value::as_array).into_iter().flatten();
    let mut links = Vec::new();
    for path in records.filter_map(|r| r.get("path").and_then(Value::as_str)) {
        RepoRelPath::parse(path)?;
        if fs::symlink_metadata(home.join(path)).is_ok_and(|m| m.file_type().is_symlink()) {
            links.push(path.to_owned());
        }
    }
    Ok(links)
}
#[allow(clippy::too_many_arguments)]
fn materialize(
    (env_root, live_root, native_home): (&Path, &Path, Option<&Path>),
    profile_name: &str,
    lock: &ContextLock,
    contexts: &BTreeMap<String, Vec<u8>>,
    skills: &ManagedSkills,
    enabled_mask: u32,
    (credential_stores, isolation): (&BTreeMap<String, String>, &BTreeMap<String, String>),
    overrides: Option<&BTreeMap<String, Value>>,
) -> Result<HomeMaterializeReport, ProfileError> {
    ProfileId::parse(profile_name)?;
    core::lock_schema_readable(lock.schema_version)?;
    lock.validate()?;
    let mut report = HomeMaterializeReport::default();
    // Preflight: every native read, live-marker check and policy refusal of every enabled
    // harness precedes the first write.
    let mut planned = Vec::new();
    for h in CATALOG {
        if !enabled(enabled_mask, h)? {
            continue;
        }
        let name = h.canonical();
        let (home, live) = (env_root.join(name), live_root.join(name));
        reject_symlinks(&home)?;
        reject_symlinks(&live)?;
        let credential = credential_stores.get(name).map(String::as_str).unwrap_or("native");
        if !["native", "file", "keychain"].contains(&credential) {
            return Err(CoreError::CredentialAuthorityUnsupported.into());
        }
        let isolated = isolation.get(name).is_some_and(|mode| mode == "isolated");
        // Antigravity keychain is operator-global: refuse when isolated; shared uses ambient keychain.
        if isolated && credential == "keychain" && matches!(h, Harness::Antigravity) {
            return Err(CoreError::CredentialAuthorityUnsupported.into());
        }
        let root_context_md = contexts.get(name);
        let spec = home_spec(h, overrides.and_then(|o| o.get(name)))?;
        let native_dir = native_home.zip(spec.native_dir.as_deref()).map(|(n, d)| n.join(d));
        let native_config = match (&native_dir, h) {
            (Some(dir), Harness::CodexCli) => read_native(&dir.join("config.toml"))?,
            _ => None,
        };
        let live_config = if matches!(h, Harness::CodexCli) { read_native(&live.join("config.toml"))? } else { None };
        let native_store = codex_native_store(native_config.as_deref())?;
        let effective_store = codex_native_store(live_config.as_deref().or(native_config.as_deref()))?;
        // Go `environment_isolated_unsupported`: an operator-global keyring identity is shared by
        // every home, so an isolated home cannot honour it (check effective managed config too).
        let keyring = spec.links.iter().any(|l| l.strategy == "keyring-preferred");
        if isolated && keyring && (credential == "keychain" || effective_store != "file") {
            let detail = format!("isolated {name} home cannot isolate an operator-global keyring credential");
            return Err(refusal(CoreError::CredentialAuthorityUnsupported, detail));
        }
        managed_paths(&live, h, &BTreeSet::new())?;
        planned.push((h, (home, live), (credential, isolated), root_context_md, spec, native_dir, native_config, native_store));
    }
    for (h, (home, live), (credential, isolated), root_context_md, spec, native_dir, native_config, native_store) in planned {
        let name = h.canonical();
        let (context_path, skills_path) = layout(h);
        let marker_path = home.join(".agent-environment.json");
        let live_marker = live.join(".agent-environment.json");
        let prior = if live_marker.try_exists()? { Some(EnvMarker::parse(&read_file(&live_marker)?)?) } else { None };
        if let Some(bytes) = root_context_md {
            atomic_write(&home.join(context_path), bytes)?;
        }
        let mut skill_files = BTreeMap::new();
        for (skill, files) in skills {
            ProfileId::parse(skill)?;
            for (path, bytes) in files {
                RepoRelPath::parse(path)?;
                skill_files.insert(format!("{skill}/{path}"), bytes.clone());
            }
        }
        let skill_root = home.join(skills_path);
        private_dir(&skill_root)?;
        // Inert skills are written `0o600` whatever executable bit the lock records as provenance.
        for (path, bytes) in &skill_files {
            atomic_write(&skill_root.join(path), bytes)?;
            inert_mode(&skill_root.join(path))?;
        }
        if matches!(h, Harness::ClaudeCode) {
            // Explicit parent exclusions apply regardless of selected config home.
            // Glob patterns avoid probing native memory or persisting personal paths.
            atomic_write(
                &home.join("settings.json"),
                &json_ccj::canonical(
                    &json!({"claudeMdExcludes":claude_exclusions(),"env":{"CLAUDE_CODE_DISABLE_AUTO_MEMORY":"1"}}),
                )?,
            )?;
            atomic_write(
                &home.join(".claudememory.json"),
                &json_ccj::canonical(&json!({"version":1,"managed_parent_memory_exclusion":true}))?,
            )?;
        }
        let mut context_paths: Vec<String> = root_context_md.iter().map(|_| context_path.to_owned()).collect();
        let mut context_files: BTreeMap<String, Vec<u8>> =
            root_context_md.iter().map(|b| (context_path.to_owned(), b.to_vec())).collect();
        if matches!(h, Harness::ClaudeCode) {
            for path in ["settings.json", ".claudememory.json"] {
                context_paths.push(path.into());
                context_files.insert(path.into(), read_file(&home.join(path))?);
            }
        }
        let mut surfaces = serde_json::Map::new();
        if !context_paths.is_empty() {
            surfaces.insert("root-context".into(), surface(context_paths, tree_hash(&context_files, 2)?, true));
        }
        surfaces.insert(
            "skills".into(),
            surface(
                skills.keys().map(|name| format!("{skills_path}/{name}")).collect(),
                tree_hash(&skill_files, 2)?,
                false,
            ),
        );
        let root = lock
            .members
            .iter()
            .find(|m| m.kind == "context" && m.name == lock.root)
            .ok_or(CoreError::EvidenceUnavailable)?;
        let digest = sha256_hex(&lock.canonical()?);
        let profile = if root.commit.is_empty() {
            json!({"name":profile_name,"root":lock.root,"kind":"local","lock_sha256":digest})
        } else {
            let mut profile = json!({"name":profile_name,"root":lock.root,"kind":"git","lock_sha256":digest,
                "source": root.source,"requirement":{"revision": root.commit}});
            if !root.directory.is_empty() {
                profile
                    .as_object_mut()
                    .ok_or(CoreError::EvidenceUnavailable)?
                    .insert("directory".into(), json!(root.directory));
            }
            profile
        };
        let members: Vec<_> = lock.members.iter().filter(|m|m.kind=="context").map(|m| {
            if m.commit.is_empty() {
                json!({"name":m.name,"version":m.version,"weight":m.weight,"overlay":m.overlay,"state_sha256":m.state_sha256})
            } else {
                json!({"name":m.name,"version":m.version,"weight":m.weight,"overlay":m.overlay,"commit":m.commit})
            }
        }).collect();
        let passthrough = if isolated {
            isolated_passthrough(h, &spec, &home)?
        } else {
            passthrough(&spec, credential, native_dir.as_deref(), native_store, (&home, &live))?
        };
        // Seed records survive re-materialization: seeds are tool-owned and never refreshed.
        let prior_raw = prior.as_ref().map(EnvMarker::raw);
        let mut seeds: BTreeSet<String> = prior_raw
            .and_then(|m| m.get("seeds"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
        let mut extra = serde_json::Map::new();
        match h {
            Harness::CodexCli => {
                let seeded = codex_seed(&home, &live, native_config.as_deref())?;
                if seeded.is_some() {
                    seeds.insert("config.toml".into());
                }
                let record = prior_raw.and_then(|m| m.get("codex_seed_record")).cloned().unwrap_or_else(|| {
                    json!({"revision":"C","native_mcp_servers":seeded.unwrap_or_default()})
                });
                extra.insert("codex_seed_record".into(), record);
            }
            Harness::ClaudeCode => {
                let (_, projects) = claude_seed(&home, &live, spec.launch_dir.as_deref(), false)?;
                seeds.extend([".claude.json".to_owned(), "settings.json".to_owned()]);
                extra.insert("seeded_projects".into(), json!(projects));
            }
            Harness::Antigravity | Harness::KimiCode => {}
        }
        // `HW-PARITY-007`: v7 only for a Codex home carrying its seed record, v3 otherwise.
        let version: u16 = if extra.contains_key("codex_seed_record") { 7 } else { 3 };
        let mut marker = json!({
            "version": version, "hash_version": 2, "profile": profile, "members": members,
            "precedence": lock.precedence.clone().unwrap_or_default(), "mode": "managed-home",
            "surfaces": surfaces, "passthrough": passthrough, "seeds": seeds
        });
        marker.as_object_mut().ok_or(CoreError::EvidenceUnavailable)?.extend(extra);
        let marker = EnvMarker::parse(&json_ccj::canonical(&marker)?)?;
        let mut bytes = serde_json::to_vec_pretty(marker.raw()).map_err(WireError::from)?;
        bytes.push(b'\n');
        atomic_write(&marker_path, &bytes)?;
        report.homes.push(HomeInspection { harness: name.into(), marker_version: Some(version), drift: Vec::new() });
    }
    Ok(report)
}
/// Marker parse, missing files, extra skill files, modified content and symlinks
/// become drift findings. Disabled homes are never probed, including markers.
pub fn inspect_managed_homes(
    env_root: &Path,
    enabled_mask: u32,
) -> Result<HomeMaterializeReport, ProfileError> {
    let mut report = HomeMaterializeReport::default();
    for h in CATALOG {
        if !enabled(enabled_mask, h)? {
            continue;
        }
        let mut inspection =
            HomeInspection { harness: h.canonical().into(), marker_version: None, drift: Vec::new() };
        let home = env_root.join(h.canonical());
        let result = (|| {
            let marker = EnvMarker::parse(&read_file(&home.join(".agent-environment.json"))?)?;
            let version = marker_version(&marker)?;
            inspection.marker_version = Some(version);
            let hash_version = if version < 3 { 1 } else { 2 };
            for (surface, value) in marker
                .raw()
                .get("surfaces")
                .and_then(Value::as_object)
                .ok_or(ProfileError::Invalid("marker surfaces"))?
            {
                let mut files = BTreeMap::new();
                for path in value
                    .get("paths")
                    .and_then(Value::as_array)
                    .ok_or(ProfileError::Invalid("surface paths"))?
                {
                    let path = path.as_str().ok_or(ProfileError::Invalid("surface path"))?;
                    RepoRelPath::parse(path)?;
                    let target = home.join(path);
                    reject_symlinks(&target)?;
                    if target.is_dir() {
                        for (relative, bytes) in read_surface_tree(&target)? {
                            if surface == "skills"
                                && let Err(error) = inert_mode(&target.join(&relative))
                            {
                                inspection.drift.push(format!("skills: {path}/{relative}: mode {error}"));
                            }
                            let relative = if surface == "skills" {
                                let (_, skills) = layout(h);
                                if path == skills {
                                    relative
                                } else {
                                    let alias = path
                                        .strip_prefix(&format!("{skills}/"))
                                        .ok_or(ProfileError::Invalid("skills surface"))?;
                                    format!("{alias}/{relative}")
                                }
                            } else {
                                relative
                            };
                            if files.insert(relative, bytes).is_some() {
                                return Err(ProfileError::Invalid("overlapping surface paths"));
                            }
                        }
                    } else {
                        files.insert(path.into(), read_file(&target)?);
                    }
                }
                if value.get("content_sha256").and_then(Value::as_str)
                    != Some(tree_hash(&files, hash_version)?.as_str())
                {
                    inspection.drift.push(format!("{surface}: digest mismatch"));
                }
            }
            Ok::<(), ProfileError>(())
        })();
        if let Err(error) = result {
            inspection.drift.push(format!("managed home: {error}"));
        }
        report.homes.push(inspection);
    }
    Ok(report)
}
