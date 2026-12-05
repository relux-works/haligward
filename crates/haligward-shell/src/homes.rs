//! Closed-catalog managed homes. Disabled harnesses are gated before path I/O.
#![forbid(unsafe_code)]
use crate::profiles::{ProfileError, atomic_write, private_dir, read_file, reject_symlinks};
use haligward_core::{self as core, CoreError, Harness};
use haligward_wire::{
    context::{ContextLock, EnvMarker},
    ident::{HarnessExt, ProfileId, RepoRelPath},
    json_ccj::{self, sha256_hex, tree_hash},
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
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
/// Credential selectors describe authority; they never cause ambient credential reads.
/// This writer creates inert contexts and skills only, without provisioning credentials.
pub fn materialize_managed_homes(
    env_root: &Path,
    profile_name: &str,
    lock: &ContextLock,
    root_context_md: &[u8],
    skills: &ManagedSkills,
    enabled_mask: u32,
    credential_stores: &BTreeMap<String, String>,
) -> Result<HomeMaterializeReport, ProfileError> {
    ProfileId::parse(profile_name)?;
    core::lock_schema_readable(lock.schema_version)?;
    lock.validate()?;
    let mut report = HomeMaterializeReport::default();
    for h in CATALOG {
        if !enabled(enabled_mask, h)? {
            continue;
        }
        let name = h.canonical();
        let home = env_root.join(name);
        reject_symlinks(&home)?;
        let credential = credential_stores.get(name).map(String::as_str).unwrap_or("native");
        if !["native", "file", "keychain"].contains(&credential) {
            return Err(CoreError::CredentialAuthorityUnsupported.into());
        }
        let (context_path, skills_path) = layout(h);
        managed_paths(&home, h, &BTreeSet::new())?;
        let marker_path = home.join(".agent-environment.json");
        atomic_write(&home.join(context_path), root_context_md)?;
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
        let mut context_paths = vec![context_path.to_owned()];
        let mut context_files = BTreeMap::from([(context_path.to_owned(), root_context_md.to_vec())]);
        if matches!(h, Harness::ClaudeCode) {
            for path in ["settings.json", ".claudememory.json"] {
                context_paths.push(path.into());
                context_files.insert(path.into(), read_file(&home.join(path))?);
            }
        }
        let mut surfaces = serde_json::Map::new();
        surfaces.insert("root-context".into(), surface(context_paths, tree_hash(&context_files, 2)?, true));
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
        let marker = json!({
            "version": 4, "hash_version": 2, "profile": profile, "members": members,
            "precedence": lock.precedence.clone().unwrap_or_default(), "mode": "managed-home",
            "surfaces": surfaces, "passthrough": [], "seeds": []
        });
        let marker = EnvMarker::parse(&json_ccj::canonical(&marker)?)?;
        atomic_write(&marker_path, &marker.write_v4()?)?;
        report.homes.push(HomeInspection {
            harness: name.into(),
            marker_version: Some(4),
            drift: Vec::new(),
        });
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
