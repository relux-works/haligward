//! Profile closure resolution, content-addressed storage and journaled publication.
#![forbid(unsafe_code)]
use crate::{gitops, homes};
use haligward_core::{self as core, CoreError, Posture, PublicationPhase};
use haligward_wire::{
    WireError,
    config::MachineConfig,
    context::{
        self, ContextLock, ContextManifest, FileSelection, LockMember, Precedence, QuickValidateExit, SkillFile,
        SkillFilter, SkillManifest,
    },
    ident::{ProfileId, RepoRelPath, SourceId},
    json_ccj::{self, sha256_hex, tree_hash},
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
    #[error("{0}")]
    Invalid(&'static str),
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

/// Refuse symlink ancestors as well as final components before local I/O.
pub(crate) fn reject_symlinks(path: &Path) -> Result<(), ProfileError> {
    let mut prefix = PathBuf::new();
    for component in path.components() {
        if matches!(component, std::path::Component::ParentDir) {
            return Err(CoreError::PathEscapeRefused.into());
        }
        prefix.push(component);
        match fs::symlink_metadata(&prefix) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(CoreError::PathEscapeRefused.into());
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}
pub(crate) fn read_file(path: &Path) -> Result<Vec<u8>, ProfileError> {
    reject_symlinks(path)?;
    let mut bytes = Vec::new();
    File::open(path)?.take(64 * 1024 * 1024 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > 64 * 1024 * 1024 {
        return Err(ProfileError::Invalid("file budget"));
    }
    Ok(bytes)
}
pub(crate) fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), ProfileError> {
    reject_symlinks(path)?;
    let parent = path.parent().ok_or(ProfileError::Invalid("file parent"))?;
    fs::create_dir_all(parent)?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|error| error.error)?;
    File::open(parent)?.sync_all()?;
    Ok(())
}
#[derive(Debug, Clone)]
pub struct InstallRequest {
    pub name: String,
    pub source: String,
    /// Local test repositories still need an explicit logical network identity.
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
}
struct Member {
    lock: LockMember,
    files: BTreeMap<String, Vec<u8>>,
    manifest: Value,
}
struct Closure<'a> {
    request: &'a InstallRequest,
    source: SourceId,
    commit: String,
    members: BTreeMap<String, Member>,
    active: BTreeSet<String>,
    edges: u32,
    weights: Value,
}
fn value_string<'a>(v: &'a Value, key: &str) -> Result<&'a str, ProfileError> {
    v.get(key).and_then(Value::as_str).ok_or(ProfileError::Invalid("missing string"))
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
fn trust(config: &MachineConfig, source: &SourceId) -> Result<(Posture, bool, Vec<PublicKey>), ProfileError> {
    let raw = config.raw();
    let posture = if raw.get("security_posture").and_then(Value::as_str) == Some("hardened") {
        Posture::Hardened
    } else {
        Posture::Permissive
    };
    let allowed = raw
        .get("allowed_sources")
        .and_then(Value::as_array)
        .is_some_and(|items| items.iter().filter_map(Value::as_str).any(|prefix| source.matches_prefix(prefix)));
    let env = raw.get("environments").unwrap_or(&Value::Null);
    let explicit = env.get("require_source_signers").and_then(Value::as_bool);
    let required = core::evaluate_require_signers(posture, explicit.is_some(), explicit.unwrap_or(false))?;
    let mut keys = Vec::new();
    if let Some(signers) = env.get("source_signers").and_then(|v| v.get(source.as_str())).and_then(Value::as_array) {
        for signer in signers {
            if signer.get("type").and_then(Value::as_str) != Some("ssh") {
                return Err(CoreError::SignerAlgUnsupported.into());
            }
            keys.push(parse_public_key(value_string(signer, "key")?)?);
        }
    }
    // Admission before network I/O, with cryptographic evidence still to follow.
    if !allowed {
        return Err(CoreError::SourceNotAllowed.into());
    }
    if required && keys.is_empty() {
        return Err(CoreError::SourceSignersMissing.into());
    }
    Ok((posture, required, keys))
}
fn open_source(
    home: &Path,
    raw: &str,
    source: &SourceId,
    reference: &str,
    config: &MachineConfig,
) -> Result<(PathBuf, String), ProfileError> {
    let (posture, required, signers) = trust(config, source)?;
    let repo = gitops::fetch_or_open_repo(&gitops::repo_cache_dir(home, source), raw, source)?;
    gitops::verify_cached_origin(&repo, source)?;
    let resolved = gitops::resolve_commit(&repo, reference)?;
    gitops::verify_git_object_trust(&repo, &resolved, posture, true, required, &signers)?;
    Ok((repo, resolved.commit))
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
        name: &str,
        pin: Pin<'_>,
        consumer: Option<&str>,
        requirement: &Value,
    ) -> Result<(), ProfileError> {
        let Pin { directory, source, commit, repo } = pin;
        ProfileId::parse(name)?;
        let key = format!("context:{name}");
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
            return Ok(());
        }
        self.active.insert(key.clone());
        let files: BTreeMap<_, _> =
            gitops::extract_tree_files(repo, commit, directory)?.into_iter().map(|(p, b)| (p.to_string(), b)).collect();
        let manifest = ContextManifest::parse(
            files.get("agent-context.json").ok_or(ProfileError::Invalid("agent-context.json missing"))?,
        )?;
        let root = consumer.is_none();
        core::check_non_root_weights(root, manifest.raw().get("weights").is_some())?;
        manifest.validate_root(root)?;
        if value_string(manifest.raw(), "name")? != name {
            return Err(ProfileError::Invalid("context name mismatch"));
        }
        if root {
            self.weights = manifest.raw().get("weights").cloned().unwrap_or(json!({}));
        }
        let raw = manifest.raw().clone();
        if let Some(requires) = raw.get("requires").and_then(Value::as_object) {
            for (family, declarations) in requires {
                for (child, declaration) in declarations.as_object().ok_or(ProfileError::Invalid("requires"))? {
                    let same = declaration.get("git").and_then(Value::as_str).is_none_or(|s| s == "self");
                    let child_directory = declaration.get("directory").and_then(Value::as_str).unwrap_or("");
                    let (child_source, child_commit, child_repo) = if same {
                        if let Some(selected) = declaration.get("revision").or_else(|| declaration.get("tag")) {
                            let selected =
                                gitops::resolve_commit(repo, selected.as_str().ok_or(ProfileError::Invalid("ref"))?)?;
                            if selected.commit != commit {
                                return Err(CoreError::SameRepoCommitMismatch.into());
                            }
                        }
                        if declaration.get("range").is_some() {
                            return Err(ProfileError::Invalid("relative ranges unsupported"));
                        }
                        (source.clone(), commit.to_owned(), repo.to_owned())
                    } else {
                        let url = value_string(declaration, "git")?;
                        let id = SourceId::parse(url)?;
                        let reference = declaration
                            .get("revision")
                            .or_else(|| declaration.get("tag"))
                            .and_then(Value::as_str)
                            .ok_or(ProfileError::Invalid("explicit revision or tag required"))?;
                        let (repo, pin) = open_source(home, url, &id, reference, &self.request.config)?;
                        (id, pin, repo)
                    };
                    match family.as_str() {
                        "contexts" => self.visit(
                            home,
                            child,
                            Pin {
                                directory: child_directory,
                                source: &child_source,
                                commit: &child_commit,
                                repo: &child_repo,
                            },
                            Some(name),
                            declaration,
                        )?,
                        "skills" => self.skill(
                            child,
                            Pin {
                                directory: child_directory,
                                source: &child_source,
                                commit: &child_commit,
                                repo: &child_repo,
                            },
                            name,
                            declaration,
                        )?,
                        _ => {
                            return Err(ProfileError::Invalid("MCP materialization requires a provider"));
                        }
                    }
                }
            }
        }
        let weight = self
            .weights
            .get(name)
            .and_then(Value::as_i64)
            .or_else(|| requirement.get("weight").and_then(Value::as_i64))
            .or_else(|| raw.get("weight").and_then(Value::as_i64))
            .unwrap_or(0);
        let member = LockMember {
            kind: "context".into(),
            name: name.into(),
            source: source.to_string(),
            directory: directory.into(),
            version: value_string(&raw, "version")?.into(),
            commit: commit.into(),
            state_sha256: String::new(),
            weight,
            required_by: consumer.into_iter().map(str::to_owned).collect(),
            overlay: false,
        };
        self.active.remove(&key);
        self.members.insert(key, Member { lock: member, files, manifest: raw });
        Ok(())
    }
    fn skill(&mut self, name: &str, pin: Pin<'_>, consumer: &str, declaration: &Value) -> Result<(), ProfileError> {
        let Pin { directory, source, commit, repo } = pin;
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
        let files: BTreeMap<_, _> = gitops::tree_files(repo, commit, directory)?
            .into_iter()
            .map(|(p, (bytes, executable))| (p.to_string(), SkillFile { bytes, executable, symlink: false }))
            .collect();
        let manifest_bytes = files.get("agent-skill.json").or_else(|| files.get("csk-skill.json"));
        let raw = if let Some(file) = manifest_bytes {
            json_ccj::parse(&file.bytes)?
        } else {
            json!({"schema_version":1,"name":name})
        };
        core::check_skill_inert(
            raw.get("commands").and_then(Value::as_object).is_some_and(|m| !m.is_empty()),
            ["build", "driver", "execution_policy"].iter().any(|k| raw.get(k).is_some()),
        )?;
        let manifest = SkillManifest::parse(&json_ccj::canonical(&raw)?)?;
        let filter = SkillFilter { producer: selection(manifest.raw())?, consumer: selection(declaration)? };
        let issues = filter.check(&files)?;
        if issues.iter().any(|i| i.severity == "error") {
            return Err(ProfileError::Invalid("skill guard refused"));
        }
        let skill_md = files.get("SKILL.md").ok_or(CoreError::RequiredSkillFileMissing)?;
        if context::quick_validate(&skill_md.bytes) != QuickValidateExit::Valid {
            return Err(ProfileError::Invalid("codex-quick-validate-v1 refused"));
        }
        let selected = filter.select(&files)?;
        let selected_files: BTreeMap<_, _> = selected
            .iter()
            .map(|p| Ok((p.clone(), files.get(p).ok_or(CoreError::RequiredSkillFileMissing)?.bytes.clone())))
            .collect::<Result<_, ProfileError>>()?;
        let records: Vec<_> = selected
            .iter()
            .map(|path| {
                let file = files.get(path).ok_or(CoreError::RequiredSkillFileMissing)?;
                Ok(json!({"path": path, "size": file.bytes.len(), "executable": file.executable,
                "sha256": format!("sha256:{}",sha256_hex(&file.bytes))}))
            })
            .collect::<Result<_, ProfileError>>()?;
        let lock = LockMember {
            kind: "skill".into(),
            name: name.into(),
            source: source.to_string(),
            directory: directory.into(),
            version: raw.get("version").and_then(Value::as_str).unwrap_or("").into(),
            commit: commit.into(),
            state_sha256: String::new(),
            weight: 0,
            required_by: vec![consumer.into()],
            overlay: false,
        };
        let declaration_path = if files.contains_key("agent-skill.json") {
            "agent-skill.json"
        } else if files.contains_key("csk-skill.json") {
            "csk-skill.json"
        } else {
            "SKILL.md"
        };
        let integrity = json!({
            "schema": "curator.skill-integrity/1", "name": name, "source": source, "commit": commit,
            "state_sha256": "", "directory": directory,
            "manifest_kind": if manifest_bytes.is_some() {"agent-skill"} else {"skill-md"},
            "declaration_path": declaration_path,
            "declaration_sha256": format!("sha256:{}",sha256_hex(&manifest.canonical()?)),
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
            self.members.insert(key, Member { lock, files: selected_files, manifest: integrity });
        }
        Ok(())
    }
}
impl ProfileManager {
    pub fn new(home: impl Into<PathBuf>) -> Self {
        Self { home: home.into() }
    }
    fn guard(&self) -> Result<nix::fcntl::Flock<File>, ProfileError> {
        reject_symlinks(&self.home)?;
        fs::create_dir_all(&self.home)?;
        let path = self.home.join(".publication-lock");
        reject_symlinks(&path)?;
        let file = OpenOptions::new().read(true).write(true).create(true).truncate(false).open(path)?;
        nix::fcntl::Flock::lock(file, nix::fcntl::FlockArg::LockExclusiveNonblock)
            .map_err(|_| ProfileError::Invalid("profile publication busy"))
    }
    pub fn install_profile(&self, req: InstallRequest) -> Result<InstallReport, ProfileError> {
        let _guard = self.guard()?;
        self.recover()?;
        let name = ProfileId::parse(&req.name)?;
        let preimages = self
            .publication_targets(name.as_str(), req.enabled_mask)?
            .into_iter()
            .map(|(key, path)| Ok((key, Self::preimage(&path)?)))
            .collect::<Result<BTreeMap<_, _>, ProfileError>>()?;
        let source = SourceId::parse(&req.source_id)?;
        let (repo, commit) = open_source(&self.home, &req.source, &source, &req.ref_spec, &req.config)?;
        let mut closure = Closure {
            request: &req,
            source: source.clone(),
            commit: commit.clone(),
            members: BTreeMap::new(),
            active: BTreeSet::new(),
            edges: 0,
            weights: json!({}),
        };
        closure.visit(
            &self.home,
            name.as_str(),
            Pin { directory: &req.directory, source: &source, commit: &commit, repo: &repo },
            None,
            &json!({}),
        )?;
        core::check_closure_budget(closure.members.len() as u32, closure.edges)?;
        let precedence: Precedence = req
            .config
            .raw()
            .get("environments")
            .and_then(|v| v.get("precedence"))
            .filter(|v| !v.is_null())
            .map(|v| json_ccj::decode(&json_ccj::canonical(v)?))
            .transpose()?
            .unwrap_or_default();
        let integrity: Vec<_> = closure
            .members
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
            root: req.name.clone(),
            members: closure.members.values().map(|m| m.lock.clone()).collect(),
            precedence: Some(precedence.clone()),
            codex_settings: Some(BTreeMap::new()),
            codex_settings_contributions: Some(Vec::new()),
            skill_plan: None,
            skill_plan_sha256: None,
            skill_integrity: Some(integrity),
            startup_verification_level: closure
                .members
                .get(&format!("context:{}", req.name))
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
        let stores = closure
            .members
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
        let stage = self.home.join(".publication");
        reject_symlinks(&stage)?;
        fs::create_dir_all(&stage)?;
        atomic_write(&stage.join("profile/lock.json"), &lock_bytes)?;
        atomic_write(&stage.join("profile/metadata.json"), &json_ccj::canonical(&metadata)?)?;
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
        self.publish(&req.name, req.enabled_mask, preimages)?;
        Ok(InstallReport {
            name: req.name,
            lock,
            lock_sha256: hash,
            emitted_order: order.iter().map(|m| m.name.clone()).collect(),
        })
    }
    fn store(&self, files: &BTreeMap<String, Vec<u8>>) -> Result<String, ProfileError> {
        let digest = tree_hash(files, 2)?;
        let key = digest.strip_prefix("sha256:").ok_or(ProfileError::Invalid("store digest"))?;
        let destination = self.home.join("store").join(key);
        reject_symlinks(&destination)?;
        if destination.exists() {
            if self.read_store(key)? != *files {
                return Err(ProfileError::Invalid("store tampered"));
            }
            return Ok(key.into());
        }
        fs::create_dir_all(self.home.join("store"))?;
        let stage = tempfile::tempdir_in(self.home.join("store"))?;
        for (path, bytes) in files {
            RepoRelPath::parse(path)?;
            atomic_write(&stage.path().join(path), bytes)?;
        }
        fs::rename(stage.path(), &destination)?;
        File::open(self.home.join("store"))?.sync_all()?;
        Ok(key.into())
    }
    fn read_store(&self, key: &str) -> Result<BTreeMap<String, Vec<u8>>, ProfileError> {
        if key.len() != 64 || !key.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
            return Err(ProfileError::Invalid("store key"));
        }
        let files = homes::read_surface_tree(&self.home.join("store").join(key))?;
        if tree_hash(&files, 2)? != format!("sha256:{key}") {
            return Err(ProfileError::Invalid("store integrity mismatch"));
        }
        Ok(files)
    }
    fn load(&self, name: &str) -> Result<(ContextLock, Metadata), ProfileError> {
        ProfileId::parse(name)?;
        let directory = self.home.join("profiles").join(name);
        let lock = ContextLock::parse(&read_file(&directory.join("lock.json"))?)?;
        core::lock_schema_readable(lock.schema_version)?;
        let metadata: Metadata = json_ccj::decode(&read_file(&directory.join("metadata.json"))?)?;
        if metadata.name != name || lock.root != name || lock.hash()? != metadata.lock_sha256 {
            return Err(ProfileError::Invalid("profile integrity mismatch"));
        }
        Ok((lock, metadata))
    }
    fn compose(&self, lock: &ContextLock, metadata: &Metadata) -> Result<Vec<u8>, ProfileError> {
        let precedence = lock.precedence.clone().unwrap_or_default();
        let mut rendered = context::render_root_context_v2(lock, &lock.hash()?, &precedence)?.into_bytes();
        let (winner, placement) = precedence.rules()?;
        for member in context::emitted_order(&lock.members, winner, placement)? {
            let files = self.read_store(
                metadata
                    .stores
                    .get(&format!("context:{}", member.name))
                    .ok_or(ProfileError::Invalid("context store missing"))?,
            )?;
            let manifest = ContextManifest::parse(
                files.get("agent-context.json").ok_or(ProfileError::Invalid("context manifest missing"))?,
            )?;
            if let Some(modules) =
                manifest.raw().get("context").and_then(|v| v.get("modules")).and_then(Value::as_array)
            {
                for module in modules {
                    let path = value_string(module, "path")?;
                    RepoRelPath::parse(path)?;
                    let bytes = files.get(path).ok_or(ProfileError::Invalid("context module missing"))?;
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
    fn skills(&self, lock: &ContextLock, metadata: &Metadata) -> Result<homes::ManagedSkills, ProfileError> {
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
                    .find(|manifest| manifest.get("name").and_then(Value::as_str) == Some(&member.name))
                    .ok_or(CoreError::EvidenceUnavailable)?;
                if manifest.get("content_sha256").and_then(Value::as_str) != Some(tree_hash(&files, 2)?.as_str()) {
                    return Err(WireError::LockDigestMismatch.into());
                }
            }
            skills.insert(member.name.clone(), files);
        }
        Ok(skills)
    }
    pub fn sync_profile(&self, name: &str, config: MachineConfig) -> Result<InstallReport, ProfileError> {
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
            let name = entry.file_name().into_string().map_err(|_| ProfileError::Invalid("profile name"))?;
            ProfileId::parse(&name)?;
            self.load(&name)?;
            names.push(name);
        }
        names.sort();
        Ok(names)
    }
    pub fn current_profile(&self) -> Result<Option<String>, ProfileError> {
        match read_file(&self.home.join("current")) {
            Ok(bytes) => {
                let name = String::from_utf8(bytes).map_err(|_| ProfileError::Invalid("current profile"))?;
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
        for path in self.publication_targets(name, metadata.enabled_mask)?.values() {
            reject_symlinks(path)?;
            if path.try_exists()? {
                fs::remove_dir_all(path)?;
            }
        }
        // Legacy and disabled homes are outside this profile's admitted effects.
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
            .flat_map(|(name, files)| files.into_iter().map(move |(path, bytes)| (format!("{name}/{path}"), bytes)))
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
                inspection.drift.push("root-context: differs from installed lock and store".into());
            }
            if !homes::read_surface_tree(&home.join(skills_path)).is_ok_and(|files| files == expected_skills) {
                inspection.drift.push("skills: differ from installed lock and store".into());
            }
            let marker = read_file(&home.join(".agent-environment.json"))
                .and_then(|b| context::EnvMarker::parse(&b).map_err(Into::into));
            if marker.is_ok_and(|marker| {
                marker.raw().get("profile").and_then(|v| v.get("lock_sha256")).and_then(Value::as_str)
                    != Some(lock_digest.as_str())
            }) {
                inspection.drift.push("marker: installed lock digest mismatch".into());
            }
        }
        Ok(ProfileStatus { name: name.into(), lock_sha256: lock.hash()?, homes })
    }
    pub fn profile_graph(&self, name: &str) -> Result<Vec<u8>, ProfileError> {
        let (lock, metadata) = self.load(name)?;
        let bytes = lock.canonical()?;
        let inputs = json!([{"root":name,"path":"lock.json","sha256":sha256_hex(&bytes),"bytes":bytes.len()}]);
        let id = |tuple: &[String]| {
            let framed: String = tuple.iter().map(|s| format!("{}:{s}", s.len())).collect();
            format!("n:{}", sha256_hex(framed.as_bytes()))
        };
        let mut identities = BTreeMap::new();
        for m in &lock.members {
            let tuple = vec![m.kind.clone(), m.name.clone(), m.source.clone(), m.commit.clone(), m.directory.clone()];
            identities.insert(format!("{}:{}", m.kind, m.name), (id(&tuple), tuple));
        }
        let precedence = lock.precedence.clone().unwrap_or_default();
        let (winner, placement) = precedence.rules()?;
        let order = context::emitted_order(&lock.members, winner, placement)?;
        let mut nodes = Vec::new();
        let mut edges = Vec::new();
        for m in &lock.members {
            let (node_id, tuple) =
                identities.get(&format!("{}:{}", m.kind, m.name)).ok_or(ProfileError::Invalid("graph identity"))?;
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
            let fields = node.as_object_mut().ok_or(ProfileError::Invalid("graph node"))?;
            if m.kind == "skill" {
                fields.insert("skill".into(), json!({"origin":"lock","materialization":"UNKNOWN"}));
            } else {
                let index =
                    order.iter().position(|item| item.name == m.name).ok_or(ProfileError::Invalid("graph order"))?;
                fields.insert("composition".into(), json!({
                    "requirement": {"form": "revision", "value": if m.commit.is_empty() {&m.state_sha256} else {&m.commit}},
                    "weight": m.weight, "order": index, "declaration": "lock.json"
                }));
            }
            nodes.push(node);
            for (index, parent) in m.required_by.iter().enumerate() {
                let (parent_id, _) =
                    identities.get(&format!("context:{parent}")).ok_or(ProfileError::Invalid("graph parent"))?;
                edges.push(json!({"from":parent_id,"to":node_id,"kind":if m.kind=="skill"{"requires-skill"}else{"requires-context"},"order":index}));
            }
        }
        let mut environments = Vec::new();
        for h in homes::CATALOG {
            if core::harness_effect_allowed(metadata.enabled_mask, h).is_ok() {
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
fn credential_stores(config: &MachineConfig, name: &str) -> BTreeMap<String, String> {
    let mut stores = BTreeMap::new();
    if let Some(all) = config.raw().get("environments").and_then(|v| v.get("credential_store")) {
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

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    name: String,
    enabled_mask: u32,
    committed: bool,
    preimages: BTreeMap<String, Option<String>>,
}
impl ProfileManager {
    fn publication_targets(&self, name: &str, mask: u32) -> Result<BTreeMap<String, PathBuf>, ProfileError> {
        let mut targets = BTreeMap::from([("profile".into(), self.home.join("profiles").join(name))]);
        for h in homes::CATALOG {
            match core::harness_effect_allowed(mask, h) {
                Ok(()) => {
                    use haligward_wire::ident::HarnessExt;
                    targets.insert(h.canonical().into(), self.home.join("environments").join(name).join(h.canonical()));
                }
                Err(CoreError::HarnessDisabled) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(targets)
    }
    fn preimage(path: &Path) -> Result<Option<String>, ProfileError> {
        reject_symlinks(path)?;
        if !path.exists() {
            return Ok(None);
        }
        Ok(Some(tree_hash(&homes::read_surface_tree(path)?, 2)?))
    }
    fn publish(&self, name: &str, mask: u32, preimages: BTreeMap<String, Option<String>>) -> Result<(), ProfileError> {
        let stage = self.home.join(".publication");
        let targets = self.publication_targets(name, mask)?;
        let observed = targets
            .iter()
            .map(|(k, p)| Ok((k.clone(), Self::preimage(p)?)))
            .collect::<Result<BTreeMap<_, _>, ProfileError>>()?;
        let phase = core::begin_publication(true, preimages == observed)?;
        let mut journal = Journal { name: name.into(), enabled_mask: mask, committed: false, preimages };
        atomic_write(&self.home.join(".publication.json"), &json_ccj::canonical(&journal)?)?;
        let result = (|| {
            for (key, path) in &targets {
                let matches = journal.preimages.get(key).ok_or(ProfileError::Invalid("journal preimage"))?
                    == &Self::preimage(path)?;
                core::commit_publication(phase, matches)?;
            }
            for (key, path) in &targets {
                core::commit_publication(phase, journal.preimages.get(key) == Some(&Self::preimage(path)?))?;
                reject_symlinks(path)?;
                if let Some(parent) = path.parent() {
                    fs::create_dir_all(parent)?;
                }
                if path.exists() {
                    let backup = stage.join("backup").join(key);
                    fs::create_dir_all(stage.join("backup"))?;
                    fs::rename(path, backup)?;
                }
                let source = if key == "profile" { stage.join("profile") } else { stage.join("environment").join(key) };
                fs::rename(source, path)?;
                File::open(path.parent().ok_or(ProfileError::Invalid("publication parent"))?)?.sync_all()?;
            }
            core::commit_publication(phase, true)?;
            journal.committed = true;
            atomic_write(&self.home.join(".publication.json"), &json_ccj::canonical(&journal)?)?;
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
            let journal: Journal = json_ccj::decode(&read_file(&path)?)?;
            ProfileId::parse(&journal.name)?;
            let phase = core::recover_publication(if journal.committed {
                PublicationPhase::Committed
            } else {
                PublicationPhase::Staged
            });
            let targets = self.publication_targets(&journal.name, journal.enabled_mask)?;
            if targets.keys().ne(journal.preimages.keys()) {
                return Err(ProfileError::Invalid("journal targets"));
            }
            if matches!(phase, PublicationPhase::Recovered) {
                for (key, target) in targets {
                    let backup = stage.join("backup").join(&key);
                    reject_symlinks(&backup)?;
                    reject_symlinks(&target)?;
                    if backup.try_exists()? {
                        if target.try_exists()? {
                            fs::remove_dir_all(&target)?;
                        }
                        fs::rename(backup, &target)?;
                    } else if journal.preimages.get(&key) == Some(&None) && target.try_exists()? {
                        fs::remove_dir_all(&target)?;
                    }
                }
            }
            // Remove the journal first: a subsequent cleanup can be repeated safely.
            fs::remove_file(&path)?;
            File::open(&self.home)?.sync_all()?;
        }
        if stage.try_exists()? {
            fs::remove_dir_all(stage)?;
        }
        Ok(())
    }
}
