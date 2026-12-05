//! Pure context/skill/lock/marker codecs and deterministic materialization.
use crate::{
    Result, WireError,
    config::{array, enumeration, member, object, shape, string},
    ident::{HarnessExt, ProfileId, RepoRelPath, SourceId},
    json_ccj::{self, sha256_hex},
    skill::{ManifestSource, SkillCapabilities, SkillRequirement, SkillRuntimeSpec},
    sshsig::object_id,
};
use haligward_core::types::{Harness, PlacementRule, WinnerRule};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LockMember {
    pub kind: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub directory: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub version: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub commit: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub state_sha256: String,
    pub weight: i64,
    pub required_by: Vec<String>,
    pub overlay: bool,
}
impl LockMember {
    pub fn pin(&self) -> String {
        if self.commit.is_empty() {
            format!("state sha256:{}", self.state_sha256)
        } else {
            format!("commit {}", self.commit)
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Precedence {
    pub winner: String,
    pub placement: String,
}
impl Default for Precedence {
    fn default() -> Self {
        Self {
            winner: "higher-weight".into(),
            placement: "winner-last".into(),
        }
    }
}
impl Precedence {
    pub fn rules(&self) -> Result<(WinnerRule, PlacementRule)> {
        let w = match self.winner.as_str() {
            "higher-weight" => WinnerRule::HigherWeight,
            "lower-weight" => WinnerRule::LowerWeight,
            _ => return Err(WireError::InvalidKnobValue),
        };
        let p = match self.placement.as_str() {
            "winner-last" => PlacementRule::WinnerLast,
            "winner-first" => PlacementRule::WinnerFirst,
            _ => return Err(WireError::InvalidKnobValue),
        };
        Ok((w, p))
    }
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextLock {
    pub schema_version: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash_version: Option<u8>,
    pub root: String,
    pub members: Vec<LockMember>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub precedence: Option<Precedence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codex_settings: Option<BTreeMap<String, Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codex_settings_contributions: Option<Vec<Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skill_plan: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skill_plan_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skill_integrity: Option<Vec<Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup_verification_level: Option<u8>,
}
fn package_version(s: &str) -> bool {
    let (base, pre) = s.split_once('-').map_or((s, None), |(b, p)| (b, Some(p)));
    let numeric = |s: &str| {
        !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s == "0" || !s.starts_with('0'))
    };
    base.split('.').count() == 3
        && base
            .split('.')
            .all(|p| numeric(p) && p.parse::<i64>().is_ok())
        && pre.is_none_or(|p| {
            p.split('.').all(|id| {
                !id.is_empty()
                    && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    && (!id.bytes().all(|b| b.is_ascii_digit()) || numeric(id))
            })
        })
}
fn digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn prefixed_digest(s: &str) -> bool {
    s.strip_prefix("sha256:").is_some_and(digest)
}
fn hashed(v: &Value) -> Result<String> {
    Ok(format!("sha256:{}", sha256_hex(&json_ccj::canonical(v)?)))
}
impl ContextLock {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let lock: Self = json_ccj::decode(bytes)?;
        lock.validate()?;
        Ok(lock)
    }
    pub fn validate(&self) -> Result<()> {
        if ![1, 2, 4, 5, 6].contains(&self.schema_version)
            || (self.schema_version == 1 && self.hash_version.is_some())
            || (self.schema_version != 1 && self.hash_version != Some(2))
        {
            return Err(WireError::UnsupportedLockSchema);
        }
        if self.members.len() > 256
            || self
                .members
                .iter()
                .map(|m| m.required_by.len())
                .sum::<usize>()
                > 1024
        {
            return Err(WireError::ClosureBudgetExceeded);
        }
        ProfileId::parse(&self.root)?;
        if !self
            .members
            .iter()
            .any(|m| m.kind == "context" && m.name == self.root)
        {
            return Err(WireError::InvalidKnobValue);
        }
        let mut previous = None;
        let mut pins = BTreeMap::new();
        for m in &self.members {
            ProfileId::parse(&m.name)?;
            if !["context", "mcp", "skill"].contains(&m.kind.as_str())
                || previous.is_some_and(|p| p >= (&m.kind, &m.name))
            {
                return Err(WireError::InvalidKnobValue);
            }
            previous = Some((&m.kind, &m.name));
            if !m.commit.is_empty() {
                if !object_id(&m.commit)
                    || !m.state_sha256.is_empty()
                    || SourceId::parse(&m.source)?.as_str() != m.source
                {
                    return Err(WireError::InvalidKnobValue);
                }
                if let Some(old) = pins.insert(&m.source, &m.commit)
                    && old != &m.commit
                {
                    return Err(WireError::SameRepoCommitMismatch);
                }
            } else if !digest(&m.state_sha256)
                || m.kind != "context"
                || !m.source.is_empty()
                || !m.directory.is_empty()
            {
                return Err(WireError::InvalidKnobValue);
            }
            if !m.directory.is_empty()
                && !(self.schema_version == 5 && m.kind == "skill" && m.directory == ".")
            {
                RepoRelPath::parse(&m.directory)?;
            }
            if (m.kind != "skill" || !m.version.is_empty()) && !package_version(&m.version)
                || !(0..=2_147_483_647).contains(&m.weight)
                || m.overlay && m.kind != "context"
            {
                return Err(WireError::InvalidKnobValue);
            }
            if !m
                .required_by
                .windows(2)
                .all(|w| matches!(w, [a,b] if a < b))
            {
                return Err(WireError::InvalidKnobValue);
            }
            for name in &m.required_by {
                ProfileId::parse(name)?;
            }
        }
        if self.schema_version >= 4 {
            self.precedence
                .as_ref()
                .ok_or(WireError::InvalidKnobValue)?
                .rules()?;
            if !self.codex_settings.as_ref().is_some_and(BTreeMap::is_empty)
                || !self
                    .codex_settings_contributions
                    .as_ref()
                    .is_some_and(Vec::is_empty)
            {
                return Err(WireError::InvalidKnobValue);
            }
        } else if self.precedence.is_some()
            || self.codex_settings.is_some()
            || self.codex_settings_contributions.is_some()
        {
            return Err(WireError::UnsupportedLockSchema);
        }
        if self.schema_version == 5 {
            let plan = self
                .skill_plan
                .as_ref()
                .ok_or(WireError::EvidenceUnavailable)?;
            validate_plan(plan)?;
            if self.skill_plan_sha256.as_deref() != Some(hashed(plan)?.as_str()) {
                return Err(WireError::LockDigestMismatch);
            }
        } else if self.skill_plan.is_some() || self.skill_plan_sha256.is_some() {
            return Err(WireError::UnsupportedLockSchema);
        }
        if self.schema_version == 6 {
            if self.startup_verification_level.is_some_and(|n| n > 3) {
                return Err(WireError::InvalidKnobValue);
            }
            let entries = self
                .skill_integrity
                .as_ref()
                .ok_or(WireError::EvidenceUnavailable)?;
            let skills: Vec<_> = self.members.iter().filter(|m| m.kind == "skill").collect();
            if entries.len() != skills.len() {
                return Err(WireError::EvidenceUnavailable);
            }
            let mut count = 0;
            let mut bytes = 0;
            for (entry, skill) in entries.iter().zip(skills) {
                validate_integrity(entry, skill, &mut count, &mut bytes)?;
            }
        } else if self.skill_integrity.is_some() || self.startup_verification_level.is_some() {
            return Err(WireError::UnsupportedLockSchema);
        }
        emitted_order(
            &self.members,
            WinnerRule::HigherWeight,
            PlacementRule::WinnerLast,
        )?;
        Ok(())
    }
    pub fn canonical(&self) -> Result<Vec<u8>> {
        self.validate()?;
        json_ccj::canonical(self)
    }
    pub fn hash(&self) -> Result<String> {
        Ok(format!("sha256:{}", sha256_hex(&self.canonical()?)))
    }
    /// Upgrades the writer carrier. Legacy skills require newly supplied v6
    /// evidence; absent evidence is never fabricated from a commit pin.
    pub fn canonical_v6(&self, integrity: Vec<Value>) -> Result<Vec<u8>> {
        self.validate()?;
        let mut lock = self.clone();
        lock.schema_version = 6;
        lock.hash_version = Some(2);
        lock.precedence.get_or_insert_with(Precedence::default);
        lock.codex_settings = Some(BTreeMap::new());
        lock.codex_settings_contributions = Some(Vec::new());
        lock.skill_plan = None;
        lock.skill_plan_sha256 = None;
        lock.skill_integrity = Some(integrity);
        lock.canonical()
    }
}
fn validate_plan(v: &Value) -> Result<()> {
    shape(
        v,
        "schema_version!:n nodes!:a edges!:a direct_constraints!:a",
    )?;
    if member(v, "schema_version")?.as_u64() != Some(1) {
        return Err(WireError::UnsupportedSchemaVersion);
    }
    for n in array(member(v, "nodes")?)? {
        shape(
            n,
            "kind!:s name!:s source!:s commit!:s directory!:s hash_version!:n content_sha256!:s",
        )?;
    }
    for e in array(member(v, "edges")?)? {
        shape(e, "consumer!:o provider!:s ref!:o mode!:s commands:l")?;
        shape(member(e, "consumer")?, "kind!:s name!:s")?;
        shape(member(e, "ref")?, "kind!:s value!:s")?;
    }
    for d in array(member(v, "direct_constraints")?)? {
        shape(
            d,
            "name!:s source!:s commit!:s directory!:s ref!:o declaration_sha256!:s",
        )?;
        shape(member(d, "ref")?, "kind!:s value!:s")?;
    }
    Ok(())
}
fn validate_integrity(
    entry: &Value,
    skill: &LockMember,
    count: &mut u64,
    bytes: &mut u64,
) -> Result<()> {
    shape(entry, "manifest!:o manifest_sha256!:s")?;
    let m = member(entry, "manifest")?;
    shape(
        m,
        "schema!:s name!:s source!:s commit!:s state_sha256!:s directory!:s manifest_kind!:s declaration_path!:s declaration_sha256!:s declaration!:o hash_version!:n content_sha256!:s files!:a file_selection:o context_files:l allow_exec:b",
    )?;
    if member(m, "schema")? != "curator.skill-integrity/1"
        || member(m, "hash_version")?.as_u64() != Some(2)
        || string(member(entry, "manifest_sha256")?)? != hashed(m)?
        || string(member(m, "declaration_sha256")?)? != hashed(member(m, "declaration")?)?
    {
        return Err(WireError::LockDigestMismatch);
    }
    for (key, expected) in [
        ("name", &skill.name),
        ("source", &skill.source),
        ("commit", &skill.commit),
        ("state_sha256", &skill.state_sha256),
        ("directory", &skill.directory),
    ] {
        if member(m, key)?.as_str() != Some(expected) {
            return Err(WireError::LockDigestMismatch);
        }
    }
    let source = ManifestSource::parse(string(member(m, "declaration_path")?)?)?;
    SkillRuntimeSpec::from_value(source, member(m, "declaration")?)?;
    let mut prior = None;
    for f in array(member(m, "files")?)? {
        shape(f, "path!:s size!:n executable!:b sha256!:s")?;
        let path = string(member(f, "path")?)?;
        RepoRelPath::parse(path)?;
        if prior.is_some_and(|p| p >= path) || !prefixed_digest(string(member(f, "sha256")?)?) {
            return Err(WireError::InvalidKnobValue);
        }
        prior = Some(path);
        *count += 1;
        *bytes = bytes
            .checked_add(
                member(f, "size")?
                    .as_u64()
                    .ok_or(WireError::InvalidKnobValue)?,
            )
            .ok_or(WireError::ClosureBudgetExceeded)?;
        if *count > 16384 || *bytes > 64 * 1024 * 1024 {
            return Err(WireError::ClosureBudgetExceeded);
        }
    }
    if !prefixed_digest(string(member(m, "content_sha256")?)?) {
        return Err(WireError::InvalidKnobValue);
    }
    if let Some(selection) = m.get("file_selection") {
        let selection: FileSelection = serde_json::from_value(selection.clone())?;
        selection.validate()?;
    }
    Ok(())
}
pub fn emitted_order(
    members: &[LockMember],
    winner: WinnerRule,
    placement: PlacementRule,
) -> Result<Vec<LockMember>> {
    if members.len() > 256 || members.iter().map(|m| m.required_by.len()).sum::<usize>() > 1024 {
        return Err(WireError::ClosureBudgetExceeded);
    }
    let mut map = BTreeMap::new();
    for m in members.iter().filter(|m| m.kind == "context") {
        if map.insert(m.name.clone(), m).is_some() {
            return Err(WireError::InvalidKnobValue);
        }
    }
    let mut indegree: BTreeMap<_, usize> = map.keys().map(|n| (n.clone(), 0)).collect();
    let mut outgoing = BTreeMap::new();
    for (name, m) in &map {
        let consumers: BTreeSet<_> = m
            .required_by
            .iter()
            .filter(|n| map.contains_key(*n))
            .cloned()
            .collect();
        for n in &consumers {
            if let Some(d) = indegree.get_mut(n) {
                *d += 1;
            }
        }
        outgoing.insert(name.clone(), consumers);
    }
    let mut ready: BTreeSet<_> = indegree
        .iter()
        .filter(|(_, d)| **d == 0)
        .map(|(n, _)| n.clone())
        .collect();
    let mut ordered = Vec::new();
    while let Some(name) = ready.pop_first() {
        ordered.push((*map.get(&name).ok_or(WireError::ClosureCycleDetected)?).clone());
        if let Some(consumers) = outgoing.get(&name) {
            for n in consumers {
                if let Some(d) = indegree.get_mut(n) {
                    *d -= 1;
                    if *d == 0 {
                        ready.insert(n.clone());
                    }
                }
            }
        }
    }
    if ordered.len() != map.len() {
        return Err(WireError::ClosureCycleDetected);
    }
    let ascending = matches!(winner, WinnerRule::HigherWeight)
        == matches!(placement, PlacementRule::WinnerLast);
    ordered.sort_by(|a, b| {
        if ascending {
            a.weight.cmp(&b.weight)
        } else {
            b.weight.cmp(&a.weight)
        }
    });
    Ok(ordered)
}
/// Exact Go Header bytes; callers append chapter/module parts with one LF.
pub fn render_root_context_v2(
    lock: &ContextLock,
    lock_hash: &str,
    precedence: &Precedence,
) -> Result<String> {
    lock.validate()?;
    if lock.hash()? != lock_hash {
        return Err(WireError::LockDigestMismatch);
    }
    let (w, p) = precedence.rules()?;
    let order = emitted_order(&lock.members, w, p)?;
    let root = lock
        .members
        .iter()
        .find(|m| m.kind == "context" && m.name == lock.root)
        .ok_or(WireError::InvalidKnobValue)?;
    let mut out = format!(
        "<!--\ncurator-root-context-v2\nroot: {} {} {}\n",
        root.name,
        root.version,
        root.pin()
    );
    for m in order {
        out.push_str(&format!(
            "member: {} {} {} weight {}{}\n",
            m.name,
            m.version,
            m.pin(),
            m.weight,
            if m.overlay { " overlay" } else { "" }
        ));
    }
    out.push_str(&format!("precedence: winner={} placement={}\nlock: {}\ngenerated: Haligward environments revision 1 (.spec/SPEC-COMPILED.md)\nnotice: generated file; direct edits are unsupported and are detected as drift; update the source profile repository or its composed profiles instead\n-->\n",precedence.winner,precedence.placement,lock_hash));
    Ok(out)
}
/// Go `ValidateModuleBytes`: UTF-8, LF-only, non-empty, exactly one trailing LF.
pub fn validate_module_bytes(payload: &[u8]) -> Result<()> {
    if std::str::from_utf8(payload).is_err()
        || payload.contains(&b'\r')
        || !payload.ends_with(b"\n")
        || payload.ends_with(b"\n\n")
    {
        return Err(WireError::InvalidKnobValue);
    }
    Ok(())
}
/// Go `ChapterPart`: `---` LF LF `## Context: <name> <version>` LF.
pub fn chapter_part(member: &LockMember) -> Vec<u8> {
    format!("---\n\n## Context: {} {}\n", member.name, member.version).into_bytes()
}
/// One declared module of a context member with its exact bytes; `class` `""` means `root`,
/// empty `environments` means every harness (a declared selector is never empty).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContextModule {
    pub path: String,
    pub class: String,
    pub environments: Vec<String>,
    pub bytes: Vec<u8>,
}
/// Go `Package`: `has_context` is false for a pure umbrella without a `context` section.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContextPackage {
    pub has_context: bool,
    pub modules: Vec<ContextModule>,
}
impl ContextPackage {
    /// Modules in manifest order; `read` returns the bytes of `context/<path>`.
    pub fn from_manifest(
        manifest: &ContextManifest,
        mut read: impl FnMut(&str) -> Option<Vec<u8>>,
    ) -> Result<Self> {
        let Some(context) = manifest.raw().get("context") else {
            return Ok(Self::default());
        };
        let mut modules = Vec::new();
        for m in array(member(context, "modules")?)? {
            let path = string(member(m, "path")?)?.to_owned();
            let class = m.get("class").map(string).transpose()?.unwrap_or("root").to_owned();
            let mut environments = Vec::new();
            for e in m.get("environments").map(array).transpose()?.into_iter().flatten() {
                environments.push(string(e)?.to_owned());
            }
            let bytes = read(&path).ok_or(WireError::EvidenceUnavailable)?;
            modules.push(ContextModule { path, class, environments, bytes });
        }
        Ok(Self { has_context: true, modules })
    }
}
/// `environments.transitive_system_modules`: the config spells exactly `drop` or `error`
/// (Go parity); `Allow` is the programmatic opt-in that admits every transitive package.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransitiveSystemPolicy {
    Drop,
    Error,
    Allow,
}
impl TransitiveSystemPolicy {
    /// Absent selects `error` under hardened posture and `drop` otherwise.
    pub fn from_config(config: &Value) -> Result<Self> {
        match config.get("environments").and_then(|e| e.get("transitive_system_modules")) {
            None if config.get("security_posture").and_then(Value::as_str) == Some("hardened") => {
                Ok(Self::Error)
            }
            None => Ok(Self::Drop),
            Some(v) => match v.as_str() {
                Some("drop") => Ok(Self::Drop),
                Some("error") => Ok(Self::Error),
                _ => Err(WireError::InvalidKnobValue),
            },
        }
    }
}
/// `environments.system_module_waivers[].package`: transitive packages admitted by name.
pub fn system_module_waivers(config: &Value) -> BTreeSet<String> {
    let waivers = config.get("environments").and_then(|e| e.get("system_module_waivers"));
    waivers.and_then(Value::as_array).into_iter().flatten()
        .filter_map(|w| w.get("package").and_then(Value::as_str).map(str::to_owned))
        .collect()
}
/// Go `Applicable`: modules of `class` that apply to `harness`, in manifest order.
pub fn applicable_modules<'a>(pkg: &'a ContextPackage, class: &str, harness: Harness) -> Vec<&'a ContextModule> {
    let (class, id) = (if class.is_empty() { "root" } else { class }, harness.canonical());
    pkg.modules
        .iter()
        .filter(|m| m.class == class || (m.class.is_empty() && class == "root"))
        .filter(|m| m.environments.is_empty() || m.environments.iter().any(|e| e == id))
        .collect()
}
/// Go `Monolithic`: `None` when the root declares no context; otherwise the header, then per
/// member with applicable root modules its chapter part and validated modules, joined by LF.
pub fn render_monolithic_for_harness(
    lock: &ContextLock,
    lock_hash: &str,
    precedence: &Precedence,
    harness: Harness,
    packages: &BTreeMap<String, ContextPackage>,
) -> Result<Option<Vec<u8>>> {
    if !packages.get(&lock.root).ok_or(WireError::EvidenceUnavailable)?.has_context {
        return Ok(None);
    }
    let mut parts = vec![render_root_context_v2(lock, lock_hash, precedence)?.into_bytes()];
    let (w, p) = precedence.rules()?;
    for member in emitted_order(&lock.members, w, p)? {
        let pkg = packages.get(&member.name).ok_or(WireError::EvidenceUnavailable)?;
        let modules = applicable_modules(pkg, "root", harness);
        if !modules.is_empty() {
            parts.push(chapter_part(&member));
        }
        for m in modules {
            validate_module_bytes(&m.bytes)?;
            parts.push(m.bytes.clone());
        }
    }
    Ok(Some(parts.join(&b'\n')))
}
/// Go `DirectSet`: the root, active overlays, and members the root or an overlay requires.
fn direct_set(lock: &ContextLock) -> BTreeSet<&str> {
    let contexts = || lock.members.iter().filter(|m| m.kind == "context");
    let overlays: BTreeSet<&str> = contexts().filter(|m| m.overlay).map(|m| m.name.as_str()).collect();
    let mut direct = overlays.clone();
    direct.insert(lock.root.as_str());
    for m in contexts() {
        if m.required_by.iter().any(|r| *r == lock.root || overlays.contains(r.as_str())) {
            direct.insert(m.name.as_str());
        }
    }
    direct
}
/// E2 admission without waivers; see [`check_system_modules_with_waivers`].
pub fn check_system_modules(
    lock: &ContextLock,
    precedence: &Precedence,
    harness: Harness,
    packages: &BTreeMap<String, ContextPackage>,
    policy: TransitiveSystemPolicy,
) -> Result<Vec<(String, String)>> {
    check_system_modules_with_waivers(lock, precedence, harness, packages, policy, &BTreeSet::new())
}
/// Go `ClassifySystemModules`: applicable `system` modules of transitive, unwaived members in
/// emitted order. `Drop` returns them as `(member, path)` diagnostics, `Error` refuses when any
/// exists, `Allow` admits them all.
pub fn check_system_modules_with_waivers(
    lock: &ContextLock,
    precedence: &Precedence,
    harness: Harness,
    packages: &BTreeMap<String, ContextPackage>,
    policy: TransitiveSystemPolicy,
    waivers: &BTreeSet<String>,
) -> Result<Vec<(String, String)>> {
    lock.validate()?;
    let (w, p) = precedence.rules()?;
    let direct = direct_set(lock);
    let mut dropped = Vec::new();
    for member in emitted_order(&lock.members, w, p)? {
        let pkg = packages.get(&member.name).ok_or(WireError::EvidenceUnavailable)?;
        if direct.contains(member.name.as_str()) || waivers.contains(&member.name) {
            continue;
        }
        for m in applicable_modules(pkg, "system", harness) {
            dropped.push((member.name.clone(), m.path.clone()));
        }
    }
    match policy {
        TransitiveSystemPolicy::Error if !dropped.is_empty() => Err(WireError::InvalidKnobValue),
        TransitiveSystemPolicy::Allow => Ok(Vec::new()),
        _ => Ok(dropped),
    }
}

macro_rules! document {
    ($name:ident, $validate:ident) => {
        #[derive(Debug, Clone, PartialEq, Serialize)]
        #[serde(transparent)]
        pub struct $name(Value);
        impl $name {
            pub fn parse(bytes: &[u8]) -> Result<Self> {
                let v = json_ccj::parse(bytes)?;
                $validate(&v)?;
                Ok(Self(v))
            }
            pub fn raw(&self) -> &Value {
                &self.0
            }
            pub fn canonical(&self) -> Result<Vec<u8>> {
                json_ccj::canonical(&self.0)
            }
        }
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(
                d: D,
            ) -> std::result::Result<Self, D::Error> {
                let raw = Box::<serde_json::value::RawValue>::deserialize(d)?;
                Self::parse(raw.get().as_bytes()).map_err(serde::de::Error::custom)
            }
        }
    };
}
document!(ContextManifest, validate_context);
document!(SkillManifest, validate_skill);
document!(EnvMarker, validate_marker);
impl ContextManifest {
    pub fn validate_root(&self, is_root: bool) -> Result<()> {
        if !is_root && self.0.get("weights").is_some() {
            Err(WireError::NonRootWeightsForbidden)
        } else {
            Ok(())
        }
    }
}
fn validate_context(v: &Value) -> Result<()> {
    shape(
        v,
        "schema_version!:n name!:s version!:s weight:n weights:o context:o requires:o codex_settings:o startup_verification:o",
    )?;
    let schema = member(v, "schema_version")?
        .as_u64()
        .filter(|n| (1..=5).contains(n))
        .ok_or(WireError::UnsupportedSchemaVersion)?;
    ProfileId::parse(string(member(v, "name")?)?)?;
    if !package_version(string(member(v, "version")?)?) {
        return Err(WireError::InvalidKnobValue);
    }
    for weight in v.get("weight").into_iter().chain(
        v.get("weights")
            .and_then(Value::as_object)
            .into_iter()
            .flat_map(|m| m.values()),
    ) {
        if !weight.as_u64().is_some_and(|w| w <= 2_147_483_647) {
            return Err(WireError::InvalidKnobValue);
        }
    }
    for name in v.get("weights").and_then(Value::as_object).into_iter().flat_map(|m| m.keys()) {
        ProfileId::parse(name)?;
    }
    // `codex_settings` is a v2+ placeholder: `{}` is accepted and carried by no DTO field.
    if let Some(settings) = v.get("codex_settings") {
        if schema < 2 {
            return Err(WireError::UnknownField);
        }
        if !object(settings)?.is_empty() {
            return Err(WireError::InvalidKnobValue);
        }
    }
    if let Some(start) = v.get("startup_verification") {
        if schema < 3 {
            return Err(WireError::UnsupportedSchemaVersion);
        }
        crate::config::validate_startup(start)?;
    }
    if let Some(c) = v.get("context") {
        shape(c, "modules!:a")?;
        let mut paths = BTreeSet::new();
        for m in array(member(c, "modules")?)? {
            shape(m, "path!:s environments:l class:s")?;
            let path = string(member(m, "path")?)?;
            RepoRelPath::parse(path)?;
            if !paths.insert(path) {
                return Err(WireError::InvalidKnobValue);
            }
            if let Some(c) = m.get("class") {
                enumeration(c, "root|system")?;
            }
            if let Some(envs) = m.get("environments") {
                // Go `identifierList(raw, true)`: a declared selector is non-empty and unique.
                let mut seen = BTreeSet::new();
                for e in array(envs)? {
                    Harness::parse(string(e)?)?;
                    if !seen.insert(string(e)?) {
                        return Err(WireError::InvalidKnobValue);
                    }
                }
                if seen.is_empty() {
                    return Err(WireError::InvalidKnobValue);
                }
            }
        }
    }
    if let Some(reqs) = v.get("requires") {
        shape(reqs, "contexts:o skills:o mcp:o")?;
        for (family, reqs) in object(reqs)? {
            for (name, r) in object(reqs)? {
                ProfileId::parse(name)?;
                let fields = match family.as_str() {
                    "contexts" => "git:s range:s tag:s revision:s directory:s weight:n",
                    "mcp" => "git:s range:s tag:s revision:s directory:s",
                    _ => {
                        "git:s range:s tag:s revision:s directory:s mode:s commands:l files:o include:l exclude:l capabilities:o"
                    }
                };
                shape(r, fields)?;
                let dir = r.get("directory").map(string).transpose()?;
                if let Some(dir) = dir {
                    RepoRelPath::parse(dir)?;
                }
                let git = r.get("git").map(string).transpose()?;
                let relative = git.is_none() || git == Some("self");
                if relative && dir.is_none() {
                    return Err(WireError::InvalidSourceIdentity);
                }
                if let Some(git) = git.filter(|g| *g != "self") {
                    SourceId::parse_network_uri(git)?;
                }
                let selectors = ["range", "tag", "revision"]
                    .iter()
                    .filter(|k| r.get(**k).is_some())
                    .count();
                if selectors > 1 || !relative && selectors != 1 {
                    return Err(WireError::InvalidKnobValue);
                }
                if family != "skills" {
                    continue;
                }
                SkillRequirement::parse(r)?;
                let [files, include, exclude] = ["files", "include", "exclude"].map(|k| r.get(k).is_some());
                if files && (include || exclude) || schema < 2 && (files || include || exclude) {
                    return Err(WireError::InvalidKnobValue);
                }
                if let Some(files) = r.get("files") {
                    let f: FileSelection = serde_json::from_value(files.clone())?;
                    f.validate()?;
                }
                if let Some(capabilities) = r.get("capabilities") {
                    if schema < 4 {
                        return Err(WireError::UnsupportedSchemaVersion);
                    }
                    SkillCapabilities::parse(capabilities)?;
                }
            }
        }
    }
    Ok(())
}
/// The legacy manifest grammar; declared commands and roots are typed, not refused.
fn validate_skill(v: &Value) -> Result<()> {
    SkillRuntimeSpec::from_value(ManifestSource::AgentSkill, v).map(drop)
}
fn validate_marker(v: &Value) -> Result<()> {
    shape(
        v,
        "version!:n hash_version:n profile!:o members!:a precedence!:o mode!:s surfaces!:o passthrough:a seeds:l seeded_projects:l seed_links:l codex_seed_record:o codex_settings:o credential_source:o",
    )?;
    let version = member(v, "version")?
        .as_u64()
        .filter(|n| matches!(n, 1..=4 | 7))
        .ok_or(WireError::UnsupportedMarkerSchema)?;
    if version != 7 && (v.get("codex_settings").is_some() || v.get("credential_source").is_some()) {
        return Err(WireError::UnsupportedMarkerSchema);
    }
    if version >= 3 && v.get("hash_version").and_then(Value::as_u64) != Some(2)
        || version <= 2 && v.get("hash_version").is_some()
    {
        return Err(WireError::UnsupportedMarkerSchema);
    }
    let profile = member(v, "profile")?;
    shape(
        profile,
        "name!:s root!:s kind!:s lock_sha256!:s source:s requirement:o directory:s source_path:s imported_from_native:b",
    )?;
    for k in ["name", "root"] {
        ProfileId::parse(string(member(profile, k)?)?)?;
    }
    if !digest(string(member(profile, "lock_sha256")?)?) {
        return Err(WireError::InvalidKnobValue);
    }
    match member(profile, "kind")?.as_str() {
        Some("git") => {
            if profile.get("source_path").is_some() || profile.get("imported_from_native").is_some()
            {
                return Err(WireError::InvalidKnobValue);
            }
            SourceId::parse(string(member(profile, "source")?)?)?;
            let r = member(profile, "requirement")?;
            if shape(r, "range:s tag:s revision:s")?.len() != 1 {
                return Err(WireError::InvalidKnobValue);
            }
            if let Some(dir) = profile.get("directory") {
                RepoRelPath::parse(string(dir)?)?;
            }
        }
        Some("local") => {
            if object(profile)?.len() != 4 {
                return Err(WireError::InvalidKnobValue);
            }
        }
        Some("path") => {
            if string(member(profile, "source_path")?)?.is_empty()
                || ["source", "requirement", "directory"]
                    .iter()
                    .any(|k| profile.get(*k).is_some())
                || profile
                    .get("imported_from_native")
                    .is_some_and(|v| v.as_bool() != Some(true))
            {
                return Err(WireError::InvalidKnobValue);
            }
        }
        _ => return Err(WireError::InvalidKnobValue),
    }
    let mut names = BTreeSet::new();
    for m in array(member(v, "members")?)? {
        shape(
            m,
            "name!:s version!:s commit:s state_sha256:s weight!:n overlay!:b source_path:s",
        )?;
        let name = string(member(m, "name")?)?;
        ProfileId::parse(name)?;
        if !names.insert(name) {
            return Err(WireError::InvalidKnobValue);
        }
        let commit = m.get("commit").and_then(Value::as_str);
        let state = m.get("state_sha256").and_then(Value::as_str);
        if !(commit.is_some_and(object_id) && state.is_none() && m.get("source_path").is_none()
            || state.is_some_and(digest) && commit.is_none())
        {
            return Err(WireError::InvalidKnobValue);
        }
    }
    if !names.contains(string(member(profile, "root")?)?) {
        return Err(WireError::InvalidKnobValue);
    }
    let precedence: Precedence = serde_json::from_value(member(v, "precedence")?.clone())?;
    precedence.rules()?;
    let mode = string(member(v, "mode")?)?;
    enumeration(member(v, "mode")?, "managed-home|linked|copied")?;
    if mode == "managed-home" {
        array(member(v, "passthrough")?)?;
        array(member(v, "seeds")?)?;
        for p in array(member(v, "passthrough")?)? {
            shape(
                p,
                "path:s isolation:s strategy!:s source_role:s backend:s backend_version:s provenance:s",
            )?;
            enumeration(
                member(p, "strategy")?,
                "per-home-keychain|ambient|keyring-preferred|file-link|in-place",
            )?;
            if version == 1 {
                if object(p)?
                    .keys()
                    .any(|k| !["path", "strategy"].contains(&k.as_str()))
                {
                    return Err(WireError::InvalidKnobValue);
                }
                RepoRelPath::parse(string(member(p, "path")?)?)?;
            } else {
                enumeration(member(p, "isolation")?, "shared|isolated")?;
                enumeration(member(p, "source_role")?, "native|managed")?;
                enumeration(member(p, "backend")?, "file|keychain|ambient")?;
                enumeration(member(p, "provenance")?, "provisioned|repaired|migrated")?;
                if string(member(p, "backend_version")?)?.is_empty() {
                    return Err(WireError::InvalidKnobValue);
                }
                let linkless = member(p, "strategy")? == "ambient"
                    || member(p, "backend")? == "ambient"
                    || member(p, "strategy")? == "per-home-keychain"
                        && member(p, "isolation")? == "isolated";
                if linkless {
                    if p.get("path").is_some() {
                        return Err(WireError::InvalidKnobValue);
                    }
                } else {
                    RepoRelPath::parse(string(member(p, "path")?)?)?;
                }
            }
        }
        if let Some(seed) = v.get("codex_seed_record") {
            shape(seed, "revision!:s native_mcp_servers!:l")?;
            enumeration(member(seed, "revision")?, "A|B|C")?;
        }
    } else if [
        "passthrough",
        "seeds",
        "seeded_projects",
        "seed_links",
        "codex_seed_record",
    ]
    .iter()
    .any(|k| v.get(*k).is_some())
    {
        return Err(WireError::InvalidKnobValue);
    }
    for (key, s) in object(member(v, "surfaces")?)? {
        if !["root-context", "skills", "system-prompt", "mcp"].contains(&key.as_str()) {
            return Err(WireError::UnknownField);
        }
        shape(s, "paths!:l form:s content_sha256!:s copies:a")?;
        if key == "root-context" {
            enumeration(member(s, "form")?, "monolithic|referenced")?;
        } else if s.get("form").is_some() {
            return Err(WireError::InvalidKnobValue);
        }
        if !prefixed_digest(string(member(s, "content_sha256")?)?) {
            return Err(WireError::InvalidKnobValue);
        }
        let mut paths = BTreeSet::new();
        for p in array(member(s, "paths")?)? {
            let p = string(p)?;
            RepoRelPath::parse(p)?;
            if !paths.insert(p) {
                return Err(WireError::InvalidKnobValue);
            }
        }
        if mode == "copied" {
            if s.get("copies").is_some() {
                return Err(WireError::InvalidKnobValue);
            }
        } else {
            for copy in array(member(s, "copies")?)? {
                shape(copy, "path!:s reason!:s")?;
                if !paths.contains(string(member(copy, "path")?)?) {
                    return Err(WireError::InvalidKnobValue);
                }
                enumeration(
                    member(copy, "reason")?,
                    "symlink-fallback|claude-code-root-context",
                )?;
            }
        }
    }
    Ok(())
}
/// Managed-home marker writer version: `7` for a Codex home carrying `codex_seed_record`,
/// otherwise `3`; the reader keeps `1..=4 | 7`.
pub const fn preferred_marker_version(has_codex_seed: bool) -> u16 {
    if has_codex_seed { 7 } else { 3 }
}
impl EnvMarker {
    /// Current requested writer is v4, retaining the v3 hash-v2 field grammar.
    pub fn write_v4(&self) -> Result<Vec<u8>> {
        let mut v = self.0.clone();
        let obj = v.as_object_mut().ok_or(WireError::InvalidKnobValue)?;
        // Hash-v1 identities require recomputation by the caller before upgrade.
        if obj
            .get("version")
            .and_then(Value::as_u64)
            .is_some_and(|n| n < 3)
        {
            return Err(WireError::EvidenceUnavailable);
        }
        obj.insert("version".into(), json!(4));
        validate_marker(&v)?;
        let mut bytes = serde_json::to_vec_pretty(&v)?;
        bytes.push(b'\n');
        Ok(bytes)
    }
}
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileSelection {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
}
fn glob_matches(pattern: &str, path: &str) -> bool {
    let Ok(pattern) = glob::Pattern::new(pattern) else {
        return false;
    };
    let options = glob::MatchOptions {
        case_sensitive: true,
        require_literal_separator: true,
        require_literal_leading_dot: false,
    };
    let mut candidate = Some(path);
    while let Some(p) = candidate {
        if pattern.matches_with(p, options) {
            return true;
        }
        candidate = p.rsplit_once('/').map(|(parent, _)| parent);
    }
    false
}
impl FileSelection {
    pub fn validate(&self) -> Result<()> {
        for list in [&self.include, &self.exclude] {
            let mut seen = BTreeSet::new();
            if list.len() > 256 {
                return Err(WireError::SkillBoundsExceeded);
            }
            for p in list {
                RepoRelPath::parse(p)?;
                glob::Pattern::new(p).map_err(|_| WireError::InvalidKnobValue)?;
                if !seen.insert(p) {
                    return Err(WireError::InvalidKnobValue);
                }
            }
        }
        for p in &self.exclude {
            if self.include.contains(p)
                || [
                    "SKILL.md",
                    "agent-skill.json",
                    "csk-skill.json",
                    "agents/runtime.json",
                ]
                .iter()
                .any(|path| glob_matches(p, path))
            {
                return Err(WireError::RequiredSkillFileMissing);
            }
        }
        Ok(())
    }
    fn permits(&self, path: &str) -> bool {
        ((self.include.is_empty() && "SKILL.md agents references .skill_triggers assets templates examples data scripts agent-skill.json csk-skill.json".split_whitespace().any(|root| path == root || path.strip_prefix(root).is_some_and(|p| p.starts_with('/')))) || self.include.iter().any(|p| glob_matches(p, path)))
            && !self.exclude.iter().any(|p| glob_matches(p, path))
    }
}
#[derive(Debug, Clone, Default)]
pub struct SkillFilter {
    pub producer: FileSelection,
    pub consumer: FileSelection,
    /// Hard exclusions (paths and their descendants) that no include can resurrect.
    pub withheld: Vec<String>,
}
#[derive(Debug, Clone)]
pub struct SkillFile {
    pub bytes: Vec<u8>,
    pub executable: bool,
    pub symlink: bool,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SkillIssue {
    pub code: &'static str,
    pub severity: &'static str,
    pub path: String,
}
impl SkillFilter {
    /// Two independent gates: consumer includes cannot resurrect producer exclusions.
    pub fn select(&self, files: &BTreeMap<String, SkillFile>) -> Result<Vec<String>> {
        self.producer.validate()?;
        self.consumer.validate()?;
        let mut selected = Vec::new();
        if files.len() > 16384
            || files.values().map(|f| f.bytes.len()).sum::<usize>() > 64 * 1024 * 1024
        {
            return Err(WireError::SkillBoundsExceeded);
        }
        for (path, file) in files {
            RepoRelPath::parse(path)?;
            if file.symlink {
                return Err(WireError::PathEscapeRefused);
            }
            let excluded = path.split('/').any(|part| ".git .github .gitlab-ci.yml .venv __pycache__ *.pyc node_modules tests test __tests__ README* CHANGELOG* LICENSE* Makefile setup.py pyproject.toml requirements*.txt .DS_Store .gitignore".split_whitespace().any(|p| glob_matches(p,part)));
            let withheld = self.withheld.iter().any(|w| {
                path.strip_prefix(w.as_str()).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
            });
            if !excluded
                && !withheld
                && (path == "SKILL.md"
                    || self.producer.permits(path) && self.consumer.permits(path))
            {
                selected.push(path.clone());
            }
        }
        if !selected.iter().any(|p| p == "SKILL.md") {
            return Err(WireError::RequiredSkillFileMissing);
        }
        Ok(selected)
    }
    pub fn check(&self, files: &BTreeMap<String, SkillFile>) -> Result<Vec<SkillIssue>> {
        let selected = self.select(files)?;
        let mut issues = Vec::new();
        let secrets = regex::Regex::new(r"-----BEGIN [A-Z ]*PRIVATE KEY-----|ghp_[A-Za-z0-9]{30,}|sk-ant-[A-Za-z0-9_-]{20,}|sk-proj-[A-Za-z0-9_-]{20,}").map_err(|_| WireError::InvalidKnobValue)?;
        let links = regex::Regex::new(r"\[[^\]]*\]\(([^)\s]+)\)")
            .map_err(|_| WireError::InvalidKnobValue)?;
        for path in &selected {
            let file = files.get(path).ok_or(WireError::RequiredSkillFileMissing)?;
            let text = String::from_utf8_lossy(&file.bytes);
            let mut issue = |code, severity| {
                issues.push(SkillIssue {
                    code,
                    severity,
                    path: path.clone(),
                })
            };
            if path == "SKILL.md" {
                if file.bytes.len() > 24576 {
                    issue("skill.skill_md_size_exceeded", "error");
                } else if file.bytes.len() > 8192 {
                    issue("skill.skill_md_size_warning", "warn");
                }
                for cap in links.captures_iter(&text) {
                    if let Some(target) = cap.get(1) {
                        let target = target.as_str().split('#').next().unwrap_or_default();
                        if !target.is_empty()
                            && !target.contains("://")
                            && !target.starts_with("mailto:")
                            && !selected
                                .iter()
                                .any(|s| s == target.trim_start_matches("./"))
                        {
                            issue("skill.broken_relative_reference", "warn");
                        }
                    }
                }
            }
            if text.chars().any(|c| matches!(c,'\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{e0000}'..='\u{e007f}')) { issue("skill.hidden_unicode_injection","error"); }
            if secrets.is_match(&text) {
                issue("skill.secret_detected", "error");
            }
            if path.starts_with("scripts/") {
                if !text.lines().next().is_some_and(|l| {
                    l.strip_prefix("#!")
                        .is_some_and(|p| p.trim().starts_with('/'))
                }) {
                    issue("skill.script_missing_shebang", "warn");
                }
                if !file.executable {
                    issue("skill.script_not_executable", "warn");
                }
            }
        }
        Ok(issues)
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum QuickValidateExit {
    Valid = 0,
    Invalid = 1,
    Usage = 2,
    Unavailable = 3,
}
fn is_yaml_non_string_plain_scalar(v: &str) -> bool {
    matches!(
        v,
        "true" | "false" | "True" | "False" | "TRUE" | "FALSE" | "null" | "Null" | "NULL" | "~"
    ) || v.starts_with('[')
        || v.starts_with('{')
        || v.parse::<i64>().is_ok()
        || v.parse::<f64>().is_ok()
}

/// Bounded zero-dep YAML frontmatter parser for `codex-quick-validate-v1`
/// (avoids unmaintained `serde_yaml` / RUSTSEC-2024-0320).
fn strip_yaml_comment(line: &str) -> &str {
    let mut quote = None;
    let mut escaped = false;
    let mut previous_space = true;
    for (i, c) in line.char_indices() {
        if escaped {
            escaped = false;
        } else if quote == Some('"') && c == '\\' {
            escaped = true;
        } else if quote == Some(c) {
            quote = None;
        } else if quote.is_none() {
            if c == '#' && previous_space {
                return line.get(..i).unwrap_or_default();
            }
            if c == '\'' || c == '"' {
                quote = Some(c);
            }
        }
        previous_space = c.is_whitespace();
    }
    line
}
fn parse_frontmatter_map(yaml: &str) -> Option<BTreeMap<String, Option<String>>> {
    let mut map: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut active_key: Option<String> = None;
    for raw in yaml.lines() {
        let raw = strip_yaml_comment(raw);
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed == "-" || trimmed.starts_with("- ") {
            let key = active_key.as_deref()?;
            map.insert(key.to_owned(), None);
            continue;
        }
        if raw.starts_with(' ') || raw.starts_with('\t') {
            let key = active_key.as_deref()?;
            if let Some(value) = map.get_mut(key) {
                let val = value.get_or_insert_with(String::new);
                if !val.is_empty() {
                    val.push(' ');
                }
                val.push_str(trimmed);
            }
            continue;
        }
        let (k, rest) = raw.split_once(':')?;
        let key = k.trim();
        if key.is_empty() || map.contains_key(key) {
            return None;
        }
        let v_trim = rest.trim();
        let value = if v_trim.starts_with('"') && v_trim.ends_with('"') && v_trim.len() >= 2 {
            Some(serde_json::from_str::<String>(v_trim).ok()?)
        } else if let Some(inner) = v_trim.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
            Some(inner.replace("''", "'"))
        } else if matches!(v_trim, "|" | ">" | "|-" | ">-") {
            Some(String::new())
        } else if v_trim.is_empty() || is_yaml_non_string_plain_scalar(v_trim) {
            None
        } else {
            Some(v_trim.to_owned())
        };
        map.insert(key.to_owned(), value);
        active_key = Some(key.to_owned());
    }
    Some(map)
}

/// codex-quick-validate-v1 frontmatter contract; no filesystem or execution.
pub fn quick_validate(skill_md: &[u8]) -> QuickValidateExit {
    fn valid(bytes: &[u8]) -> Option<()> {
        if bytes.len() > 24576 {
            return None;
        }
        let text = std::str::from_utf8(bytes).ok()?;
        let rest = text.strip_prefix("---\n")?;
        let (yaml, tail) = rest.split_once("\n---")?;
        if !tail.is_empty() && !tail.starts_with('\n') {
            return None;
        }
        let map = parse_frontmatter_map(yaml)?;
        for k in map.keys() {
            if ![
                "name",
                "description",
                "license",
                "allowed-tools",
                "metadata",
                "compatibility",
                "triggers",
                "version",
                "tools",
                "globs",
            ]
            .contains(&k.as_str())
            {
                return None;
            }
        }
        let name = map.get("name")?.as_deref()?;
        let desc = map.get("description")?.as_deref()?;
        if name.is_empty()
            || name.len() > 64
            || name.starts_with('-')
            || name.ends_with('-')
            || name.contains("--")
            || !name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            || desc.is_empty()
            || desc.chars().count() > 1024
            || desc.contains(['<', '>'])
        {
            return None;
        }
        Some(())
    }
    if valid(skill_md).is_some() {
        QuickValidateExit::Valid
    } else {
        QuickValidateExit::Invalid
    }
}
