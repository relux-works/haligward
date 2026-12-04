//! Real Git + OpenSSH integration tests. All state lives under temporary roots.
use haligward_core::{CoreError, HARNESS_ALL_MASK, HARNESS_CODEX_CLI_BIT, Posture};
use haligward_shell::{
    gitops, homes,
    launch::{self, SeatStore},
    profiles::{InstallRequest, ProfileError, ProfileManager},
};
use haligward_wire::{
    config::MachineConfig,
    context::{ContextLock, EnvMarker},
    ident::{HarnessExt, SourceId},
    json_ccj,
    providers_wire::{DriftReport, LaunchSpec, RuntimeSnapshot},
    sshsig::parse_public_key,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    error::Error,
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
type Result<T = ()> = std::result::Result<T, Box<dyn Error>>;
fn set(value: &mut Value, path: &str, item: Value) -> Result {
    let (parent, key) = path.rsplit_once('/').ok_or("JSON path")?;
    value
        .pointer_mut(parent)
        .and_then(Value::as_object_mut)
        .ok_or("JSON object")?
        .insert(key.replace("~1", "/").replace("~0", "~"), item);
    Ok(())
}
fn temp() -> Result<tempfile::TempDir> {
    Ok(tempfile::tempdir_in(fs::canonicalize(std::env::temp_dir())?)?)
}
fn run(dir: &Path, args: &[&str]) -> Result<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(args)
        .output()?;
    if !output.status.success() {
        return Err(format!("git failed: {}", String::from_utf8_lossy(&output.stderr)).into());
    }
    Ok(String::from_utf8(output.stdout)?.trim_end_matches('\n').into())
}
fn write(root: &Path, path: &str, value: impl AsRef<[u8]>) -> Result {
    let destination = root.join(path);
    fs::create_dir_all(destination.parent().ok_or("parent")?)?;
    fs::write(destination, value)?;
    Ok(())
}
struct Fixture {
    _temp: tempfile::TempDir,
    repo: PathBuf,
    home: PathBuf,
    key: String,
}
impl Fixture {
    fn new() -> Result<Self> {
        let temporary = temp()?;
        let repo = temporary.path().join("source");
        let home = temporary.path().join("home");
        fs::create_dir_all(&repo)?;
        run(&repo, &["init", "-q", "--initial-branch=main"])?;
        let key_path = temporary.path().join("signer");
        let status = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-C", "integration-test", "-f"])
            .arg(&key_path)
            .status()?;
        assert!(status.success());
        let key = fs::read_to_string(key_path.with_extension("pub"))?.trim().to_owned();
        run(&repo, &["config", "user.name", "Integration Test"])?;
        run(&repo, &["config", "user.email", "test@example.invalid"])?;
        run(&repo, &["config", "gpg.format", "ssh"])?;
        run(&repo, &["config", "user.signingkey", key_path.to_str().ok_or("key path")?])?;
        run(&repo, &["config", "commit.gpgsign", "true"])?;
        let root = json!({"schema_version":2,"name":"starter","version":"1.0.0","weights":{"starter":10,"base":20},"context":{"modules":[{"path":"ROOT.md"}]},"requires":{"contexts":{"base":{"directory":"contexts/base"}},"skills":{"helper":{"directory":"skills/helper","files":{"include":["SKILL.md","references"]}}}}});
        write(&repo, "agent-context.json", serde_json::to_vec(&root)?)?;
        write(&repo, "ROOT.md", "Root chapter.\n")?;
        write(
            &repo,
            "contexts/base/agent-context.json",
            serde_json::to_vec(
                &json!({"schema_version":1,"name":"base","version":"1.0.0","context":{"modules":[{"path":"BASE.md"}]}}),
            )?,
        )?;
        write(&repo, "contexts/base/BASE.md", "Base chapter.\n")?;
        write(
            &repo,
            "skills/helper/SKILL.md",
            "---\nname: helper\ndescription: A useful inert helper\n---\n\nUse the reference.\n",
        )?;
        write(
            &repo,
            "skills/helper/agent-skill.json",
            serde_json::to_vec(
                &json!({"schema_version":2,"name":"helper","files":{"include":["SKILL.md","references"],"exclude":["references/private.txt"]}}),
            )?,
        )?;
        write(&repo, "skills/helper/references/public.txt", "public reference\n")?;
        write(&repo, "skills/helper/references/private.txt", "producer excluded\n")?;
        write(&repo, "skills/helper/tests/ignored.txt", "hard excluded\n")?;
        let fixture = Self { _temp: temporary, repo, home, key };
        fixture.commit()?;
        Ok(fixture)
    }
    fn commit(&self) -> Result<String> {
        run(&self.repo, &["add", "."])?;
        run(&self.repo, &["commit", "-q", "--allow-empty", "-m", "fixture"])?;
        run(&self.repo, &["rev-parse", "HEAD"])
    }
    fn config(&self) -> Result<MachineConfig> {
        Ok(MachineConfig::parse(&serde_json::to_vec(
            &json!({"schema_version":12,"skills_root":"skills","projects":{},"allowed_sources":["example.com/team"],"security_posture":"hardened","environments":{"require_source_signers":true,"source_signers":{"example.com/team/profile":[{"type":"ssh","key":self.key}]}}}),
        )?)?)
    }
    fn request(&self) -> Result<InstallRequest> {
        Ok(InstallRequest {
            name: "starter".into(),
            source: self.repo.to_str().ok_or("repo path")?.into(),
            source_id: "example.com/team/profile".into(),
            ref_spec: "main".into(),
            directory: String::new(),
            config: self.config()?,
            enabled_mask: HARNESS_ALL_MASK,
        })
    }
    fn manager(&self) -> ProfileManager {
        ProfileManager::new(&self.home)
    }
    fn root(&self) -> Result<Value> {
        Ok(serde_json::from_slice(&fs::read(self.repo.join("agent-context.json"))?)?)
    }
    fn set_root(&self, value: Value) -> Result {
        write(&self.repo, "agent-context.json", serde_json::to_vec(&value)?)?;
        self.commit()?;
        Ok(())
    }
    fn cached(&self) -> Result<PathBuf> {
        let id = SourceId::parse("example.com/team/profile")?;
        Ok(gitops::fetch_or_open_repo(
            &gitops::repo_cache_dir(&self.home, &id),
            self.repo.to_str().ok_or("repo path")?,
            &id,
        )?)
    }
}
#[test]
fn signed_install_closure_filters_order_and_offline_compose() -> Result {
    let f = Fixture::new()?;
    let manager = f.manager();
    let report = manager.install_profile(f.request()?)?;
    assert_eq!(report.lock.schema_version, 6);
    assert_eq!(report.emitted_order, vec!["starter", "base"]);
    assert_eq!(report.lock.members.len(), 3);
    let pins: Vec<_> = report.lock.members.iter().map(|m| m.commit.as_str()).collect();
    assert!(pins.iter().all(|pin| Some(pin) == pins.first()));
    let bytes = manager.compose_profile("starter")?;
    let text = String::from_utf8(bytes.clone())?;
    assert!(text.contains("curator-root-context-v2"));
    assert!(text.find("Root chapter.") < text.find("Base chapter."));
    assert_eq!(ContextLock::parse(&fs::read(f.home.join("profiles/starter/lock.json"))?)?.hash()?, report.lock_sha256);
    let skill = f.home.join("environments/codex_cli");
    let skill = skill.join("starter");
    assert!(!skill.exists());
    for h in homes::CATALOG {
        let home = f.home.join("environments/starter").join(h.canonical());
        let marker = EnvMarker::parse(&fs::read(home.join(".agent-environment.json"))?)?;
        assert_eq!(marker.raw().get("version"), Some(&json!(4)));
        let skill_root =
            if h.canonical() == "antigravity" { home.join("config/skills/helper") } else { home.join("skills/helper") };
        assert!(skill_root.join("SKILL.md").is_file());
        assert!(skill_root.join("references/public.txt").is_file());
        assert!(!skill_root.join("references/private.txt").exists());
        assert!(!skill_root.join("tests").exists());
    }
    assert!(f.home.join("environments/starter/claude_code/.claudememory.json").is_file());
    let settings: Value =
        serde_json::from_slice(&fs::read(f.home.join("environments/starter/claude_code/settings.json"))?)?;
    assert!(settings.get("claudeMdExcludes").is_some());
    let status = manager.profile_status("starter")?;
    assert_eq!(status.homes.homes.len(), 4);
    assert!(status.homes.homes.iter().all(|h| h.drift.is_empty()));
    assert_eq!(manager.list_profiles()?, vec!["starter"]);
    assert_eq!(manager.current_profile()?, None);
    manager.use_profile("starter")?;
    assert_eq!(manager.current_profile()?.as_deref(), Some("starter"));
    assert!(manager.remove_profile("starter").is_err());
    let graph = json_ccj::parse(&manager.profile_graph("starter")?)?;
    assert_eq!(graph.get("schema_version"), Some(&json!("curator-profile-graph/1")));
    fs::remove_dir_all(&f.repo)?;
    assert_eq!(manager.compose_profile("starter")?, bytes);
    Ok(())
}
#[test]
fn unknown_signer_and_disallowed_sources_fail_before_publication() -> Result {
    let f = Fixture::new()?;
    let mut request = f.request()?;
    let other = Fixture::new()?;
    let mut config = request.config.raw().clone();
    set(
        &mut config,
        "/environments/source_signers/example.com~1team~1profile",
        json!([{"type":"ssh","key":other.key}]),
    )?;
    request.config = MachineConfig::parse(&serde_json::to_vec(&config)?)?;
    assert!(matches!(f.manager().install_profile(request), Err(ProfileError::Core(CoreError::SignerNotAuthorized))));
    assert!(!f.home.join("profiles/starter").exists());
    let mut request = f.request()?;
    let mut config = request.config.raw().clone();
    set(&mut config, "/allowed_sources", json!(["example.com/other"]))?;
    request.config = MachineConfig::parse(&serde_json::to_vec(&config)?)?;
    assert!(matches!(f.manager().install_profile(request), Err(ProfileError::Core(CoreError::SourceNotAllowed))));
    Ok(())
}
#[test]
fn signed_annotated_tag_binds_exact_commit() -> Result {
    let f = Fixture::new()?;
    run(&f.repo, &["tag", "-s", "v1", "-m", "signed tag"])?;
    let mut req = f.request()?;
    req.ref_spec = "v1".into();
    f.manager().install_profile(req)?;
    let repo = f.cached()?;
    let mut tag = gitops::resolve_commit(&repo, "v1")?;
    assert!(tag.is_tag);
    let new_commit = f.commit()?;
    f.cached()?;
    tag.commit = new_commit;
    let key = parse_public_key(&f.key)?;
    assert!(matches!(
        gitops::verify_git_object_trust(&repo, &tag, Posture::Hardened, true, true, &[key]),
        Err(ProfileError::Core(CoreError::TagCommitBindingMismatch))
    ));
    Ok(())
}
#[test]
fn tampered_tag_signature_and_unsigned_tag_are_refused() -> Result {
    let f = Fixture::new()?;
    run(&f.repo, &["tag", "-s", "v1", "-m", "signed tag"])?;
    let mut raw = run(&f.repo, &["cat-file", "tag", "v1"])?;
    raw = raw.replace("signed tag", "forged tag");
    raw.push('\n');
    let mut child = Command::new("git")
        .arg("-C")
        .arg(&f.repo)
        .args(["hash-object", "-w", "-t", "tag", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    child.stdin.take().ok_or("stdin")?.write_all(raw.as_bytes())?;
    let output = child.wait_with_output()?;
    assert!(output.status.success());
    let id = String::from_utf8(output.stdout)?;
    run(&f.repo, &["update-ref", "refs/tags/forged", id.trim()])?;
    let mut req = f.request()?;
    req.ref_spec = "forged".into();
    assert!(f.manager().install_profile(req).is_err());
    run(&f.repo, &["-c", "tag.gpgsign=false", "tag", "-a", "unsigned", "-m", "unsigned"])?;
    let mut req = f.request()?;
    req.ref_spec = "unsigned".into();
    assert!(f.manager().install_profile(req).is_err());
    Ok(())
}
#[test]
fn compiled_skill_is_rejected_and_existing_profile_survives() -> Result {
    let f = Fixture::new()?;
    let manager = f.manager();
    let original = manager.install_profile(f.request()?)?;
    write(
        &f.repo,
        "skills/helper/agent-skill.json",
        serde_json::to_vec(&json!({"schema_version":2,"commands":{"run":{"driver":"compiled"}}}))?,
    )?;
    f.commit()?;
    assert!(matches!(
        manager.sync_profile("starter", f.config()?),
        Err(ProfileError::Core(CoreError::UnsupportedExecutableSkill))
    ));
    assert_eq!(manager.profile_status("starter")?.lock_sha256, original.lock_sha256);
    Ok(())
}
#[test]
fn non_root_weights_and_cycles_and_mismatched_pin_fail() -> Result {
    let f = Fixture::new()?;
    let child = f.repo.join("contexts/base/agent-context.json");
    let original = fs::read(&child)?;
    let mut manifest: Value = serde_json::from_slice(&original)?;
    set(&mut manifest, "/weights", json!({"base":1}))?;
    fs::write(&child, serde_json::to_vec(&manifest)?)?;
    f.commit()?;
    assert!(matches!(
        f.manager().install_profile(f.request()?),
        Err(ProfileError::Core(CoreError::NonRootWeightsForbidden))
    ));
    fs::write(&child, original)?;
    f.commit()?;
    let old = run(&f.repo, &["rev-parse", "HEAD"])?;
    let mut root = f.root()?;
    set(&mut root, "/requires/contexts/base/revision", json!(old))?;
    f.set_root(root)?;
    assert!(matches!(
        f.manager().install_profile(f.request()?),
        Err(ProfileError::Core(CoreError::SameRepoCommitMismatch))
    ));
    let mut root = f.root()?;
    set(&mut root, "/requires/contexts/starter", json!({"directory":"contexts/base"}))?;
    root.pointer_mut("/requires/contexts").ok_or("contexts")?.as_object_mut().ok_or("contexts")?.remove("base");
    f.set_root(root)?;
    assert!(matches!(
        f.manager().install_profile(f.request()?),
        Err(ProfileError::Core(CoreError::ClosureCycleDetected))
    ));
    Ok(())
}
#[test]
fn cache_keys_and_origin_are_collision_safe() -> Result {
    let temporary = temp()?;
    let a = SourceId::parse("example.com/a_b/c")?;
    let b = SourceId::parse("example.com/a/b_c")?;
    assert_ne!(gitops::repo_cache_dir(temporary.path(), &a), gitops::repo_cache_dir(temporary.path(), &b));
    let f = Fixture::new()?;
    let cache = gitops::fetch_or_open_repo(&gitops::repo_cache_dir(&f.home, &a), f.repo.to_str().ok_or("path")?, &a)?;
    gitops::verify_cached_origin(&cache, &a)?;
    assert!(gitops::verify_cached_origin(&cache, &b).is_err());
    run(&cache, &["config", "remote.origin.url", b.as_str()])?;
    assert!(gitops::resolve_commit(&cache, "main").is_err());
    assert!(gitops::extract_tree_files(&cache, &run(&f.repo, &["rev-parse", "HEAD"])?, "").is_err());
    Ok(())
}
#[test]
fn bare_local_repository_and_lightweight_tag_work() -> Result {
    let f = Fixture::new()?;
    run(&f.repo, &["tag", "light"])?;
    let bare = f._temp.path().join("bare.git");
    run(&f.repo, &["clone", "--bare", f.repo.to_str().ok_or("source")?, bare.to_str().ok_or("bare")?])?;
    let mut req = f.request()?;
    req.source = bare.to_str().ok_or("bare")?.into();
    req.ref_spec = "light".into();
    let report = f.manager().install_profile(req)?;
    assert_eq!(report.lock.members.len(), 3);
    Ok(())
}
#[test]
fn disabled_homes_and_legacy_directories_have_zero_effect() -> Result {
    let f = Fixture::new()?;
    let env = f.home.join("environments/starter");
    write(&env, "opencode/keep", "legacy one")?;
    write(&env, "pi/keep", "legacy two")?;
    write(&env, "claude_code/.agent-environment.json", "invalid marker must never be read")?;
    let mut req = f.request()?;
    req.enabled_mask = HARNESS_CODEX_CLI_BIT;
    f.manager().install_profile(req.clone())?;
    assert_eq!(fs::read(env.join("opencode/keep"))?, b"legacy one");
    assert_eq!(fs::read(env.join("pi/keep"))?, b"legacy two");
    assert_eq!(fs::read(env.join("claude_code/.agent-environment.json"))?, b"invalid marker must never be read");
    assert!(!env.join("antigravity").exists());
    assert!(!env.join("kimi_code").exists());
    let report = homes::inspect_managed_homes(&env, HARNESS_CODEX_CLI_BIT)?;
    assert_eq!(report.homes.len(), 1);
    assert!(report.homes.iter().all(|h| h.drift.is_empty()));
    f.manager().install_profile(req)?;
    assert!(env.join("pi/keep").exists());
    let absent = f._temp.path().join("absent");
    let lock = ContextLock::parse(&fs::read(f.home.join("profiles/starter/lock.json"))?)?;
    let report = homes::materialize_managed_homes(
        &absent,
        "starter",
        &lock,
        b"context",
        &BTreeMap::new(),
        0,
        &BTreeMap::from([("claude_code".into(), "invalid disabled credential".into())]),
    )?;
    assert!(report.homes.is_empty());
    assert!(!absent.exists());
    assert!(homes::inspect_managed_homes(&absent, 0)?.homes.is_empty());
    Ok(())
}
#[test]
fn modified_and_added_surfaces_are_drift() -> Result {
    let f = Fixture::new()?;
    f.manager().install_profile(f.request()?)?;
    let env = f.home.join("environments/starter");
    write(&env, "codex_cli/AGENTS.md", "tampered")?;
    write(&env, "kimi_code/skills/helper/extra.txt", "injected")?;
    write(&env, "claude_code/settings.json", "{}")?;
    let status = f.manager().profile_status("starter")?;
    assert_eq!(status.homes.homes.iter().filter(|h| !h.drift.is_empty()).count(), 3);
    Ok(())
}
#[test]
fn legacy_markers_read_versions_one_through_four() -> Result {
    let f = Fixture::new()?;
    let report = f.manager().install_profile(f.request()?)?;
    let env = f.home.join("environments/starter");
    for version in 1..=4 {
        let path = env.join("codex_cli/.agent-environment.json");
        let mut marker = json_ccj::parse(&fs::read(&path)?)?;
        set(&mut marker, "/version", json!(version))?;
        if version < 3 {
            marker.as_object_mut().ok_or("marker")?.remove("hash_version");
        } else {
            set(&mut marker, "/hash_version", json!(2))?;
        }
        let home = env.join("codex_cli");
        let roots = BTreeMap::from([("AGENTS.md".into(), fs::read(home.join("AGENTS.md"))?)]);
        let skills = ["helper/SKILL.md", "helper/references/public.txt"]
            .into_iter()
            .map(|path| Ok((path.into(), fs::read(home.join("skills").join(path))?)))
            .collect::<Result<BTreeMap<_, _>>>()?;
        let hash_version = if version < 3 { 1 } else { 2 };
        set(&mut marker, "/surfaces/root-context/content_sha256", json!(json_ccj::tree_hash(&roots, hash_version)?))?;
        set(&mut marker, "/surfaces/skills/content_sha256", json!(json_ccj::tree_hash(&skills, hash_version)?))?;
        EnvMarker::parse(&serde_json::to_vec(&marker)?)?;
        fs::write(&path, serde_json::to_vec(&marker)?)?;
        let inspected = homes::inspect_managed_homes(&env, HARNESS_CODEX_CLI_BIT)?;
        assert_eq!(inspected.homes.first().ok_or("home")?.marker_version, Some(version));
        assert!(inspected.homes.first().ok_or("home")?.drift.is_empty());
    }
    assert_eq!(report.lock.schema_version, 6);
    Ok(())
}
#[test]
fn skill_guards_refuse_hidden_unicode_secrets_size_and_bad_frontmatter() -> Result {
    for payload in [
        "---\nname: helper\ndescription: Useful\n---\n\u{202e}attack",
        "---\nname: helper\ndescription: Useful\n---\n-----BEGIN OPENSSH PRIVATE KEY-----",
        "---\nname: Bad_Name\ndescription: Useful\n---\n",
    ] {
        let f = Fixture::new()?;
        write(&f.repo, "skills/helper/SKILL.md", payload)?;
        f.commit()?;
        assert!(f.manager().install_profile(f.request()?).is_err());
    }
    let f = Fixture::new()?;
    write(&f.repo, "skills/helper/SKILL.md", "x".repeat(24577))?;
    f.commit()?;
    assert!(f.manager().install_profile(f.request()?).is_err());
    Ok(())
}
#[cfg(unix)]
#[test]
fn git_symlinks_and_local_surface_symlinks_are_refused() -> Result {
    use std::os::unix::fs::symlink;
    let f = Fixture::new()?;
    symlink("ROOT.md", f.repo.join("escape"))?;
    f.commit()?;
    assert!(f.manager().install_profile(f.request()?).is_err());
    fs::remove_file(f.repo.join("escape"))?;
    f.commit()?;
    f.manager().install_profile(f.request()?)?;
    let path = f.home.join("environments/starter/codex_cli/AGENTS.md");
    fs::remove_file(&path)?;
    symlink(f.repo.join("ROOT.md"), path)?;
    assert!(f.manager().profile_status("starter")?.homes.homes.iter().any(|h| !h.drift.is_empty()));
    Ok(())
}
#[test]
fn launch_runtime_roundtrip_fallback_and_provider_helpers() -> Result {
    let temporary = temp()?;
    let root = temporary.path();
    fs::create_dir_all(root.join(".curator/sanctuary"))?;
    assert_eq!(SeatStore::discover_from(root)?.sanctuary_home, root.join(".curator/sanctuary"));
    fs::create_dir_all(root.join(".archon/sanctuary"))?;
    assert_eq!(SeatStore::discover_from(root)?.sanctuary_home, root.join(".archon/sanctuary"));
    fs::create_dir_all(root.join(".haligward/sanctuary"))?;
    let store = SeatStore::discover_from(root)?;
    assert_eq!(store.sanctuary_home, root.join(".haligward/sanctuary"));
    let spec = LaunchSpec::parse(&serde_json::to_vec(
        &json!({"version":"launch-spec/v1","seat":"desk","environment":"starter","harness":"codex_cli","model":"model-one","effort":"high","permissions":"native","backend":"tmux"}),
    )?)?;
    let runtime = RuntimeSnapshot::parse(&serde_json::to_vec(
        &json!({"version":"seat-runtime/v1","seat":"desk","profile_rev":"sha256:abc","started_at":"2026-12-04T10:00:00Z","exit_status":0}),
    )?)?;
    store.write_launch(&spec)?;
    store.write_runtime(&runtime)?;
    assert_eq!(store.read_launch("desk")?, spec);
    assert_eq!(store.read_runtime("desk")?, runtime);
    assert!(store.read_launch("../outside").is_err());
    let req = launch::build_launch_compile_request(spec.clone(), Some(runtime), Some("starter".into()), None, None);
    assert_eq!(req.spec, Some(spec));
    assert_eq!(req.env_id.as_deref(), Some("starter"));
    let drift: DriftReport = serde_json::from_value(
        json!({"checked_at":"2026-12-04T10:00:00Z","healthy":false,"error_count":1,"warn_count":0,"harnesses":null}),
    )?;
    assert!(launch::render_drift_report(&drift).contains("1 errors"));
    Ok(())
}
#[test]
fn runtime_guide_is_deterministic_with_models_reasoning_credentials_and_tiers() -> Result {
    let config = MachineConfig::parse(&serde_json::to_vec(
        &json!({"schema_version":12,"skills_root":"skills","projects":{},"runtimes":{"codex_cli":{"enabled":true,"credential_store":"native","allowed_models":[{"id":"model-one","tiers":["lead","heavy"],"reasoning":["high","xhigh"]}]},"claude_code":{"enabled":false,"allowed_models":[{"id":"hidden","tiers":["fast"]}]}},"environments":{"credential_store":{"*":{"codex_cli":"keychain"}}}}),
    )?)?;
    let guide = launch::render_runtime_guide(&config);
    assert_eq!(guide, launch::render_runtime_guide(&config));
    assert!(guide.contains("model-one"));
    assert!(guide.contains("high, xhigh"));
    assert!(guide.contains("keychain"));
    assert!(guide.contains("| lead | codex_cli / model-one |"));
    assert!(!guide.contains("hidden"));
    Ok(())
}
#[test]
fn store_tampering_is_detected_offline() -> Result {
    let f = Fixture::new()?;
    f.manager().install_profile(f.request()?)?;
    for entry in fs::read_dir(f.home.join("store"))? {
        let path = entry?.path().join("ROOT.md");
        if path.is_file() {
            fs::write(path, "forged")?;
        }
    }
    assert!(f.manager().compose_profile("starter").is_err());
    Ok(())
}

#[cfg(unix)]
#[test]
fn script_guard_requires_shebang_and_executable_and_preserves_mode() -> Result {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new()?;
    let mut root = f.root()?;
    set(&mut root, "/requires/skills/helper/files/include", json!(["SKILL.md", "references", "scripts"]))?;
    f.set_root(root)?;
    write(
        &f.repo,
        "skills/helper/agent-skill.json",
        serde_json::to_vec(
            &json!({"schema_version":2,"name":"helper","files":{"include":["SKILL.md","references","scripts"],"exclude":["references/private.txt"]}}),
        )?,
    )?;
    write(&f.repo, "skills/helper/scripts/check.sh", "echo missing-shebang\n")?;
    f.commit()?;
    assert!(f.manager().install_profile(f.request()?).is_err());
    write(&f.repo, "skills/helper/scripts/check.sh", "#!/bin/sh\necho inert-fixture\n")?;
    f.commit()?;
    assert!(f.manager().install_profile(f.request()?).is_err());
    fs::set_permissions(f.repo.join("skills/helper/scripts/check.sh"), fs::Permissions::from_mode(0o755))?;
    f.commit()?;
    f.manager().install_profile(f.request()?)?;
    assert_ne!(
        fs::metadata(f.home.join("environments/starter/codex_cli/skills/helper/scripts/check.sh"))?
            .permissions()
            .mode()
            & 0o100,
        0
    );
    Ok(())
}
#[test]
fn interrupted_rename_journal_rolls_back_and_recovery_is_idempotent() -> Result {
    let f = Fixture::new()?;
    let mut req = f.request()?;
    req.enabled_mask = HARNESS_CODEX_CLI_BIT;
    f.manager().install_profile(req)?;
    let lock = fs::read(f.home.join("profiles/starter/lock.json"))?;
    let stage = f.home.join(".publication");
    fs::create_dir_all(stage.join("backup"))?;
    fs::rename(f.home.join("profiles/starter"), stage.join("backup/profile"))?;
    write(&f.home, "profiles/starter/lock.json", "interrupted replacement")?;
    fs::rename(f.home.join("environments/starter/codex_cli"), stage.join("backup/codex_cli"))?;
    write(&f.home, "environments/starter/codex_cli/AGENTS.md", "interrupted replacement")?;
    write(&f.home, "environments/starter/pi/keep", "legacy")?;
    write(
        &f.home,
        ".publication.json",
        serde_json::to_vec(
            &json!({"name":"starter","enabled_mask":HARNESS_CODEX_CLI_BIT,"committed":false,"preimages":{"profile":"present","codex_cli":"present"}}),
        )?,
    )?;
    f.manager().recover_publication()?;
    f.manager().recover_publication()?;
    assert_eq!(fs::read(f.home.join("profiles/starter/lock.json"))?, lock);
    assert_eq!(fs::read(f.home.join("environments/starter/pi/keep"))?, b"legacy");
    assert!(f.manager().profile_status("starter")?.homes.homes.iter().all(|h| h.drift.is_empty()));
    assert!(!stage.exists());
    assert!(!f.home.join(".publication.json").exists());
    Ok(())
}
#[test]
fn closure_budget_stops_resolution_before_publication() -> Result {
    let f = Fixture::new()?;
    for index in 0..256 {
        let name = format!("node-{index:03}");
        let next = if index < 255 {
            json!({"contexts":{format!("node-{:03}",index+1):{"directory":format!("nodes/{:03}",index+1)}}})
        } else {
            json!({})
        };
        write(
            &f.repo,
            &format!("nodes/{index:03}/agent-context.json"),
            serde_json::to_vec(&json!({"schema_version":1,"name":name,"version":"1.0.0","requires":next}))?,
        )?;
    }
    let mut root = f.root()?;
    set(&mut root, "/requires", json!({"contexts":{"node-000":{"directory":"nodes/000"}}}))?;
    f.set_root(root)?;
    assert!(matches!(
        f.manager().install_profile(f.request()?),
        Err(ProfileError::Core(CoreError::ClosureBudgetExceeded))
    ));
    assert!(!f.home.join("profiles/starter").exists());
    Ok(())
}

#[test]
fn sync_tracks_new_signed_revision_and_remove_preserves_legacy() -> Result {
    let f = Fixture::new()?;
    let manager = f.manager();
    let before = manager.install_profile(f.request()?)?;
    write(&f.repo, "ROOT.md", "Updated signed root.\n")?;
    f.commit()?;
    let after = manager.sync_profile("starter", f.config()?)?;
    assert_ne!(before.lock_sha256, after.lock_sha256);
    assert!(String::from_utf8(manager.compose_profile("starter")?)?.contains("Updated signed root."));
    write(&f.home, "environments/starter/opencode/keep", "legacy")?;
    write(&f.home, "environments/starter/pi/keep", "legacy")?;
    manager.remove_profile("starter")?;
    assert!(manager.list_profiles()?.is_empty());
    assert!(!f.home.join("environments/starter/codex_cli").exists());
    assert!(f.home.join("environments/starter/opencode/keep").exists());
    assert!(f.home.join("environments/starter/pi/keep").exists());
    Ok(())
}
#[test]
fn forged_surface_marker_cannot_hide_installed_context_drift() -> Result {
    let f = Fixture::new()?;
    f.manager().install_profile(f.request()?)?;
    let home = f.home.join("environments/starter/codex_cli");
    let changed = b"forged content\n";
    fs::write(home.join("AGENTS.md"), changed)?;
    let path = home.join(".agent-environment.json");
    let mut marker = json_ccj::parse(&fs::read(&path)?)?;
    set(
        &mut marker,
        "/surfaces/root-context/content_sha256",
        json!(json_ccj::tree_hash(&BTreeMap::from([("AGENTS.md".into(), changed.to_vec())]), 2)?),
    )?;
    fs::write(path, json_ccj::canonical(&marker)?)?;
    assert!(
        f.manager()
            .profile_status("starter")?
            .homes
            .homes
            .iter()
            .any(|h| h.harness == "codex_cli" && !h.drift.is_empty())
    );
    Ok(())
}
