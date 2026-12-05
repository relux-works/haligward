#![forbid(unsafe_code)]
use haligward_core::{Harness, ProviderRole, VerdictKind};
use haligward_shell::{
    Result,
    agentapi::{AgentApi, ApiOptions},
    config_store::{ConfigOp, ConfigPaths, ConfigStore},
    fs_safe::{self, Observation},
    providers::ProviderRunner,
};
use haligward_wire::{
    agentquery::OutputFormat,
    config::MachineConfig,
    ident::HarnessExt,
    json_ccj,
    knob::{parse_knob_string, parse_knob_value},
    providers_wire::{HomePlanRequest, LaunchCompileRequest, SkillRuntimeExecRequest},
};
use serde_json::{Value, json};
use std::{fs, os::unix::fs::{PermissionsExt, symlink}, path::Path, process::Command, time::{Duration, Instant}};
use tempfile::TempDir;

type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;
fn setup() -> std::result::Result<(TempDir, ConfigStore), Box<dyn std::error::Error>> {
    let temp = tempfile::tempdir()?;
    let mut paths = ConfigPaths::new(temp.path(), None);
    paths.system_config_path = temp.path().join("system.json");
    Ok((temp, ConfigStore::new(paths)))
}
fn seed(store: &ConfigStore, raw: &Value) -> TestResult {
    let path = store.paths.write_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, serde_json::to_vec(raw)?)?;
    Ok(())
}
fn base(version: u16) -> Value { json!({"schema_version":version,"skills_root":"/tmp/example-skills","projects":{}}) }
fn options() -> ApiOptions { ApiOptions { confirm: true, format: OutputFormat::Json, ..ApiOptions::default() } }
fn edit(
    store: &ConfigStore,
    knob: &str,
    value: Value,
    dry: bool,
) -> Result<haligward_shell::config_store::EditOutcome> {
    let address = parse_knob_string(knob)?;
    let value = parse_knob_value(&address, value)?;
    store.apply_edit(ConfigOp::SetEnv(address, value), dry)
}
fn refusal<T: std::fmt::Debug>(result: Result<T>, code: &str) {
    assert_eq!(result.err().map(|e| e.code()), Some(code));
}
fn script(temp: &TempDir, name: &str, body: &str) -> std::io::Result<String> {
    let path = temp.path().join(name);
    fs::write(&path, format!("#!/bin/sh\n{body}\n"))?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    Ok(path.to_string_lossy().into_owned())
}
fn provider(store: &ConfigStore, role: ProviderRole, exe: &str, timeout: i64) -> TestResult {
    let entry = serde_json::from_value(json!({"executable":exe,"timeout_seconds":timeout}))?;
    store.apply_edit(ConfigOp::SetProvider(role, entry), false)?;
    Ok(())
}
#[test]
fn source_identity_all_surfaces_b1_b1a_b1b() -> TestResult {
    let (_temp, store) = setup()?;
    let api = AgentApi::new(store.clone());
    let signers = json!([{"type":"gpg","fingerprint":"0123456789ABCDEF0123456789ABCDEF01234567"}]);
    for source in ["github.com/example-org/repo", "gitlab.example.net/a/b/c"] {
        let set = format!("set_env(knob=\"source_signers.{source}\",value={signers})");
        api.mutate(&set, options())?;
        let shown = api.query(&format!("env_configured(knob=\"source_signers.{source}\")"), options())?;
        assert_eq!(shown.get("value"), Some(&signers));
        api.mutate(&format!("unset_env(knob=\"source_signers.{source}\")"), options())?;
        assert_eq!(
            api.query(&format!("get_source_signers(source=\"{source}\")"), options())?
            .get("observation"),
            Some(&json!("absent"))
        );
        api.mutate(&format!("set_source_signers(source=\"{source}\",signers={signers})"), options())?;
        assert_eq!(
            api.query(&format!("get_source_signers(source=\"{source}\")"), options())?
            .get("value"),
            Some(&signers)
        );
        api.mutate(&format!("unset_source_signer(source=\"{source}\")"), options())?;
    }
    Ok(())
}
#[test]
fn schema_twelve_dotted_profiles_and_aliases_b2_b4_b5_b8() -> TestResult {
    let (_temp, store) = setup()?;
    seed(&store, &base(12))?;
    let api = AgentApi::new(store.clone());
    api.mutate("set_env(path=[\"permissions\",\"team.prod\"],value=\"yolo\")", options())?;
    api.mutate("set_env(path=[\"overlays\",\"team.prod\"],value=[])", options())?;
    for (alias, canonical) in [
        ("agy", "antigravity"),
        ("claude", "claude_code"),
        ("codex", "codex_cli"),
        ("kimi", "kimi_code"),
    ] {
        api.mutate(&format!("set_env(path=[\"isolation\",\"*\",\"{alias}\"],value=\"isolated\")"), options())?;
        api.mutate(&format!("set_env(path=[\"isolation\",\"team.prod\",\"{alias}\"],value=\"shared\")"), options())?;
        api.mutate(
            &format!("set_credential_store(harness=\"{alias}\",profile=\"team.prod\",store=\"file\")"),
            options(),
        )?;
        api.mutate(&format!("set_env(knob=\"native_home.{alias}\",value=\"/tmp/example-native\")"), options())?;
        api.mutate(&format!("set_runtime(harness=\"{alias}\",enabled=true,credential_store=\"keychain\")"), options())?;
        let raw = store.load_effective()?.user_raw;
        assert_eq!(raw.get("schema_version"), Some(&json!(12)));
        assert_eq!(raw.pointer(&format!("/environments/isolation/*/{canonical}")), Some(&json!("isolated")));
        assert_eq!(raw.pointer(&format!("/environments/credential_store/team.prod/{canonical}")), Some(&json!("file")));
    }
    refusal(api.mutate("set_env(knob=\"permissions.team.prod\",value=\"yolo\")", options()), "ambiguous_knob_address");
    Ok(())
}
#[test]
fn strict_types_duplicate_arguments_and_truthful_dry_run_b6_b7_b18() -> TestResult {
    let (temp, store) = setup()?;
    let api = AgentApi::new(store.clone());
    let dry = ApiOptions { dry_run: true, ..options() };
    for (dsl, code) in [
        ("set_env(knob=\"require_source_signers\",value=\"banana\")", "invalid_knob_value"),
        ("set_env(knob=\"source_signers.bad\",value=[])", "invalid_source_identity"),
        ("set_env(knob=\"source_signers.github.com/example-org/repo\",value={})", "invalid_knob_value"),
        ("set_runtime(harness=codex,enabled=\"banana\")", "invalid_knob_value"),
        ("set_runtime(harness=codex,enabled=1)", "invalid_knob_value"),
        ("set_env(knob=overlays_allowed,knob=overlays_allowed,value=true)", "duplicate_argument"),
        ("set_env(overlays_allowed,knob=overlays_allowed,value=true)", "duplicate_argument"),
        ("set_env(path=[\"overlays_allowed\"],knob=overlays_allowed,value=true)", "duplicate_argument"),
        (
            "set_provider(role=runtime_provider,entry={executable:\"x\",enabled:false,enabled:true})",
            "duplicate_json_key",
        ),
    ] {
        refusal(api.mutate(dsl, dry), code);
        refusal(api.mutate(dsl, options()), code);
    }
    assert!(!store.paths.write_path().exists());
    let dry_result = edit(&store, "native_home.codex", json!("2024"), true)?;
    assert!(!temp.path().join(".haligward").exists());
    let applied = edit(&store, "native_home.codex", json!("2024"), false)?;
    assert_eq!(dry_result, applied);
    assert_eq!(applied.user_raw.pointer("/environments/native_home/codex_cli"), Some(&json!("2024")));
    Ok(())
}
#[test]
fn confirmation_is_checked_before_any_batch_effect() -> TestResult {
    let (_temp, store) = setup()?;
    let api = AgentApi::new(store.clone());
    refusal(
        api.mutate(
            "set_env(knob=overlays_allowed,value=true); unset_env(knob=overlays_allowed)",
            ApiOptions::default(),
        ),
        "confirmation_required",
    );
    assert!(!store.paths.write_path().exists());
    refusal(api.query("set_env(knob=overlays_allowed,value=true)", options()), "unknown_knob");
    assert_eq!(api.schema().get("batch_atomic"), Some(&json!(true)));
    Ok(())
}
#[test]
fn credential_mirror_has_one_authority() -> TestResult {
    let (_temp, store) = setup()?;
    let api = AgentApi::new(store.clone());
    for (dsl, expected) in [
        ("set_credential_store(harness=codex,store=file)", Some(json!("file"))),
        ("set_runtime(harness=codex,enabled=false)", Some(json!("file"))),
        ("set_runtime(harness=codex,credential_store=keychain)", Some(json!("keychain"))),
        ("unset_credential_store(harness=codex)", None),
    ] {
        api.mutate(dsl, options())?;
        let raw = store.load_effective()?.user_raw;
        assert_eq!(raw.pointer("/environments/credential_store/*/codex_cli"), expected.as_ref());
        assert_eq!(raw.pointer("/runtimes/codex_cli/credential_store"), expected.as_ref());
    }
    api.mutate("set_credential_store(harness=codex,store=native); unset_runtime(harness=codex)", options())?;
    assert_eq!(
        store
            .load_effective()?
            .user_raw
            .pointer("/environments/credential_store/*/codex_cli"),
        Some(&json!("native"))
    );
    Ok(())
}
#[test]
fn legacy_discovery_and_synthetic_v7_are_lossless() -> TestResult {
    let (temp, store) = setup()?;
    let mut raw = base(7);
    let fields = json!({"preferred_locale":null,"default_agents":["claude_code","codex_cli"],"security_posture":"permissive","audit":{"enabled":false,"backends":{},"grants":[]},"build_ssh":{"git.example.net":{"agent":true}},"environments":{"current_profile":"team.prod","passable_env_names":null,"overlays":{"team.prod":[]},"secret_material_waivers":[{"pin":"example","file":"example.txt","span":[1,2],"reason":"synthetic","hash_version":2}],"credential_store":{"*":{"claude_code":"keychain"}}},"extensions":{"claude_auth":{"type":"oauth","store":{"type":"keychain","service":"example.auth","account":"example"}}},"runtimes":{"claude_code":{"enabled":true,"adapter":"native","credential_store":"keychain","notes":"synthetic fixture"}}});
    if let (Some(a), Some(b)) = (raw.as_object_mut(), fields.as_object()) {
        a.extend(b.clone());
    }
    MachineConfig::parse(&serde_json::to_vec(&raw)?)?;
    let legacy = temp.path().join(".archon/config.json");
    fs::create_dir_all(temp.path().join(".archon"))?;
    fs::create_dir_all(temp.path().join(".curator"))?;
    fs::write(&legacy, serde_json::to_vec(&raw)?)?;
    fs::write(temp.path().join(".curator/config.json"), serde_json::to_vec(&base(1))?)?;
    assert_eq!(store.load_effective()?.source_path, Some(legacy.clone()));
    let outcome = edit(&store, "overlays_allowed", json!(true), false)?;
    let mut expected = raw.clone();
    if let Some(env) = expected
        .get_mut("environments")
        .and_then(Value::as_object_mut)
    {
        env.insert("overlays_allowed".into(), json!(true));
    }
    assert_eq!(outcome.user_raw, expected);
    assert_eq!(serde_json::from_slice::<Value>(&fs::read(&legacy)?)?, expected);
    assert_eq!(store.load_effective()?.source_path, Some(legacy.clone()));
    let after = fs::read(&legacy)?;
    let mut paths = store.paths.clone();
    paths.config_path = Some(temp.path().join("explicit.json"));
    let explicit = ConfigStore::new(paths);
    assert!(explicit.load_effective()?.source_path.is_none());
    edit(&explicit, "overlays_allowed", json!(false), false)?;
    assert_eq!(fs::read(&legacy)?, after);
    Ok(())
}
#[test]
fn observations_permissions_atomic_rename_and_no_stale_reload_b17() -> TestResult {
    let (temp, store) = setup()?;
    assert!(matches!(fs_safe::read_state_observation(&temp.path().join("absent")), Observation::Absent));
    assert!(matches!(fs_safe::read_state_observation(temp.path()), Observation::Unavailable(_)));
    let path = temp.path().join("state");
    fs_safe::atomic_write_file(&path, b"old", 0o600)?;
    let open_old = fs::File::open(&path)?;
    fs_safe::atomic_write_file(&path, b"new", 0o600)?;
    assert_eq!(fs::read(&path)?, b"new");
    let mut old = String::new();
    std::io::Read::read_to_string(&mut &open_old, &mut old)?;
    assert_eq!(old, "old");
    assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
    symlink(&path, temp.path().join("link"))?;
    assert!(matches!(fs_safe::read_state_observation(&temp.path().join("link")), Observation::Unavailable(_)));
    assert!(fs_safe::ensure_private_dir(&temp.path().join("link")).is_err());
    edit(&store, "overlays_allowed", json!(true), false)?;
    let loaded = store.load_effective()?;
    fs::write(store.paths.write_path(), serde_json::to_vec(&base(12))?)?;
    refusal(store.verify_preimages(&loaded), "config_preimage_changed");
    fs::write(store.paths.write_path(), b"{broken")?;
    assert!(store.show_status().is_err());
    refusal(ProviderRunner::new(store).resolve(ProviderRole::RuntimeProvider, None), "config_unavailable");
    Ok(())
}
#[test]
fn discovery_preimages_detect_new_primary_file() -> TestResult {
    let (temp, store) = setup()?;
    fs::create_dir_all(temp.path().join(".curator"))?;
    fs::write(temp.path().join(".curator/config.json"), serde_json::to_vec(&base(7))?)?;
    let loaded = store.load_effective()?;
    seed(&store, &base(12))?;
    refusal(store.verify_preimages(&loaded), "config_preimage_changed");
    Ok(())
}
#[test]
fn system_errors_and_hardened_floor_b10_b11() -> TestResult {
    let (temp, store) = setup()?;
    fs::write(&store.paths.system_config_path, b"{}")?;
    fs::set_permissions(&store.paths.system_config_path, fs::Permissions::from_mode(0o666))?;
    refusal(store.load_effective(), "policy_path_untrusted");
    fs::remove_file(&store.paths.system_config_path)?;
    symlink(temp.path().join("missing"), &store.paths.system_config_path)?;
    refusal(store.load_effective(), "policy_path_untrusted");
    fs::remove_file(&store.paths.system_config_path)?;
    fs::write(temp.path().join("not-directory"), b"x")?;
    let mut paths = store.paths.clone();
    paths.system_config_path = temp.path().join("not-directory/config.json");
    refusal(ConfigStore::new(paths).load_effective(), "policy_path_untrusted");
    edit(&store, "security_posture", json!("hardened"), false)?;
    refusal(edit(&store, "require_source_signers", json!(false), true), "hardened_floor_violation");
    refusal(edit(&store, "require_source_signers", json!(false), false), "hardened_floor_violation");
    Ok(())
}
#[test]
fn provider_replaceability_typed_contracts_and_no_fallback_b12() -> TestResult {
    let (temp, store) = setup()?;
    let exe = script(
        &temp,
        "figantheon",
        r#"case "$1" in
capabilities) printf '%s' '{"protocol":"runtime-provider/v1","harnesses":[]}' ;;
drift) printf '%s' '{"protocol":"runtime-provider/v1","report":{"checked_at":"example","healthy":true,"error_count":0,"warn_count":0,"harnesses":[]}}' ;;
home-plan) cat >/dev/null; printf '%s' '{"protocol":"runtime-provider/v1","harness":"codex_cli","op":"home","result":{"environment":"HOME","paths":[],"parent_valued":false}}' ;;
launch-compile) cat >/dev/null; printf '%s' '{"protocol":"runtime-provider/v1","system":"codex_cli","binary":"example-runtime","argv":[],"env":[]}' ;;
esac"#,
    )?;
    provider(&store, ProviderRole::RuntimeProvider, &exe, 10)?;
    let runner = ProviderRunner::new(store.clone());
    assert!(runner.runtime_capabilities(Some(Harness::CodexCli)).is_ok());
    assert!(runner.runtime_drift(None, true)?.healthy);
    let request: HomePlanRequest = serde_json::from_value(json!({"harness":"codex","op":"home"}))?;
    assert_eq!(runner.runtime_home_plan(&request)?.harness, "codex_cli");
    let request: LaunchCompileRequest = serde_json::from_value(json!({}))?;
    assert_eq!(runner.runtime_launch_compile(&request)?.binary, "example-runtime");
    let exe = script(&temp, "figantuary", r#"printf '%s' '{"protocol":"session-host/v1","ok":true}'"#)?;
    provider(&store, ProviderRole::SessionHost, &exe, 10)?;
    assert_eq!(runner.invoke_role(ProviderRole::SessionHost, &["status".into()], &[])?.get("ok"), Some(&json!(true)));
    let entry = serde_json::from_value(json!({"executable":exe,"enabled":false}))?;
    store.apply_edit(ConfigOp::SetProvider(ProviderRole::SessionHost, entry), false)?;
    refusal(runner.invoke_role(ProviderRole::SessionHost, &[], &[]), "provider_disabled");
    provider(&store, ProviderRole::RuntimeProvider, "/nonexistent/example-provider", 2)?;
    refusal(runner.runtime_capabilities(None), "provider_not_found");
    Ok(())
}
#[test]
fn stdout_stderr_overflow_deadline_and_invalid_json_close() -> TestResult {
    let (temp, store) = setup()?;
    for body in ["head -c 1048577 /dev/zero", "head -c 1048577 /dev/zero >&2"] {
        let exe = script(&temp, "overflow", body)?;
        provider(&store, ProviderRole::RuntimeProvider, &exe, 10)?;
        let result =
            ProviderRunner::new(store.clone()).invoke_role(ProviderRole::RuntimeProvider, &[], &[]);
        match result {
            Err(e) => {
                assert_eq!(e.code(), "provider_response_overflow");
                assert_eq!(e.verdict_kind(), VerdictKind::Close);
            }
            Ok(_) => return Err("overflow accepted".into()),
        }
    }
    let exe = script(&temp, "slow", "sleep 10")?;
    provider(&store, ProviderRole::RuntimeProvider, &exe, 1)?;
    let start = Instant::now();
    refusal(
        ProviderRunner::new(store.clone()).invoke_role(
            ProviderRole::RuntimeProvider,
            &[],
            &vec![b'x'; 2_000_000],
        ),
        "provider_timeout",
    );
    assert!(start.elapsed() < Duration::from_secs(4));
    let exe = script(&temp, "invalid", "printf '{bad'")?;
    provider(&store, ProviderRole::RuntimeProvider, &exe, 10)?;
    refusal(ProviderRunner::new(store).runtime_capabilities(None), "provider_invalid_response");
    Ok(())
}
#[test]
fn environment_probe_child() -> TestResult {
    let Ok(root) = std::env::var("SHELL_CONTRACT_CHILD") else {
        return Ok(());
    };
    let mut paths = ConfigPaths::new(&root, None);
    paths.system_config_path = std::path::Path::new(&root).join("system.json");
    let store = ConfigStore::new(paths);
    match std::env::var("SHELL_CONTRACT_MODE")?.as_str() {
        "system" => refusal(store.load_effective(), "policy_path_untrusted"),
        "provider" => refusal(
            ProviderRunner::new(store).resolve(ProviderRole::RuntimeProvider, None),
            "provider_env_override_refused",
        ),
        "skill" => refusal(
            ProviderRunner::new(store).resolve(ProviderRole::SkillRuntime, None),
            &std::env::var("SHELL_CONTRACT_EXPECT")?,
        ),
        "allowlist" => {
            assert_eq!(
                ProviderRunner::new(store)
                    .invoke_role(ProviderRole::SessionHost, &[], &[])?
                    .get("ok"),
                Some(&json!(true))
            );
        }
        _ => return Err("unknown test mode".into()),
    }
    Ok(())
}
#[test]
fn hardened_environment_override_and_secret_allowlist_b10_b12() -> TestResult {
    let (temp, store) = setup()?;
    edit(&store, "security_posture", json!("hardened"), false)?;
    for key in [
        "HALIGWARD_SYSTEM_CONFIG",
        "ARCHON_SYSTEM_CONFIG",
        "CURATOR_SYSTEM_CONFIG",
        "HALIGWARD_RUNTIME_PROVIDER",
        "HALIGWARD_SKILL_RUNTIME",
    ] {
        let mode = match key {
            "HALIGWARD_SKILL_RUNTIME" => "skill",
            _ if key.ends_with("SYSTEM_CONFIG") => "system",
            _ => "provider",
        };
        let status = Command::new(std::env::current_exe()?)
            .args(["--exact", "environment_probe_child", "--nocapture"])
            .env("SHELL_CONTRACT_CHILD", temp.path())
            .env("SHELL_CONTRACT_MODE", mode)
            .env("SHELL_CONTRACT_EXPECT", "provider_env_override_refused")
            .env(key, "/tmp/ignored-example")
            .status()?;
        assert!(status.success());
    }
    let exe = script(
        &temp,
        "figantuary",
        r#"test -z "${EXAMPLE_SECRET_SENTINEL+x}" || exit 8
test "$STATIC_SETTING" = example || exit 9
printf '%s' '{"ok":true}'"#,
    )?;
    let entry =
        serde_json::from_value(json!({"executable":exe,"env":{"STATIC_SETTING":"example"}}))?;
    store.apply_edit(ConfigOp::SetProvider(ProviderRole::SessionHost, entry), false)?;
    let status = Command::new(std::env::current_exe()?)
        .args(["--exact", "environment_probe_child"])
        .env("SHELL_CONTRACT_CHILD", temp.path())
        .env("SHELL_CONTRACT_MODE", "allowlist")
        .env("EXAMPLE_SECRET_SENTINEL", "synthetic-not-a-secret")
        .status()?;
    assert!(status.success());
    Ok(())
}
#[test]
fn schema_guide_projection_and_secret_free_config() -> TestResult {
    let (temp, store) = setup()?;
    let api = AgentApi::new(store.clone());
    assert_eq!(api.guide()?.pointer("/config/exists"), Some(&json!(false)));
    assert!(!temp.path().join(".haligward").exists());
    let mut raw = base(7);
    if let Some(obj) = raw.as_object_mut() {
        obj.insert("build_https".into(), json!({"example.net":{"token":"synthetic-redact-me"}}));
    }
    seed(&store, &raw)?;
    let value = api.query("config()", options())?;
    assert!(value.get("build_https").is_none());
    assert_eq!(api.query("status() { exists schema_version }", options())?, json!({"exists":true,"schema_version":7}));
    assert!(api.render(&api.schema(), OutputFormat::Compact)?.contains("batch_atomic:true"));
    for alias in ["agy", "claude", "codex", "kimi"] {
        Harness::parse(alias)?;
    }
    Ok(())
}

#[test]
fn flock_probe_child() -> TestResult {
    let Ok(root) = std::env::var("SHELL_LOCK_CHILD") else {
        return Ok(());
    };
    let root = std::path::PathBuf::from(root);
    let _lock = fs_safe::acquire_lock_file(&root.join("lock"))?;
    fs::write(root.join("acquired"), b"yes")?;
    Ok(())
}
#[test]
fn advisory_file_lock_serializes_processes() -> TestResult {
    let temp = tempfile::tempdir()?;
    let lock = fs_safe::acquire_lock_file(&temp.path().join("lock"))?;
    let mut child = Command::new(std::env::current_exe()?)
        .args(["--exact", "flock_probe_child"])
        .env("SHELL_LOCK_CHILD", temp.path())
        .stdout(std::process::Stdio::null())
        .spawn()?;
    std::thread::sleep(Duration::from_millis(150));
    assert!(!temp.path().join("acquired").exists());
    assert!(child.try_wait()?.is_none());
    drop(lock);
    assert!(child.wait()?.success());
    assert!(temp.path().join("acquired").exists());
    Ok(())
}
#[test]
fn writer_probe_child() -> TestResult {
    let Ok(root) = std::env::var("SHELL_WRITER_CHILD") else {
        return Ok(());
    };
    let mut paths = ConfigPaths::new(&root, None);
    paths.system_config_path = std::path::Path::new(&root).join("system.json");
    let store = ConfigStore::new(paths);
    let key = std::env::var("SHELL_WRITER_KEY")?;
    let value = if key == "overlays_allowed" { json!(false) } else { json!(["EXAMPLE_SETTING"]) };
    edit(&store, &key, value, false)?;
    Ok(())
}
#[test]
fn config_transactions_serialize_across_processes_without_lost_updates() -> TestResult {
    let (temp, store) = setup()?;
    seed(&store, &base(12))?;
    let mut lock_path = store.paths.write_path().as_os_str().to_os_string();
    lock_path.push(".lock");
    let lock = fs_safe::acquire_lock_file(std::path::Path::new(&lock_path))?;
    let before = fs::read(store.paths.write_path())?;
    let mut children = Vec::new();
    for key in ["overlays_allowed", "passable_env_names"] {
        children.push(
            Command::new(std::env::current_exe()?)
                .args(["--exact", "writer_probe_child"])
                .env("SHELL_WRITER_CHILD", temp.path())
                .env("SHELL_WRITER_KEY", key)
                .stdout(std::process::Stdio::null())
                .spawn()?,
        );
    }
    std::thread::sleep(Duration::from_millis(150));
    assert_eq!(fs::read(store.paths.write_path())?, before);
    for child in &mut children {
        assert!(child.try_wait()?.is_none());
    }
    drop(lock);
    for mut child in children {
        assert!(child.wait()?.success());
    }
    let raw = store.load_effective()?.user_raw;
    assert_eq!(raw.pointer("/environments/overlays_allowed"), Some(&json!(false)));
    assert_eq!(raw.pointer("/environments/passable_env_names"), Some(&json!(["EXAMPLE_SETTING"])));
    Ok(())
}
#[test]
fn preexisting_mirror_disagreement_is_resolved_without_rewriting_raw() -> TestResult {
    let (_temp, store) = setup()?;
    let mut raw = base(7);
    if let Some(obj) = raw.as_object_mut() {
        obj.insert("environments".into(), json!({"credential_store":{"*":{"codex_cli":"file"}}}));
        obj.insert("runtimes".into(), json!({"codex_cli":{"credential_store":"keychain","enabled":true}}));
    }
    seed(&store, &raw)?;
    let loaded = store.load_effective()?;
    assert_eq!(loaded.user_raw, raw);
    assert_eq!(loaded.effective.raw().pointer("/runtimes/codex_cli/credential_store"), Some(&json!("file")));
    Ok(())
}
#[test]
fn refused_projection_never_commits_and_failed_rename_preserves_destination() -> TestResult {
    let (temp, store) = setup()?;
    let api = AgentApi::new(store.clone());
    refusal(api.mutate("set_env(knob=overlays_allowed,value=true) { nonexistent }", options()), "unknown_field");
    assert!(!store.paths.write_path().exists());
    let destination = temp.path().join("directory");
    fs::create_dir(&destination)?;
    fs::write(destination.join("keep"), b"unchanged")?;
    assert!(fs_safe::atomic_write_file(&destination, b"new", 0o600).is_err());
    assert_eq!(fs::read(destination.join("keep"))?, b"unchanged");
    Ok(())
}

#[test]
fn permission_denied_is_unavailable_and_system_path_closes() -> TestResult {
    // Root can read mode-000 files; the ordinary-operator case exercises EACCES.
    if nix::unistd::Uid::effective().is_root() {
        return Ok(());
    }
    let (temp, store) = setup()?;
    let path = temp.path().join("unreadable");
    fs::write(&path, b"state")?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o000))?;
    assert!(matches!(fs_safe::read_state_observation(&path), Observation::Unavailable(_)));
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    let directory = temp.path().join("unsearchable");
    fs::create_dir(&directory)?;
    let mut paths = store.paths;
    paths.system_config_path = directory.join("system.json");
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o000))?;
    let result = ConfigStore::new(paths).load_effective();
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
    refusal(result, "policy_path_untrusted");
    Ok(())
}
#[test]
fn provider_exact_cap_is_accepted_and_wrong_protocol_is_closed() -> TestResult {
    let (temp, store) = setup()?;
    let exe = script(&temp, "cap-boundary", r#"printf '{}'; head -c 1048574 /dev/zero | tr '\000' ' '"#)?;
    provider(&store, ProviderRole::SessionHost, &exe, 10)?;
    assert_eq!(ProviderRunner::new(store.clone()).invoke_role(ProviderRole::SessionHost, &[], &[])?, json!({}));
    let exe = script(&temp, "wrong-protocol", r#"printf '%s' '{"protocol":"wrong/v1"}'"#)?;
    provider(&store, ProviderRole::RuntimeProvider, &exe, 10)?;
    refusal(ProviderRunner::new(store).runtime_capabilities(None), "provider_invalid_response");
    Ok(())
}
const SKILL_RUNNER: &str = env!("CARGO_BIN_EXE_haligward-skill-runtime");
type Boxed<T> = std::result::Result<T, Box<dyn std::error::Error>>;
fn pins(store: &ConfigStore, pins: Value) -> Result<()> {
    store.apply_edit(ConfigOp::SetTop("script_interpreters".into(), pins), false).map(drop)
}
/// `<temp>/skill` holds `files`, `<temp>/project/sub` exists, the builtin runner is the configured
/// `providers.skill_runtime` with a secret planted in its own provider env, and `/bin/sh` and
/// `/usr/bin/python3` are the operator's interpreter pins.
fn skill_setup(files: &[(&str, &str)]) -> Boxed<(TempDir, ConfigStore, ProviderRunner)> {
    let (temp, store) = setup()?;
    fs::create_dir_all(temp.path().join("project/sub"))?;
    fs::create_dir_all(temp.path().join("skill"))?;
    for (name, body) in files {
        fs::write(temp.path().join("skill").join(name), body)?;
    }
    let entry = json!({"executable":SKILL_RUNNER,"timeout_seconds":10,"env":{"HALIGWARD_PLANT_SECRET":"planted"}});
    let entry = serde_json::from_value(entry)?;
    store.apply_edit(ConfigOp::SetProvider(ProviderRole::SkillRuntime, entry), false)?;
    pins(&store, json!({"sh-v1": fs::canonicalize("/bin/sh")?, "python3-v1": fs::canonicalize("/usr/bin/python3")?}))?;
    let runner = ProviderRunner::new(store.clone());
    Ok((temp, store, runner))
}
/// A valid `sh-v1` request for `<temp>/skill/<script>`; `patch` overrides top-level fields.
fn skill_req(temp: &TempDir, script: &str, patch: Value) -> serde_json::Result<SkillRuntimeExecRequest> {
    let root = temp.path().join("skill");
    let sha = fs::read(root.join(script)).map(|b| json_ccj::sha256_hex(&b)).unwrap_or_default();
    let sh = fs::canonicalize("/bin/sh").unwrap_or_default();
    let mut req = json!({"mode":"script-worker-v1","interpreter":"sh-v1","interpreter_path":sh,"skill_root":root,"script":script,"script_sha256":sha,"args":[],"cwd":".","project_root":temp.path().join("project"),"env":{},"capabilities":{"network":["*"],"filesystem":"repo","exec":["*"],"env_read":[],"secrets":[]},"timeout_seconds":5,"max_output_bytes":131072});
    if let (Some(req), Some(patch)) = (req.as_object_mut(), patch.as_object()) {
        req.extend(patch.clone());
    }
    serde_json::from_value(req)
}
/// The builtin binary's raw `exec` reply, bypassing the shell gate.
fn raw_exec(temp: &TempDir, req: &SkillRuntimeExecRequest) -> Boxed<Value> {
    let path = temp.path().join("request.json");
    fs::write(&path, serde_json::to_vec(req)?)?;
    let output = Command::new(SKILL_RUNNER).arg("exec").stdin(fs::File::open(path)?).output()?;
    assert!(output.stdout.len() < 256 && output.stderr.is_empty());
    Ok(serde_json::from_slice(&output.stdout)?)
}
// Proves `HW-PROV-010` opt-in: without a `providers.skill_runtime` entry nothing resolves, even with
// the builtin binary on `PATH` (child process), so check/exec refuse `1284`; re-adding the entry is
// the only switch, after which the same request runs (and still needs a verified source).
#[test]
fn skill_runtime_is_opt_in_even_when_installed() -> TestResult {
    let (temp, store, runner) = skill_setup(&[("ok.sh", "printf ok")])?;
    store.apply_edit(ConfigOp::UnsetProvider(ProviderRole::SkillRuntime), false)?;
    let req = skill_req(&temp, "ok.sh", json!({}))?;
    assert!(!runner.is_skill_runtime_configured()?);
    refusal(runner.skill_runtime_exec(&req, true, None), "unsupported_executable_skill");
    refusal(runner.skill_runtime_check(&req, true, None), "unsupported_executable_skill");
    let status = Command::new(std::env::current_exe()?)
        .args(["--exact", "environment_probe_child"])
        .env("SHELL_CONTRACT_CHILD", temp.path())
        .env("SHELL_CONTRACT_MODE", "skill")
        .env("SHELL_CONTRACT_EXPECT", "unsupported_executable_skill")
        .env("PATH", Path::new(SKILL_RUNNER).parent().ok_or("bin dir")?)
        .status()?;
    assert!(status.success());
    provider(&store, ProviderRole::SkillRuntime, SKILL_RUNNER, 10)?;
    assert!(runner.is_skill_runtime_configured()?);
    assert_eq!(runner.skill_runtime_exec(&req, true, None)?.stdout, "ok");
    refusal(runner.skill_runtime_exec(&req, false, None), "signer_not_authorized");
    Ok(())
}
// Proves `HW-PROV-011` env and argv on the real builtin binary for `sh-v1` and `python3-v1`: an
// `env_read` key is visible, the secret planted in the provider's own env is hidden, `"; touch pwn"`
// stays one literal argv element (no `pwn` file), and a key outside `env_read` or a reserved key
// (loader, interpreter, or shell-startup such as `SHELLOPTS`/`PS4`) is refused before spawn.
#[test]
fn builtin_runtime_env_allowlist_and_literal_argv() -> TestResult {
    let (temp, _store, runner) = skill_setup(&[
        ("run.sh", r#"printf '%s|%s|%s' "$ALLOWED_VAR" "${HALIGWARD_PLANT_SECRET-hidden}" "$1""#),
        ("run.py", "import os,sys\nprint(os.environ.get('ALLOWED_VAR'), os.environ.get('HALIGWARD_PLANT_SECRET', 'hidden'), sys.argv[1:], end='')"),
    ])?;
    let python = json!({"interpreter":"python3-v1","interpreter_path":fs::canonicalize("/usr/bin/python3")?});
    for (script, patch, expected) in [
        ("run.sh", json!({}), "visible|hidden|; touch pwn"),
        ("run.py", python, "visible hidden ['; touch pwn']"),
    ] {
        let mut req = skill_req(&temp, script, patch)?;
        req.args = vec!["; touch pwn".into()];
        req.capabilities.env_read = vec!["ALLOWED_VAR".into()];
        req.env.insert("ALLOWED_VAR".into(), "visible".into());
        let out = runner.skill_runtime_exec(&req, true, None)?;
        assert_eq!((out.stdout.as_str(), out.exit_code, out.timed_out), (expected, Some(0), false));
        assert!(!temp.path().join("project/pwn").exists());
        req.env.insert("UNLISTED".into(), "x".into());
        refusal(runner.skill_runtime_exec(&req, true, None), "invalid_knob_value");
    }
    for key in ["LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "HALIGWARD_PLANT_SECRET", "PYTHONPATH", "PATH", "SHELLOPTS", "PS4", "PERL5OPT"] {
        let mut req = skill_req(&temp, "run.sh", json!({"env":{key:"x"}}))?;
        req.capabilities.env_read = vec![key.into()];
        refusal(runner.skill_runtime_exec(&req, true, None), "invalid_knob_value");
    }
    Ok(())
}
// Proves `HW-PROV-011` bounds: output exactly at `max_output_bytes` passes, 2x overflows to
// `skill_exec_bounds_exceeded` with zero output bytes in the raw provider reply, and a timeout
// SIGKILLs the script and its background grandchild (both PIDs gone).
#[test]
fn builtin_runtime_overflow_withholds_output_and_timeout_kills_tree() -> TestResult {
    let (temp, _store, runner) = skill_setup(&[
        ("cap.sh", "head -c 131072 /dev/zero | tr '\\000' x"),
        ("flood.sh", "head -c 262144 /dev/zero | tr '\\000' x"),
        ("hang.sh", "sleep 30 & echo $! > \"$1\"; echo $$ >> \"$1\"; sleep 30"),
    ])?;
    let cap = skill_req(&temp, "cap.sh", json!({}))?;
    assert_eq!(runner.skill_runtime_exec(&cap, true, None)?.stdout.len(), 131_072);
    let flood = skill_req(&temp, "flood.sh", json!({}))?;
    refusal(runner.skill_runtime_exec(&flood, true, None), "skill_exec_bounds_exceeded");
    let reply = raw_exec(&temp, &flood)?;
    assert_eq!(reply.pointer("/error/code"), Some(&json!("skill_exec_bounds_exceeded")));
    let pids = temp.path().join("pids");
    let hang = skill_req(&temp, "hang.sh", json!({"timeout_seconds":1,"args":[pids]}))?;
    let started = Instant::now();
    refusal(runner.skill_runtime_exec(&hang, true, None), "provider_timeout");
    assert!(started.elapsed() < Duration::from_secs(5));
    let listed = fs::read_to_string(&pids)?;
    assert_eq!(listed.split_whitespace().count(), 2);
    for pid in listed.split_whitespace() {
        let pid = nix::unistd::Pid::from_raw(pid.parse()?);
        let gone = (0..200).any(|_| {
            std::thread::sleep(Duration::from_millis(10));
            nix::sys::signal::kill(pid, None).is_err()
        });
        assert!(gone, "pid {pid} survived the timeout");
    }
    Ok(())
}
// Proves `HW-PROV-011`/`HW-CORE-012` on `check` and `exec`: `../` and symlink script escapes and a
// `cwd` outside the project refuse `path_escape_refused`, a digest mismatch
// `publication_preimage_mismatch`, a denied network/filesystem the builtin cannot enforce
// `skill_capability_denied`, and out-of-range bounds `skill_exec_bounds_exceeded`; a device or FIFO
// "script" is refused without blocking and one over 1 MiB is a bounds refusal; the same tree with a
// valid request and a nested `cwd` runs there.
#[test]
fn builtin_runtime_refuses_escapes_digest_unenforceable_caps_and_bounds() -> TestResult {
    let big = "#".repeat(1024 * 1024 + 1);
    let (temp, _store, runner) = skill_setup(&[("ok.sh", "pwd"), ("big.sh", big.as_str())])?;
    let fifo = skill_req(&temp, "fifo.sh", json!({}))?;
    nix::unistd::mkfifo(&temp.path().join("skill/fifo.sh"), nix::sys::stat::Mode::S_IRWXU)?;
    let caps = |network: Value, fs: Value| json!({"capabilities":{"network":network,"filesystem":fs,"exec":["*"],"env_read":[],"secrets":[]}});
    fs::write(temp.path().join("outside.sh"), "echo escaped")?;
    symlink(temp.path().join("outside.sh"), temp.path().join("skill/link.sh"))?;
    for (script, patch, code) in [
        ("../outside.sh", json!({}), "path_escape_refused"),
        ("link.sh", json!({}), "path_escape_refused"),
        ("ok.sh", json!({"cwd": ".."}), "path_escape_refused"),
        ("ok.sh", json!({"cwd": temp.path()}), "path_escape_refused"),
        ("ok.sh", json!({"script_sha256": "0".repeat(64)}), "publication_preimage_mismatch"),
        ("ok.sh", caps(json!([]), json!("repo")), "skill_capability_denied"),
        ("ok.sh", caps(json!(["*"]), json!([])), "skill_capability_denied"),
        ("ok.sh", json!({"max_output_bytes": 131_073}), "skill_exec_bounds_exceeded"),
        ("ok.sh", json!({"timeout_seconds": 10}), "skill_exec_bounds_exceeded"),
        ("zero", json!({"skill_root": "/dev", "script_sha256": "0".repeat(64)}), "path_escape_refused"),
        ("big.sh", json!({}), "skill_exec_bounds_exceeded"),
    ] {
        let req = skill_req(&temp, script, patch)?;
        refusal(runner.skill_runtime_check(&req, true, None), code);
        refusal(runner.skill_runtime_exec(&req, true, None), code);
    }
    refusal(runner.skill_runtime_exec(&fifo, true, None), "path_escape_refused");
    let req = skill_req(&temp, "ok.sh", json!({"cwd": "sub"}))?;
    assert!(runner.skill_runtime_check(&req, true, None).is_ok());
    let out = runner.skill_runtime_exec(&req, true, None)?;
    assert!(out.stdout.trim_end().ends_with("/project/sub"));
    Ok(())
}
// Proves `HW-PROV-012` and the handshake: the builtin (`drivers: []`) refuses `go-v1`/`cargo-v1`
// behind the shell and at its own wire, the wire rejects other mode strings, a wrong protocol or an
// unknown driver closes, a provider not attesting isolation is denied, and a mock advertising
// `go-v1` admits `BuildGoV1` while still refusing `BuildCargoV1`.
#[test]
fn skill_runtime_phase_two_hook_and_handshake_envelope() -> TestResult {
    let (temp, store, runner) = skill_setup(&[("ok.sh", "true")])?;
    for mode in ["go-v1", "cargo-v1"] {
        let req = skill_req(&temp, "ok.sh", json!({"mode": mode}))?;
        refusal(runner.skill_runtime_exec(&req, true, None), "unsupported_executable_skill");
        let reply = raw_exec(&temp, &req)?;
        assert_eq!(reply.pointer("/error/code"), Some(&json!("unsupported_executable_skill")));
    }
    for mode in ["npm-v1", "swift-v1", "node-v1"] {
        assert!(skill_req(&temp, "ok.sh", json!({"mode": mode})).is_err());
    }
    let mock = |protocol: &str, env_clear: bool, driver: &str| {
        format!(
            r#"case "$1" in
capabilities) printf '%s' '{{"protocol":"{protocol}","provider":"mock","policies":["script-worker-v1"],"drivers":["{driver}"],"interpreters":[],"enforces":["env_read","secrets","exec","network","filesystem"],"attests":{{"env_clear":{env_clear},"cwd_confined":true,"argv_only":true}},"limits":{{"max_timeout_seconds":300,"max_output_bytes":131072}}}}' ;;
exec) cat >/dev/null; printf '%s' '{{"protocol":"skill-runtime/v1","exit_code":0,"timed_out":false,"stdout":"built","stderr":"","duration_ms":1}}' ;;
esac"#
        )
    };
    let close = Some(("provider_invalid_response", VerdictKind::Close));
    let go = skill_req(&temp, "ok.sh", json!({"mode": "go-v1"}))?;
    for (body, outcome) in [
        (mock("runtime-provider/v1", true, "go-v1"), close),
        (mock("skill-runtime/v1", true, "npm-v1"), close),
        (mock("skill-runtime/v1", false, "go-v1"), Some(("skill_capability_denied", VerdictKind::Refuse))),
        (mock("skill-runtime/v1", true, "go-v1"), None),
    ] {
        provider(&store, ProviderRole::SkillRuntime, &script(&temp, "mock", &body)?, 10)?;
        let result = runner.skill_runtime_exec(&go, true, None);
        assert_eq!(result.as_ref().err().map(|e| (e.code(), e.verdict_kind())), outcome);
    }
    assert_eq!(runner.skill_runtime_exec(&go, true, None)?.stdout, "built");
    let cargo = skill_req(&temp, "ok.sh", json!({"mode": "cargo-v1"}))?;
    refusal(runner.skill_runtime_exec(&cargo, true, None), "unsupported_executable_skill");
    Ok(())
}
// Proves `HW-PROV-011` pins at the shared library gate: an unpinned interpreter (even one the caller
// names), a caller path other than the pin, and a pin that is not an executable regular file all
// refuse `invalid_provider_executable` before spawn; an empty caller path runs the pin (control).
#[test]
fn interpreter_pins_are_mandatory_and_exact_at_the_library_gate() -> TestResult {
    let (temp, store, runner) = skill_setup(&[("ok.sh", "printf ok")])?;
    let req = skill_req(&temp, "ok.sh", json!({"interpreter_path": ""}))?;
    assert_eq!(runner.skill_runtime_exec(&req, true, None)?.stdout, "ok");
    let zsh = skill_req(&temp, "ok.sh", json!({"interpreter_path": fs::canonicalize("/bin/zsh")?}))?;
    refusal(runner.skill_runtime_exec(&zsh, true, None), "invalid_provider_executable");
    fs::write(temp.path().join("plain"), "not executable")?;
    for pin in [json!({}), json!({"sh-v1": "bin/sh"}), json!({"sh-v1": temp.path().join("plain")}), json!({"sh-v1": temp.path()})] {
        pins(&store, pin)?;
        refusal(runner.skill_runtime_exec(&skill_req(&temp, "ok.sh", json!({}))?, true, None), "invalid_provider_executable");
        refusal(runner.skill_runtime_check(&req, true, None), "invalid_provider_executable");
    }
    Ok(())
}
/// Polls until `pid` no longer exists (reaped); `false` if it is still alive after ~4 s.
fn gone(pid: &str) -> Boxed<bool> {
    let pid = nix::unistd::Pid::from_raw(pid.trim().parse()?);
    Ok((0..400).any(|_| {
        std::thread::sleep(Duration::from_millis(10));
        nix::sys::signal::kill(pid, None).is_err()
    }))
}
// Proves `HW-PROV-011` host reaping: a script that SIGSTOPs its own runner is still ended by the
// outer provider deadline (`provider_timeout`) with runner AND interpreter dead, and a detached
// background `sleep` of a script that exits 0 is dead once the call returns (the reply is kept).
#[test]
fn host_reaps_stopped_runner_and_detached_grandchild() -> TestResult {
    let stop = "import os,signal,sys,time\nopen(sys.argv[1],'w').write(f'{os.getppid()} {os.getpid()}')\nos.kill(os.getppid(),signal.SIGSTOP)\ntime.sleep(30)";
    let detach = "sleep 60 </dev/null >/dev/null 2>&1 & echo $!; echo ok";
    let (temp, store, runner) = skill_setup(&[("stop.py", stop), ("detach.sh", detach)])?;
    let out = runner.skill_runtime_exec(&skill_req(&temp, "detach.sh", json!({}))?, true, None)?;
    let (pid, rest) = out.stdout.split_once('\n').ok_or("no pid")?;
    assert_eq!((rest, out.exit_code), ("ok\n", Some(0)));
    assert!(gone(pid)?, "detached grandchild {pid} outlived a clean exit");
    provider(&store, ProviderRole::SkillRuntime, SKILL_RUNNER, 2)?;
    let pids = temp.path().join("pids");
    let python = json!({"interpreter":"python3-v1","interpreter_path":"","timeout_seconds":1,"args":[pids]});
    let started = Instant::now();
    refusal(runner.skill_runtime_exec(&skill_req(&temp, "stop.py", python)?, true, None), "provider_timeout");
    assert!(started.elapsed() < Duration::from_secs(6));
    let listed = fs::read_to_string(&pids)?;
    assert_eq!(listed.split_whitespace().count(), 2);
    for pid in listed.split_whitespace() {
        assert!(gone(pid)?, "pid {pid} survived the outer timeout");
    }
    Ok(())
}
