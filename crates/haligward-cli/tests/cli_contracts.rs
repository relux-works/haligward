#![forbid(unsafe_code)]
use anyhow::Context;
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::{
        fs::{PermissionsExt, symlink},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
};
type Result<T = ()> = anyhow::Result<T>;
static COUNTER: AtomicU64 = AtomicU64::new(0);
// HAR-02: Cargo supplies the actual artifact path; no target-directory assumptions.
const BINARY: &str = env!("CARGO_BIN_EXE_haligward");
struct Fixture {
    root: PathBuf,
}
impl Fixture {
    fn new() -> Result<Self> {
        let root = fs::canonicalize(std::env::temp_dir())?.join(format!(
            "haligward-contract-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root)?;
        fs::create_dir(root.join("home"))?;
        Ok(Self { root })
    }
    fn home(&self) -> PathBuf {
        self.root.join("home")
    }
    fn state(&self) -> PathBuf {
        self.home().join(".haligward")
    }
    fn config(&self) -> PathBuf {
        self.state().join("config.json")
    }
    fn command(&self) -> Command {
        let mut command = Command::new(BINARY);
        command
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", self.home())
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["--home"])
            .arg(self.home())
            .args(["--format", "json"]);
        command
    }
    fn run(&self, args: &[&str]) -> Result<Output> {
        Ok(self.command().args(args).output()?)
    }
    fn ok(&self, args: &[&str]) -> Result<Value> {
        let out = self.run(args)?;
        assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
        Ok(serde_json::from_slice(&out.stdout)?)
    }
    fn refused(&self, args: &[&str], code: &str) -> Result {
        let out = self.run(args)?;
        assert!(!out.status.success(), "{args:?}");
        assert_eq!(
            serde_json::from_slice::<Value>(&out.stderr)?.pointer("/error/code"),
            Some(&json!(code)),
            "{args:?}"
        );
        Ok(())
    }
    fn write_config(&self, config: Value) -> Result {
        fs::create_dir_all(self.state())?;
        fs::write(self.config(), serde_json::to_vec(&config)?)?;
        Ok(())
    }
    fn git(&self, args: &[&str]) -> Result<String> {
        let out = Command::new("git")
            .arg("-C")
            .arg(self.root.join("repo"))
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env_remove("GIT_CONFIG_COUNT")
            .output()?;
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        Ok(String::from_utf8(out.stdout)?.trim().into())
    }
    fn signed(&self, enabled: &[&str]) -> Result {
        let repo = self.root.join("repo");
        fs::create_dir(&repo)?;
        self.git(&["init", "-q", "--initial-branch=main"])?;
        let key = self.root.join("signer");
        let out = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-C", "fixture", "-f"])
            .arg(&key)
            .output()?;
        assert!(out.status.success());
        self.git(&["config", "user.name", "Fixture"])?;
        self.git(&["config", "user.email", "fixture@example.invalid"])?;
        self.git(&["config", "gpg.format", "ssh"])?;
        self.git(&["config", "user.signingkey", utf8(&key)?])?;
        self.git(&["config", "commit.gpgsign", "true"])?;
        self.git(&["remote", "add", "origin", "https://example.invalid/team/profile.git"])?;
        fs::write(
            repo.join("agent-context.json"),
            serde_json::to_vec(
                &json!({"schema_version":1,"name":"starter","version":"1.0.0","context":{"modules":[{"path":"ROOT.md"}]},"requires":{"skills":{"helper":{"directory":"skills/helper"}}}}),
            )?,
        )?;
        fs::write(repo.join("ROOT.md"), "Trusted root chapter.\n")?;
        fs::create_dir_all(repo.join("skills/helper"))?;
        fs::write(
            repo.join("skills/helper/SKILL.md"),
            "---\nname: helper\ndescription: An inert helper\n---\n\nReference text.\n",
        )?;
        self.git(&["add", "."])?;
        self.git(&["commit", "-q", "-m", "signed fixture"])?;
        let runtimes: serde_json::Map<String, Value> =
            enabled.iter().map(|name| ((*name).into(), json!({"enabled":true}))).collect();
        self.write_config(json!({"schema_version":12,"skills_root":"skills","projects":{},"security_posture":"hardened","allowed_sources":["example.invalid/team"],"runtimes":runtimes,"environments":{"require_source_signers":true,"source_signers":{"example.invalid/team/profile":[{"type":"ssh","key":fs::read_to_string(key.with_extension("pub"))?.trim()}]}}}))?;
        Ok(())
    }
    fn install(&self) -> Result<Value> {
        self.ok(&["profile", "install", utf8(&self.root.join("repo"))?, "--name", "starter", "--ref", "main"])
    }
    fn providers(&self) -> Result {
        let log = self.root.join("provider-log");
        fs::create_dir(&log)?;
        let child = self.root.join("child");
        script(
            &child,
            "#!/bin/sh\nprintf '%s\\n' \"$MANAGED_FLAG:$1\" > \"$CHILD_LOG\"\n[ -z \"$AMBIENT_SECRET\" ]\n",
        )?;
        let compile = json!({"protocol":"runtime-provider/v1","system":"codex_cli","binary":child,"argv":["compiled"],"env":["MANAGED_FLAG=admitted"],"env_overlay":{"CHILD_LOG":self.root.join("child-log")}});
        let home = json!({"protocol":"runtime-provider/v1","harness":"codex_cli","op":"home","result":{"environment":"CODEX_HOME","paths":[],"parent_valued":false}});
        let drift = json!({"protocol":"runtime-provider/v1","report":{"checked_at":"2026-12-04T00:00:00Z","healthy":true,"error_count":0,"warn_count":0,"harnesses":[]}});
        let runtime = self.root.join("figantheon");
        script(
            &runtime,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" >> \"$LOG/runtime-args\"\ncat > \"$LOG/request-$1\"\ncase \"$1\" in\nhome-plan) printf '%s\\n' '{home}' ;;\nlaunch-compile) printf '%s\\n' '{compile}' ;;\ndrift) printf '%s\\n' '{drift}' ;;\ncapabilities) printf '%s\\n' '{{\"protocol\":\"runtime-provider/v1\",\"provider\":\"figantheon\"}}' ;;\n*) exit 9 ;;\nesac\n"
            ),
        )?;
        let session = self.root.join("figantuary");
        script(
            &session,
            "#!/bin/sh\nprintf '%s\\n' \"$@\" >> \"$LOG/session-args\"\ncat > \"$LOG/session-$1\"\nprintf '%s\\n' '{\"ok\":true,\"provider\":\"figantuary\"}'\n",
        )?;
        for (role, path) in [("runtime_provider", runtime), ("session_host", session)] {
            self.ok(&[
                "provider",
                "set",
                role,
                utf8(&path)?,
                "--env",
                &json!({"LOG":log}).to_string(),
                "--timeout-seconds",
                "5",
            ])?;
        }
        Ok(())
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}
fn utf8(path: &Path) -> Result<&str> {
    path.to_str().context("non-UTF8 fixture path")
}
fn script(path: &Path, text: &str) -> Result {
    fs::write(path, text)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}
const ALL: &[&str] = &["antigravity", "claude_code", "codex_cli", "kimi_code"];
#[test]
fn discovery_version_help_alias_and_zero_config_are_read_only() -> Result {
    let f = Fixture::new()?;
    for flag in ["--version", "-V"] {
        let out = f.run(&[flag])?;
        assert!(out.status.success());
        assert_eq!(String::from_utf8(out.stdout)?, format!("haligward {}\n", env!("CARGO_PKG_VERSION")));
    }
    for flag in ["--help", "-h"] {
        assert!(String::from_utf8(f.run(&[flag])?.stdout)?.contains("profile install"));
    }
    assert_eq!(f.ok(&["guide"])?.pointer("/config/exists"), Some(&json!(false)));
    assert!(f.ok(&["schema"])?.get("operations").and_then(Value::as_array).is_some_and(|ops| ops.len() > 20));
    assert_eq!(f.ok(&["q", "status()"])?.get("exists"), Some(&json!(false)));
    assert!(f.ok(&["runtime", "guide"])?.as_str().is_some_and(|s| s.contains("Tier routing")));
    let status = f.ok(&["env", "status"])?;
    assert_eq!(status.get("security_posture"), Some(&json!("permissive")));
    assert_eq!(status.get("require_source_signers"), Some(&json!(false)));
    assert_eq!(status.get("homes"), Some(&json!([])));
    let mut alias = f.command();
    alias.arg0("/a/compat/path/curator").args(["q", "status()"]);
    assert!(alias.output()?.status.success());
    let alias_path = f.root.join("curator");
    symlink(BINARY, &alias_path)?;
    assert!(Command::new(alias_path).arg("--home").arg(f.home()).arg("-V").output()?.status.success());
    assert!(!f.state().exists());
    Ok(())
}
#[test]
fn agent_mutation_dry_run_apply_and_transactional_refusal() -> Result {
    let f = Fixture::new()?;
    let dsl = "set_env(knob=overlays_allowed,value=true)";
    assert_eq!(f.ok(&["m", "--dry-run", dsl])?.get("dry_run"), Some(&json!(true)));
    assert!(!f.state().exists());
    f.ok(&["m", dsl])?;
    assert_eq!(f.ok(&["q", "env(knob=overlays_allowed)"])?.get("value"), Some(&json!(true)));
    let before = fs::read(f.config())?;
    for dry in [
        vec!["m", "set_env(knob=overlays_allowed,value=\"banana\")", "--dry-run"],
        vec!["m", "set_env(knob=overlays_allowed,value=\"banana\")"],
    ] {
        f.refused(&dry, "invalid_knob_value")?;
    }
    f.refused(&["m", "unset_env(knob=overlays_allowed)"], "confirmation_required")?;
    assert_eq!(fs::read(f.config())?, before);
    f.ok(&["m", "unset_env(knob=overlays_allowed)", "--confirm"])?;
    assert_eq!(f.ok(&["q", "env_configured(knob=overlays_allowed)"])?.get("observation"), Some(&json!("absent")));
    Ok(())
}
#[test]
fn registry_and_environment_config_share_typed_engine() -> Result {
    let f = Fixture::new()?;
    f.ok(&["env", "config", "set", "source_signers.example.invalid/team/profile", "[]"])?;
    assert_eq!(
        f.ok(&["env", "config", "get", "source_signers.example.invalid/team/profile"])?.get("value"),
        Some(&json!([]))
    );
    for (alias, canonical) in
        [("agy", "antigravity"), ("claude", "claude_code"), ("codex", "codex_cli"), ("kimi", "kimi_code")]
    {
        f.ok(&["runtime", "set", alias, "--enabled", "true", "--binary", "example-runtime", "--notes", "2024"])?;
        assert_eq!(f.ok(&["runtime", "list"])?.get(canonical).and_then(|v| v.get("notes")), Some(&json!("2024")));
        f.ok(&["runtime", "disable", alias])?;
        f.ok(&["runtime", "enable", alias])?;
        f.refused(&["runtime", "unset", alias], "confirmation_required")?;
        f.ok(&["runtime", "unset", alias, "--confirm"])?;
    }
    f.providers()?;
    assert_eq!(f.ok(&["provider", "check", "runtime_provider"])?.get("provider"), Some(&json!("figantheon")));
    assert!(f.ok(&["provider", "list"])?.get("session_host").is_some());
    f.ok(&["provider", "unset", "runtime_provider", "--confirm"])?;
    f.ok(&["env", "config", "unset", "source_signers.example.invalid/team/profile", "--confirm"])?;
    Ok(())
}
#[test]
fn signed_profile_install_list_use_compose_graph_status_and_drift() -> Result {
    let f = Fixture::new()?;
    f.signed(ALL)?;
    f.providers()?;
    f.install()?;
    assert_eq!(f.ok(&["profile", "list"])?, json!(["starter"]));
    for harness in ALL {
        assert!(f.state().join("environments/starter").join(harness).join(".agent-environment.json").is_file());
    }
    f.ok(&["profile", "use", "starter"])?;
    let composed = f.ok(&["profile", "compose"])?;
    assert!(composed.as_str().is_some_and(|s| s.contains("Trusted root chapter.")));
    assert_eq!(f.ok(&["profile", "graph"])?.pointer("/scope/profile"), Some(&json!("starter")));
    let status = f.ok(&["profile", "status"])?;
    assert_eq!(status.get("homes").and_then(Value::as_array).map(Vec::len), Some(4));
    assert!(
        status
            .get("homes")
            .and_then(Value::as_array)
            .is_some_and(|homes| homes.iter().all(|h| h.get("drift") == Some(&json!([]))))
    );
    let status = f.ok(&["env", "status"])?;
    assert_eq!(status.get("current_profile"), Some(&json!("starter")));
    assert_eq!(status.get("security_posture"), Some(&json!("hardened")));
    let resolved = f.ok(&["env", "resolve", "--harness", "codex"])?;
    assert_eq!(resolved.get("home"), resolved.pointer("/env/CODEX_HOME"));
    fs::write(f.state().join("environments/starter/codex_cli/AGENTS.md"), "tampered")?;
    assert!(f.ok(&["env", "status"])?.get("homes").and_then(Value::as_array).is_some_and(|homes| {
        homes.iter().any(|h| h.get("drift").and_then(Value::as_array).is_some_and(|drift| !drift.is_empty()))
    }));
    assert!(!f.run(&["env", "resolve", "--harness", "codex"])?.status.success());
    Ok(())
}
#[test]
fn disabled_homes_are_never_touched_and_unknown_harnesses_refuse() -> Result {
    let f = Fixture::new()?;
    f.signed(&["codex_cli"])?;
    let disabled = f.state().join("environments/starter/claude_code");
    fs::create_dir_all(disabled.parent().context("parent")?)?;
    symlink(f.root.join("absent-target"), &disabled)?;
    f.install()?;
    assert!(fs::symlink_metadata(&disabled)?.file_type().is_symlink());
    assert!(!f.state().join("environments/starter/antigravity").exists());
    assert_eq!(
        f.ok(&["env", "status", "--profile", "starter"])?.get("homes").and_then(Value::as_array).map(Vec::len),
        Some(1)
    );
    f.refused(&["env", "resolve", "--profile", "starter", "--harness", "claude"], "harness_disabled")?;
    f.refused(&["run", "pi", "--profile", "starter"], "unsupported_harness")?;
    Ok(())
}
#[test]
fn signed_profile_sync_revision_replace_subdir_and_preview() -> Result {
    let f = Fixture::new()?;
    f.signed(&["codex_cli"])?;
    let repo = f.root.join("repo");
    let args = ["profile", "install", utf8(&repo)?, "--name", "starter", "--ref", "main", "--dry-run"];
    let before = fs::read(f.config())?;
    assert_eq!(f.ok(&args)?.get("dry_run"), Some(&json!(true)));
    assert!(!f.state().join("profiles").exists());
    assert!(!f.state().join("repos").exists());
    assert_eq!(fs::read(f.config())?, before);
    f.install()?;
    assert!(!f.run(&["profile", "install", utf8(&repo)?, "--name", "starter"])?.status.success());
    fs::write(repo.join("ROOT.md"), "Second chapter.\n")?;
    f.git(&["add", "."])?;
    f.git(&["commit", "-q", "-m", "update"])?;
    let rev = f.git(&["rev-parse", "HEAD"])?;
    f.ok(&["profile", "sync", "starter", "--ref", &rev])?;
    assert!(f.ok(&["profile", "compose", "starter"])?.as_str().is_some_and(|s| s.contains("Second chapter.")));
    f.ok(&["profile", "install", utf8(&repo)?, "--name", "starter", "--ref", "main", "--replace"])?;
    let subdir = repo.join("nested");
    fs::create_dir(&subdir)?;
    fs::write(
        subdir.join("agent-context.json"),
        serde_json::to_vec(&json!({"schema_version":1,"name":"nested","version":"1.0.0"}))?,
    )?;
    f.git(&["add", "."])?;
    f.git(&["commit", "-q", "-m", "nested"])?;
    f.ok(&["profile", "install", utf8(&repo)?, "--name", "nested", "--subdir", "nested", "--ref", "main"])?;
    f.refused(&["profile", "remove", "nested"], "confirmation_required")?;
    f.ok(&["profile", "remove", "nested", "--confirm", "--dry-run"])?;
    assert!(f.state().join("profiles/nested").exists());
    f.ok(&["profile", "remove", "nested", "--confirm"])?;
    assert!(!f.state().join("profiles/nested").exists());
    Ok(())
}
#[test]
fn source_policy_and_signature_fail_closed_before_publication() -> Result {
    let f = Fixture::new()?;
    f.signed(&["codex_cli"])?;
    let mut config: Value = serde_json::from_slice(&fs::read(f.config())?)?;
    config.as_object_mut().context("config object")?.insert("allowed_sources".into(), json!([]));
    f.write_config(config.clone())?;
    f.refused(&["profile", "install", utf8(&f.root.join("repo"))?, "--name", "starter"], "source_not_allowed")?;
    assert!(!f.state().join("repos").exists());
    config.as_object_mut().context("config object")?.insert("allowed_sources".into(), json!(["example.invalid/team"]));
    config.pointer_mut("/environments/source_signers").and_then(Value::as_object_mut).context("signers")?.clear();
    f.write_config(config)?;
    f.refused(&["profile", "install", utf8(&f.root.join("repo"))?, "--name", "starter"], "source_signers_missing")?;
    assert!(!f.state().join("profiles").exists());
    f.refused(
        &["profile", "install", utf8(&f.root.join("repo"))?, "--name", "starter", "--dry-run"],
        "source_signers_missing",
    )?;
    let g = Fixture::new()?;
    g.signed(&["codex_cli"])?;
    g.git(&["-c", "commit.gpgsign=false", "commit", "--allow-empty", "-q", "-m", "unsigned"])?;
    assert!(!g.run(&["profile", "install", utf8(&g.root.join("repo"))?, "--name", "starter"])?.status.success());
    assert!(!g.state().join("profiles").exists());
    Ok(())
}
#[test]
fn skill_inert_quick_validate_and_all_four_security_guards() -> Result {
    let f = Fixture::new()?;
    let skill = f.root.join("skill");
    fs::create_dir(&skill)?;
    let markdown = "---\nname: helper\ndescription: An inert helper\n---\n\nSee [reference](missing.md).\n";
    fs::write(skill.join("SKILL.md"), markdown)?;
    let result = f.ok(&["skill", "check", utf8(&skill)?])?;
    assert_eq!(result.get("quick_validate"), Some(&json!(0)));
    assert!(
        result
            .get("issues")
            .and_then(Value::as_array)
            .is_some_and(|a| a.iter().any(|v| v.get("code") == Some(&json!("skill.broken_relative_reference"))))
    );
    for (text, code) in [
        (format!("{markdown}{}", "x".repeat(24577)), "skill.skill_md_size_exceeded"),
        (format!("{markdown}\u{202e}"), "skill.hidden_unicode_injection"),
    ] {
        fs::write(skill.join("SKILL.md"), text)?;
        let out = f.run(&["skill", "check", utf8(&skill)?])?;
        assert!(!out.status.success());
        assert!(
            serde_json::from_slice::<Value>(&out.stdout)?
                .get("issues")
                .and_then(Value::as_array)
                .is_some_and(|a| a.iter().any(|v| v.get("code") == Some(&json!(code))))
        );
    }
    fs::write(skill.join("SKILL.md"), format!("{markdown}sk-proj-{}", "a".repeat(32)))?;
    let out = f.run(&["skill", "check", utf8(&skill)?])?;
    assert!(!out.status.success());
    assert!(
        serde_json::from_slice::<Value>(&out.stdout)?
            .get("issues")
            .and_then(Value::as_array)
            .is_some_and(|a| a.iter().any(|v| v.get("code") == Some(&json!("skill.secret_detected"))))
    );
    fs::write(skill.join("SKILL.md"), markdown)?;
    fs::create_dir(skill.join("scripts"))?;
    fs::write(skill.join("scripts/helper.sh"), "echo inert")?;
    let out = f.run(&["skill", "check", utf8(&skill)?])?;
    assert!(!out.status.success());
    let result: Value = serde_json::from_slice(&out.stdout)?;
    for code in ["skill.script_missing_shebang", "skill.script_not_executable"] {
        assert!(
            result
                .get("issues")
                .and_then(Value::as_array)
                .is_some_and(|a| a.iter().any(|v| v.get("code") == Some(&json!(code))))
        );
    }
    fs::write(
        skill.join("agent-skill.json"),
        r#"{"schema_version":1,"name":"helper","commands":{"bad":{"run":"echo refused"}}}"#,
    )?;
    f.refused(&["skill", "check", utf8(&skill)?], "unsupported_executable_skill")?;
    fs::remove_file(skill.join("agent-skill.json"))?;
    fs::remove_dir_all(skill.join("scripts"))?;
    fs::write(skill.join("SKILL.md"), "missing frontmatter")?;
    assert!(!f.run(&["skill", "check", utf8(&skill)?])?.status.success());
    symlink(f.root.join("absent"), skill.join("link"))?;
    f.refused(&["skill", "check", utf8(&skill)?], "path_escape_refused")?;
    Ok(())
}
#[test]
fn provider_run_compiles_and_executes_with_secret_free_environment() -> Result {
    let f = Fixture::new()?;
    f.signed(&["codex_cli"])?;
    f.providers()?;
    f.install()?;
    f.ok(&["profile", "use", "starter"])?;
    let workspace = f.root.join("workspace");
    fs::create_dir(&workspace)?;
    let plan = f.ok(&[
        "run",
        "codex",
        "--model",
        "fixture-model",
        "--reasoning",
        "high",
        "--workspace",
        utf8(&workspace)?,
        "--dry-run",
        "--",
        "--format",
        "native",
        "--dry-run",
        "--help",
    ])?;
    assert_eq!(plan.get("system"), Some(&json!("codex_cli")));
    assert!(!f.root.join("child-log").exists());
    let request: Value = serde_json::from_slice(&fs::read(f.root.join("provider-log/request-launch-compile"))?)?;
    assert_eq!(request.pointer("/spec/model"), Some(&json!("fixture-model")));
    assert_eq!(request.pointer("/spec/effort"), Some(&json!("high")));
    assert_eq!(request.get("native_args"), Some(&json!(["--format", "native", "--dry-run", "--help"])));
    assert_eq!(request.get("work_dir"), Some(&json!(workspace)));
    assert_eq!(
        request.get("env"),
        Some(&json!([format!("CODEX_HOME={}", f.state().join("environments/starter/codex_cli").display())]))
    );
    let out =
        f.command().env("AMBIENT_SECRET", "must-not-propagate").args(["run", "codex", "--seat", "desk"]).output()?;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(fs::read_to_string(f.root.join("child-log"))?, "admitted:compiled\n");
    let launch = f.state().join("sanctuary/sessions/desk/launch.json");
    assert_eq!(fs::metadata(&launch)?.permissions().mode() & 0o777, 0o600);
    let spec: Value = serde_json::from_slice(&fs::read(launch)?)?;
    assert_eq!(spec.get("harness"), Some(&json!("codex_cli")));
    Ok(())
}
#[test]
fn up_uses_seat_store_launch_specs_and_doctor_checks_both_providers() -> Result {
    let f = Fixture::new()?;
    f.signed(&["codex_cli"])?;
    f.providers()?;
    let seats = haligward_shell::launch::SeatStore::new(f.state().join("sanctuary"));
    for seat in ["desk", "review"] {
        seats.write_launch(&haligward_wire::providers_wire::LaunchSpec::parse(&serde_json::to_vec(
            &json!({"version":"launch-spec/v1","seat":seat,"harness":"codex_cli","environment":"starter"}),
        )?)?)?;
    }
    f.ok(&["up", "desk"])?;
    let input: Value = serde_json::from_slice(&fs::read(f.root.join("provider-log/session-up"))?)?;
    assert_eq!(input.pointer("/launch_specs/0/seat"), Some(&json!("desk")));
    f.ok(&["up", "--all", "--dry-run"])?;
    let input: Value = serde_json::from_slice(&fs::read(f.root.join("provider-log/session-up"))?)?;
    assert_eq!(input.get("launch_specs").and_then(Value::as_array).map(Vec::len), Some(2));
    let report = f.ok(&["doctor", "--harness", "codex", "--strict"])?;
    assert_eq!(report.pointer("/runtime_provider/healthy"), Some(&json!(true)));
    assert_eq!(report.pointer("/session_host/provider"), Some(&json!("figantuary")));
    let args = fs::read_to_string(f.root.join("provider-log/runtime-args"))?;
    assert!(args.contains("drift\n--harness\ncodex_cli\n--strict"));
    let session_args = fs::read_to_string(f.root.join("provider-log/session-args"))?;
    assert!(session_args.contains("doctor"));
    assert!(!session_args.contains("enqueue"));
    assert!(!f.run(&["up", "desk", "--all"])?.status.success());
    assert!(!f.run(&["up", "missing"])?.status.success());
    Ok(())
}
#[test]
fn hardened_runtime_provider_override_is_refused_and_never_executed() -> Result {
    let f = Fixture::new()?;
    f.signed(&["codex_cli"])?;
    f.providers()?;
    let impostor = f.root.join("impostor");
    script(&impostor, "#!/bin/sh\nexit 77\n")?;
    let out = f
        .command()
        .env("HALIGWARD_RUNTIME_PROVIDER", &impostor)
        .args(["provider", "check", "runtime_provider"])
        .output()?;
    assert!(!out.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stderr)?.pointer("/error/code"),
        Some(&json!("provider_env_override_refused"))
    );
    let out = f.command().env("HALIGWARD_RUNTIME_PROVIDER", &impostor).arg("doctor").output()?;
    assert!(!out.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stdout)?.pointer("/runtime_provider/error/code"),
        Some(&json!("provider_env_override_refused"))
    );
    assert!(f.root.join("provider-log/session-doctor").exists());
    assert!(!f.root.join("provider-log/runtime-args").exists());
    Ok(())
}
#[test]
fn malformed_arguments_config_and_unsupported_harnesses_never_mutate() -> Result {
    let f = Fixture::new()?;
    for args in [
        vec!["--format", "yaml", "guide"],
        vec!["runtime", "set", "codex", "--enabled", "true", "--enabled", "false"],
        vec!["run", "codex", "--profile"],
        vec!["schema", "extra"],
    ] {
        assert!(!f.run(&args)?.status.success(), "{args:?}");
    }
    assert!(!f.state().exists());
    f.refused(&["runtime", "enable", "pi"], "unsupported_harness")?;
    assert!(!f.config().exists());
    let custom = f.root.join("custom.json");
    f.ok(&["--config", utf8(&custom)?, "env", "config", "set", "overlays_allowed", "true"])?;
    assert!(custom.exists());
    assert!(!f.config().exists());
    let before = fs::read(&custom)?;
    f.refused(
        &["--config", utf8(&custom)?, "env", "config", "set", "overlays_allowed", "banana", "--dry-run"],
        "ccj1_invalid_number",
    )?;
    assert_eq!(fs::read(&custom)?, before);
    fs::write(&custom, "{malformed")?;
    f.refused(&["--config", utf8(&custom)?, "q", "status()"], "invalid_json")?;
    Ok(())
}

#[test]
fn doctor_reports_provider_failure_strict_warnings_and_human_output() -> Result {
    let f = Fixture::new()?;
    f.providers()?;
    let out = Command::new(BINARY)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .arg("--home")
        .arg(f.home())
        .args(["doctor", "--format", "compact"])
        .output()?;
    assert!(out.status.success());
    assert!(String::from_utf8(out.stdout)?.contains("Runtime drift: healthy"));
    let runtime = f.root.join("figantheon");
    let original = fs::read_to_string(&runtime)?;
    script(&runtime, &original.replace("\"warn_count\":0", "\"warn_count\":1"))?;
    f.ok(&["doctor"])?;
    let out = f.run(&["doctor", "--strict"])?;
    assert!(!out.status.success());
    assert_eq!(serde_json::from_slice::<Value>(&out.stdout)?.pointer("/runtime_provider/warn_count"), Some(&json!(1)));
    script(&runtime, "#!/bin/sh\nexit 9\n")?;
    let out = f.run(&["doctor"])?;
    assert!(!out.status.success());
    let report: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(report.pointer("/runtime_provider/error/code"), Some(&json!("provider_exec_failed")));
    assert_eq!(report.pointer("/session_host/ok"), Some(&json!(true)));
    Ok(())
}
#[test]
fn disabled_providers_and_invalid_launch_selectors_refuse_without_execution() -> Result {
    let f = Fixture::new()?;
    f.providers()?;
    f.ok(&[
        "provider",
        "set",
        "runtime_provider",
        "--executable",
        utf8(&f.root.join("figantheon"))?,
        "--enabled",
        "false",
    ])?;
    f.refused(&["provider", "check", "runtime_provider"], "provider_disabled")?;
    assert!(!f.root.join("provider-log/runtime-args").exists());
    f.ok(&["runtime", "enable", "codex"])?;
    for flags in [
        vec!["run", "codex", "--continue", "--resume", "last"],
        vec!["run", "codex", "--effort", "low", "--reasoning", "high"],
    ] {
        f.refused(&flags, "invalid_knob_value")?;
    }
    f.refused(&["profile", "use"], "invalid_knob_value")?;
    f.refused(&["profile", "remove", "--confirm"], "invalid_knob_value")?;
    Ok(())
}
