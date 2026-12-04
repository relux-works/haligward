#![forbid(unsafe_code)]
use serde_json::{Value, json};
use std::{
    fs,
    path::PathBuf,
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
};
type TestResult = Result<(), Box<dyn std::error::Error>>;
static COUNTER: AtomicU64 = AtomicU64::new(0);
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> std::io::Result<Self> {
        let root = std::env::temp_dir().join(format!(
            "haligward-cli-contract-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root)?;
        Ok(Self(root))
    }
    fn run(&self, args: &[&str]) -> std::io::Result<Output> {
        Command::new(env!("CARGO_BIN_EXE_haligward-configurator"))
            .args(["--home"])
            .arg(&self.0)
            .args(["--format", "json"])
            .args(args)
            .env_remove("HALIGWARD_SYSTEM_CONFIG")
            .env_remove("ARCHON_SYSTEM_CONFIG")
            .env_remove("CURATOR_SYSTEM_CONFIG")
            .output()
    }
    fn ok(&self, args: &[&str]) -> Result<Value, Box<dyn std::error::Error>> {
        let out = self.run(args)?;
        assert!(
            out.status.success(),
            "{:?}: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        Ok(serde_json::from_slice(&out.stdout)?)
    }
    fn refused(&self, args: &[&str], code: &str) -> TestResult {
        let out = self.run(args)?;
        assert!(!out.status.success(), "{:?}", args);
        assert_eq!(
            serde_json::from_slice::<Value>(&out.stderr)?.pointer("/error/code"),
            Some(&json!(code))
        );
        Ok(())
    }
    fn config(&self) -> PathBuf {
        self.0.join(".haligward/config.json")
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
#[test]
fn zero_config_guide_schema_status_version_and_formats() -> TestResult {
    let f = Fixture::new()?;
    assert_eq!(
        f.ok(&["guide"])?.pointer("/config/exists"),
        Some(&json!(false))
    );
    assert_eq!(f.ok(&["schema"])?.get("batch_atomic"), Some(&json!(false)));
    assert_eq!(f.ok(&["status"])?.get("exists"), Some(&json!(false)));
    let out = f.run(&["--version"])?;
    assert!(out.status.success());
    assert!(String::from_utf8(out.stdout)?.starts_with("haligward-configurator "));
    let out = Command::new(env!("CARGO_BIN_EXE_haligward-configurator"))
        .arg("--home")
        .arg(&f.0)
        .args(["--format", "compact", "status"])
        .output()?;
    assert!(out.status.success());
    assert!(String::from_utf8(out.stdout)?.contains("exists:false"));
    assert!(!f.config().exists());
    Ok(())
}
#[test]
fn source_signers_cli_and_dsl_b1_b1a_b1b() -> TestResult {
    let f = Fixture::new()?;
    for source in ["github.com/example-org/repo", "gitlab.example.net/a/b/c"] {
        let knob = format!("source_signers.{source}");
        f.ok(&["env", "set", &knob, "[]"])?;
        assert_eq!(f.ok(&["env", "get", &knob])?.get("value"), Some(&json!([])));
        f.ok(&["env", "unset", &knob, "--confirm"])?;
        assert_eq!(
            f.ok(&["q", &format!("env_configured(knob=\"{knob}\")")])?
                .get("observation"),
            Some(&json!("absent"))
        );
        f.ok(&["source-signers", "set", source, "[]"])?;
        assert_eq!(
            f.ok(&["source-signers", "get", source])?.get("value"),
            Some(&json!([]))
        );
        f.ok(&["source-signers", "unset", source, "--confirm"])?;
        f.ok(&[
            "m",
            &format!("set_source_signers(source=\"{source}\",signers=[])"),
        ])?;
        f.ok(&[
            "m",
            &format!("unset_source_signer(source=\"{source}\")"),
            "--confirm",
        ])?;
    }
    Ok(())
}
#[test]
fn dry_run_parity_strict_types_and_no_disk_change_b6_b7_b18() -> TestResult {
    let f = Fixture::new()?;
    for (args, code) in [
        (
            vec![
                "m",
                "set_env(knob=\"source_signers.github.com/example-org/repo\",value={})",
                "--dry-run",
            ],
            "invalid_knob_value",
        ),
        (
            vec![
                "m",
                "set_runtime(harness=codex,enabled=\"banana\")",
                "--dry-run",
            ],
            "invalid_knob_value",
        ),
        (
            vec!["env", "set", "overlays_allowed", "banana", "--dry-run"],
            "ccj1_invalid_number",
        ),
        (
            vec![
                "m",
                "set_env(knob=overlays_allowed,knob=overlays_allowed,value=true)",
                "--dry-run",
            ],
            "duplicate_argument",
        ),
        (
            vec![
                "provider",
                "set",
                "runtime_provider",
                "example",
                "--enabled",
                "banana",
                "--dry-run",
            ],
            "ccj1_invalid_number",
        ),
    ] {
        f.refused(&args, code)?;
    }
    f.ok(&["env", "set", "overlays_allowed", "true", "--dry-run"])?;
    assert!(!f.0.join(".haligward").exists());
    f.ok(&["env", "set", "overlays_allowed", "true"])?;
    let before = fs::read(f.config())?;
    f.refused(
        &["env", "unset", "overlays_allowed"],
        "confirmation_required",
    )?;
    f.refused(
        &[
            "m",
            "set_env(knob=overlays_allowed,value=\"false\")",
            "--dry-run",
        ],
        "invalid_knob_value",
    )?;
    f.refused(
        &[
            "runtime",
            "set",
            "codex",
            "--enabled",
            "false",
            "--enabled",
            "true",
        ],
        "duplicate_argument",
    )?;
    assert_eq!(fs::read(f.config())?, before);
    Ok(())
}
#[test]
fn profile_paths_aliases_and_runtime_credential_provider_surface() -> TestResult {
    let f = Fixture::new()?;
    f.ok(&[
        "env",
        "set",
        "--path",
        "[\"permissions\",\"team.prod\"]",
        "--value",
        "yolo",
    ])?;
    for (alias, canonical) in [
        ("agy", "antigravity"),
        ("claude", "claude_code"),
        ("codex", "codex_cli"),
        ("kimi", "kimi_code"),
    ] {
        f.ok(&[
            "runtime",
            "set",
            alias,
            "--enabled",
            "true",
            "--binary",
            "example-runtime",
            "--notes",
            "2024",
        ])?;
        assert_eq!(
            f.ok(&["runtime", "list"])?
                .get(canonical)
                .and_then(|v| v.get("enabled")),
            Some(&json!(true))
        );
        f.ok(&["credential-store", "set", alias, "file"])?;
        assert_eq!(
            f.ok(&["credential-store", "get", alias])?.get("value"),
            Some(&json!("file"))
        );
        f.ok(&["runtime", "disable", alias])?;
        f.ok(&["runtime", "enable", alias])?;
        f.ok(&["credential-store", "unset", alias, "--confirm"])?;
        f.ok(&["runtime", "unset", alias, "--confirm"])?;
    }
    f.ok(&[
        "provider",
        "set",
        "runtime_provider",
        "figantheon",
        "--timeout-seconds",
        "2",
        "--args",
        "[\"example\"]",
    ])?;
    assert_eq!(
        f.ok(&["provider", "list"])?
            .pointer("/runtime_provider/executable"),
        Some(&json!("figantheon"))
    );
    f.ok(&["provider", "unset", "runtime_provider", "--confirm"])?;
    f.ok(&["m", "set_startup_verification(level=2)"])?;
    f.ok(&["m", "use_profile(profile=\"team.prod\")"])?;
    assert_eq!(f.ok(&["status"])?.get("schema_version"), Some(&json!(12)));
    Ok(())
}
#[test]
fn explicit_config_and_failed_reload_are_never_stale() -> TestResult {
    let f = Fixture::new()?;
    let path = f.0.join("custom.json");
    let path = path.to_str().ok_or("non-UTF8 test path")?;
    f.ok(&["--config", path, "env", "set", "overlays_allowed", "true"])?;
    assert!(!f.config().exists());
    assert_eq!(
        f.ok(&["--config", path, "env", "get", "overlays_allowed"])?
            .get("value"),
        Some(&json!(true))
    );
    fs::write(path, b"{bad")?;
    f.refused(&["--config", path, "status"], "invalid_json")?;
    f.refused(&["--format", "yaml", "status"], "duplicate_argument")?;
    f.refused(&["status", "--mystery"], "unknown_field")?;
    Ok(())
}
