//! Real black-box E2E (`CONF-014`): the compiled `haligward` and `haligward-skill-runtime`
//! binaries against an ephemeral Ed25519-signed Git repository and an isolated `$HOME`.
#![forbid(unsafe_code)]
use serde_json::{Value, json};
use std::{error::Error, fs, os::unix::fs::PermissionsExt, path::{Path, PathBuf}, process::{Command, Output}};
type Result<T = ()> = std::result::Result<T, Box<dyn Error>>;
const SKILL_RUNNER: &str = env!("CARGO_BIN_EXE_haligward-skill-runtime");
const HARNESSES: [&str; 4] = ["antigravity", "claude_code", "codex_cli", "kimi_code"];
const SKILLS: [&str; 3] = ["gotool", "legacy", "worker"];

/// `haligward` from the same Cargo target directory (`cargo build --bins`); never a `PATH` lookup.
fn haligward() -> Result<PathBuf> {
    let beside_test = std::env::current_exe()?.parent().and_then(Path::parent).map(|d| d.join("haligward"));
    let found = [Some(Path::new(SKILL_RUNNER).with_file_name("haligward")), option_env!("CARGO_BIN_EXE_haligward").map(PathBuf::from), beside_test];
    found.into_iter().flatten().find(|p| p.is_file()).ok_or_else(|| "haligward binary missing: run `cargo build --bins`".into())
}
struct E2e { root: PathBuf, bin: PathBuf, key: String, _temp: tempfile::TempDir }
impl E2e {
    fn new() -> Result<Self> {
        let temp = tempfile::tempdir_in(fs::canonicalize(std::env::temp_dir())?)?;
        let root = temp.path().to_path_buf();
        ["home", "repo", "project"].into_iter().try_for_each(|dir| fs::create_dir(root.join(dir)))?;
        let keygen = Command::new("ssh-keygen").args(["-q", "-t", "ed25519", "-N", "", "-C", "e2e", "-f"]).arg(root.join("signer")).status()?;
        assert!(keygen.success());
        let key = fs::read_to_string(root.join("signer.pub"))?.trim().to_owned();
        let e2e = Self { bin: haligward()?, key, root, _temp: temp };
        e2e.git(&["init", "-q", "--initial-branch=main"])?;
        Ok(e2e)
    }
    fn git(&self, args: &[&str]) -> Result<String> {
        let signing = format!("user.signingkey={}", self.root.join("signer").display());
        let identity = ["-c", "user.name=E2E", "-c", "user.email=e2e@example.invalid", "-c", "gpg.format=ssh", "-c", signing.as_str()];
        let out = Command::new("git").arg("-C").arg(self.root.join("repo")).args(identity).args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null").env("GIT_CONFIG_NOSYSTEM", "1").output()?;
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        Ok(String::from_utf8(out.stdout)?.trim().to_owned())
    }
    /// Writes `(path, body, mode)` into the repository and records one SSH-signed commit.
    fn commit(&self, files: &[(&str, String, u32)]) -> Result {
        for (path, body, mode) in files {
            let path = self.root.join("repo").join(path);
            fs::create_dir_all(path.parent().ok_or("parent")?)?;
            fs::write(&path, body)?;
            fs::set_permissions(&path, fs::Permissions::from_mode(*mode))?;
        }
        self.git(&["add", "."])?;
        self.git(&["commit", "-S", "-q", "-m", "e2e"]).map(drop)
    }
    /// Hardened config trusting the local signer, all four harnesses on, mock runtime/session providers.
    fn config(&self, extra: Value) -> Result {
        let repo = fs::canonicalize(self.root.join("repo"))?;
        let id = format!("local.invalid/{}/repo", haligward_wire::json_ccj::sha256_hex(repo.to_str().ok_or("utf8")?.as_bytes()));
        let runtimes: serde_json::Map<_, _> = HARNESSES.iter().map(|h| ((*h).to_owned(), json!({"enabled": true}))).collect();
        let provider = |name: &str| json!({"executable": self.root.join(name), "timeout_seconds": 30});
        let providers = json!({"runtime_provider": provider("mock-runtime"), "session_host": provider("mock-session")});
        let mut config = json!({"schema_version":12,"skills_root":"skills","projects":{},"security_posture":"hardened","allowed_sources":["local.invalid"],"runtimes":runtimes,"providers":providers,"environments":{"require_source_signers":true,"source_signers":{id:[{"type":"ssh","key":self.key}]}}});
        for (pointer, value) in extra.as_object().into_iter().flatten() {
            let (parent, key) = pointer.rsplit_once('/').ok_or("pointer")?;
            config.pointer_mut(parent).and_then(Value::as_object_mut).ok_or("object")?.insert(key.into(), value.clone());
        }
        fs::create_dir_all(self.root.join("home/.haligward"))?;
        Ok(fs::write(self.root.join("home/.haligward/config.json"), serde_json::to_vec(&config)?)?)
    }
    fn cmd(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(&self.bin);
        cmd.env_clear().env("PATH", std::env::var_os("PATH").unwrap_or_default()).env("HOME", self.root.join("home"));
        cmd.env("AMBIENT_SECRET", "ambient").env("GIT_CONFIG_GLOBAL", "/dev/null").env("GIT_CONFIG_NOSYSTEM", "1");
        cmd.arg("--home").arg(self.root.join("home")).args(["--format", "json"]).args(args);
        cmd
    }
    fn ok(&self, args: &[&str]) -> Result<Value> {
        let out = self.cmd(args).output()?;
        assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
        Ok(serde_json::from_slice(&out.stdout)?)
    }
    /// `skill exec` of `skill`/`command` in the installed `starter` profile, `<root>/project` as root.
    fn exec(&self, skill: &str, command: &str, extra: &[&str]) -> Result<Output> {
        let project = self.root.join("project");
        let base = ["skill", "exec", "--profile", "starter", "--skill", skill, "--command", command, "--project-root", project.to_str().ok_or("utf8")?];
        Ok(self.cmd(&[&base[..], extra].concat()).output()?)
    }
    fn skill_dir(&self, harness: &str, skill: &str) -> PathBuf {
        let home = self.root.join("home/.haligward/environments/starter").join(harness);
        if harness == "antigravity" { home.join("config/skills").join(skill) } else { home.join("skills").join(skill) }
    }
}
/// A refusal is exit 4 with nothing on stdout and the closed code and stable code on stderr.
fn refused(out: Output, code: &str, stable: u16) -> Result<Value> {
    assert_eq!((out.status.code(), out.stdout.is_empty()), (Some(4), true), "{}", String::from_utf8_lossy(&out.stderr));
    let err: Value = serde_json::from_slice(&out.stderr)?;
    assert_eq!((err.pointer("/error/code"), err.pointer("/error/stable_code")), (Some(&json!(code)), Some(&json!(stable))), "{err}");
    Ok(err)
}
fn files(dir: &Path, base: &Path, out: &mut Vec<(String, u32)>) -> Result {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        let mode = fs::symlink_metadata(&path)?.permissions().mode() & 0o7777;
        if path.is_dir() { files(&path, base, out)? } else { out.push((path.strip_prefix(base)?.display().to_string(), mode)) }
    }
    out.sort();
    Ok(())
}
/// Root v5 (`codex_settings: {}`), `go-v1` + `build_roots` (v6), `script-worker-v1` +
/// `runtime_roots` (v8, consumed as context) and an `agents/runtime.json` skill whose Git
/// `100755` files include `scripts/check.sh` and `references/note.md`.
fn seed(e: &E2e, worker_mode: &str) -> Result {
    let skill_md = |name: &str| format!("---\nname: {name}\ndescription: Inert {name} notes\n---\n\nReference only.\n");
    let root = json!({"schema_version":5,"name":"starter","version":"1.0.0","codex_settings":{},"context":{"modules":[{"path":"ROOT.md"}]},
        "requires":{"skills":{"gotool":{"directory":"skills/gotool"},"legacy":{"directory":"skills/legacy"},"worker":{"directory":"skills/worker","mode":worker_mode}}}});
    let gotool = json!({"schema_version":6,"name":"gotool","capabilities":{},"build_roots":["src"],"commands":{"gocli":{"type":"build","driver":"go-v1","source_dir":"src/cmd"}}});
    let worker = json!({"schema_version":8,"name":"worker","capabilities":{"env_read":["ALLOWED_VAR"]},"runtime_roots":["runtime"],
        "commands":{"run":{"type":"script","unix_path":"runtime/run.py","execution_policy":"script-worker-v1","interpreter":"python3-v1"}}});
    let run_py = "import os,sys\nprint(os.environ.get('ALLOWED_VAR'), os.environ.get('AMBIENT_SECRET', 'hidden'), os.environ.get('PLANTED_SECRET', 'hidden'), sys.argv[1:], end='')\n";
    let lint = r#"printf '%s|%s|%s' "$ALLOWED_VAR" "${AMBIENT_SECRET-hidden}" "$1""#;
    e.commit(&[
        ("agent-context.json", root.to_string(), 0o644), ("ROOT.md", "Root chapter.\n".into(), 0o644),
        ("skills/gotool/SKILL.md", skill_md("gotool"), 0o644), ("skills/gotool/agent-skill.json", gotool.to_string(), 0o644),
        ("skills/gotool/src/cmd/main.go", "package main\n".into(), 0o644),
        ("skills/worker/SKILL.md", skill_md("worker"), 0o644), ("skills/worker/agent-skill.json", worker.to_string(), 0o644),
        ("skills/worker/runtime/run.py", run_py.into(), 0o755),
        ("skills/legacy/SKILL.md", skill_md("legacy"), 0o644),
        ("skills/legacy/agents/runtime.json", json!({"commands":{"lint":"tools/lint.sh","flood":"tools/flood.sh"}}).to_string(), 0o644),
        ("skills/legacy/tools/lint.sh", format!("#!/bin/sh\n{lint}\n"), 0o755),
        ("skills/legacy/tools/flood.sh", "#!/bin/sh\nhead -c 64 /dev/zero | tr '\\000' x\n".into(), 0o755),
        ("skills/legacy/scripts/check.sh", "#!/bin/sh\nexit 0\n".into(), 0o755),
        ("skills/legacy/references/note.md", "Committed 100755 on purpose.\n".into(), 0o755),
    ])
}
// Claim (HW-SKILL-001..004, CONF-014-03/04): real `profile install` + `profile sync` admit legacy
// Curator v5/v6/v8/runtime.json manifests inertly with sorted `skill_commands`, project exactly the
// non-withheld files at `0o600` in every enabled harness (Git `100755` included), refuse an explicit
// `mode: "runtime"` consumer with 1284 while the installed lock survives, and report an out-of-band
// `chmod 0o700` as drift in that harness only (the untouched harnesses are the positive control).
#[test]
fn legacy_manifests_install_inert_0o600_withheld_and_runtime_mode_refused() -> Result {
    let e = E2e::new()?;
    seed(&e, "context")?;
    e.config(json!({}))?;
    let modes = e.git(&["ls-files", "-s", "skills/legacy/scripts/check.sh", "skills/legacy/references/note.md"])?;
    assert_eq!(modes.lines().filter(|l| l.starts_with("100755 ")).count(), 2, "{modes}");
    let repo = e.root.join("repo");
    let repo = repo.to_str().ok_or("utf8")?;
    let installed = e.ok(&["profile", "install", repo, "--name", "starter", "--ref", "refs/heads/main"])?;
    let diags = json!([
        {"skill":"gotool","command":"gocli","kind":"compiled","driver":"go-v1","status":"external_path_expected"},
        {"skill":"legacy","command":"flood","kind":"script","status":"external_path_expected"},
        {"skill":"legacy","command":"lint","kind":"script","status":"external_path_expected"},
        {"skill":"worker","command":"run","kind":"script","driver":"script-worker-v1","interpreter":"python3-v1","status":"not_requested"}]);
    assert_eq!(installed.get("skill_commands"), Some(&diags));
    let synced = e.ok(&["profile", "sync", "starter"])?;
    assert_eq!((synced.get("skill_commands"), synced.get("lock_sha256")), (Some(&diags), installed.get("lock_sha256")));
    let expected = ["gotool/SKILL.md", "gotool/agent-skill.json", "legacy/SKILL.md", "legacy/agents/runtime.json",
        "legacy/references/note.md", "legacy/scripts/check.sh", "worker/SKILL.md", "worker/agent-skill.json"];
    for harness in HARNESSES {
        let mut seen = Vec::new();
        for skill in SKILLS {
            files(&e.skill_dir(harness, skill), &e.skill_dir(harness, ""), &mut seen)?;
        }
        assert_eq!(seen, expected.iter().map(|p| ((*p).to_owned(), 0o600)).collect::<Vec<_>>(), "{harness}");
    }
    seed(&e, "runtime")?;
    let err = refused(e.cmd(&["profile", "install", repo, "--name", "starter", "--replace", "--confirm"]).output()?, "unsupported_executable_skill", 1284)?;
    assert!(err.pointer("/error/detail").and_then(Value::as_str).is_some_and(|d| d.contains("providers.skill_runtime")));
    let status = e.ok(&["profile", "status", "starter"])?;
    assert_eq!(status.get("lock_sha256"), installed.get("lock_sha256"));
    let drift = |status: &Value| -> Vec<(String, bool)> {
        let homes = status.get("homes").and_then(Value::as_array).into_iter().flatten();
        homes.map(|h| (h.get("harness").and_then(Value::as_str).unwrap_or_default().to_owned(), h.get("drift").and_then(Value::as_array).is_some_and(|d| !d.is_empty()))).collect()
    };
    assert!(drift(&status).iter().all(|(_, drifted)| !drifted));
    fs::set_permissions(e.skill_dir("codex_cli", "legacy/scripts/check.sh"), fs::Permissions::from_mode(0o700))?;
    let after = drift(&e.ok(&["profile", "status", "starter"])?);
    assert_eq!(after.len(), 4);
    assert!(after.iter().all(|(harness, drifted)| *drifted == (harness == "codex_cli")), "{after:?}");
    Ok(())
}
/// `worker` declares network/exec/env_read and runs `run` (python3-v1), `lint`/`flood` (sh-v1) and
/// builds `gocli` (go-v1); `narrow` declares only exec; `inert` is consumed `mode: "full"`.
fn seed_runtime(e: &E2e) -> Result {
    let md = |name: &str| format!("---\nname: {name}\ndescription: Runtime {name} fixture\n---\n\nRuns.\n");
    let script = |path: &str, interpreter: &str| json!({"type":"script","unix_path":path,"execution_policy":"script-worker-v1","interpreter":interpreter});
    let commands = json!({"run": script("runtime/run.py", "python3-v1"), "lint": script("runtime/lint.sh", "sh-v1"),
        "flood": script("runtime/flood.sh", "sh-v1"), "gocli": {"type":"build","driver":"go-v1","source_dir":"src/cmd"}});
    let worker = json!({"schema_version":8,"name":"worker","capabilities":{"network":["*"],"exec":["*"],"env_read":["ALLOWED_VAR"]},
        "runtime_roots":["runtime"],"build_roots":["src"],"commands":commands});
    let other = |name: &str| json!({"schema_version":8,"name":name,"capabilities":{"exec":["*"]},"runtime_roots":["runtime"],"commands":{"run":script("runtime/run.sh", "sh-v1")}}).to_string();
    let root = json!({"schema_version":5,"name":"starter","version":"1.0.0","context":{"modules":[{"path":"ROOT.md"}]},"requires":{"skills":{
        "worker":{"directory":"skills/worker","mode":"runtime"},"narrow":{"directory":"skills/narrow","mode":"runtime"},"inert":{"directory":"skills/inert"}}}});
    let run_py = "import os,sys\nprint(os.environ.get('ALLOWED_VAR'), os.environ.get('AMBIENT_SECRET', 'hidden'), os.environ.get('PLANTED_SECRET', 'hidden'), sys.argv[1:], end='')\n";
    let lint = r#"printf '%s|%s|%s' "$ALLOWED_VAR" "${AMBIENT_SECRET-hidden}" "$1""#;
    e.commit(&[
        ("agent-context.json", root.to_string(), 0o644), ("ROOT.md", "Root chapter.\n".into(), 0o644),
        ("skills/worker/SKILL.md", md("worker"), 0o644), ("skills/worker/agent-skill.json", worker.to_string(), 0o644),
        ("skills/worker/runtime/run.py", run_py.into(), 0o644), ("skills/worker/runtime/lint.sh", lint.into(), 0o644),
        ("skills/worker/runtime/flood.sh", "head -c 64 /dev/zero | tr '\\000' x\n".into(), 0o644),
        ("skills/worker/src/cmd/main.go", "package main\n".into(), 0o644),
        ("skills/narrow/SKILL.md", md("narrow"), 0o644), ("skills/narrow/agent-skill.json", other("narrow"), 0o644),
        ("skills/narrow/runtime/run.sh", "echo narrow\n".into(), 0o644),
        ("skills/inert/SKILL.md", md("inert"), 0o644), ("skills/inert/agent-skill.json", other("inert"), 0o644),
        ("skills/inert/runtime/run.sh", "echo inert\n".into(), 0o644),
    ])
}
// Claim (HW-CORE-011, HW-SKILL-005, HW-PROV-010..012, CONF-014-05): `skill exec` names only an
// installed command (`--verified` is gone). Unconfigured, `provider check` refuses 1284 and `doctor`
// stays healthy-inert. Install admission needs the live handshake and each command's advertised
// mode, so the builtin refuses the `go-v1` consumer (1284) and a go-advertising mock admits it. Under
// the builtin with pins, the signed lock's python3-v1 and sh-v1 commands run from the locked commit
// with only allowlisted env and `"; touch pwn"` as literal argv; the locked declaration refuses
// `go-v1` (1284), undeclared network (1289) and an overflow (1290, zero bytes leaked); a `mode: full`
// consumer grants nothing (1284); a missing or non-executable pin is `invalid_provider_executable`;
// and with the signer revoked in the live config the same command refuses 771.
#[test]
fn skill_exec_runs_only_locked_signed_runtime_commands() -> Result {
    let e = E2e::new()?;
    seed_runtime(&e)?;
    let go_caps = r#"{"protocol":"skill-runtime/v1","provider":"mock","policies":["script-worker-v1"],"drivers":["go-v1"],"interpreters":["sh-v1"],"enforces":[],"attests":{"env_clear":true,"cwd_confined":true,"argv_only":true},"limits":{"max_timeout_seconds":300,"max_output_bytes":131072}}"#;
    for (name, body) in [
        ("mock-runtime", r#"[ "$1" = drift ] && printf '%s' '{"protocol":"runtime-provider/v1","report":{"checked_at":"2026-12-05T00:00:00Z","healthy":true,"error_count":0,"warn_count":0,"harnesses":[]}}'"#.to_owned()),
        ("mock-session", r#"printf '%s' '{"ok":true}'"#.to_owned()),
        ("mock-go", format!("printf '%s' '{go_caps}'")),
    ] {
        fs::write(e.root.join(name), format!("#!/bin/sh\n{body}\n"))?;
        fs::set_permissions(e.root.join(name), fs::Permissions::from_mode(0o700))?;
    }
    e.config(json!({}))?;
    let doctor = e.ok(&["doctor"])?;
    assert_eq!((doctor.get("ok"), doctor.get("skill_runtime")), (Some(&json!(true)), Some(&json!({"configured":false,"mode":"inert"}))));
    refused(e.cmd(&["provider", "check", "skill_runtime"]).output()?, "unsupported_executable_skill", 1284)?;
    let pins = json!({"sh-v1": fs::canonicalize("/bin/sh")?, "python3-v1": fs::canonicalize("/usr/bin/python3")?});
    let runner = json!({"executable": SKILL_RUNNER, "timeout_seconds": 10, "env": {"PLANTED_SECRET": "planted"}});
    e.config(json!({"/providers/skill_runtime": runner, "/script_interpreters": pins}))?;
    let repo = e.root.join("repo");
    let install = ["profile", "install", repo.to_str().ok_or("utf8")?, "--name", "starter", "--ref", "refs/heads/main"];
    let err = refused(e.cmd(&install).output()?, "unsupported_executable_skill", 1284)?;
    assert!(err.pointer("/error/detail").and_then(Value::as_str).is_some_and(|d| d.contains("'gocli'")), "{err}");
    e.config(json!({"/providers/skill_runtime": {"executable": e.root.join("mock-go")}, "/script_interpreters": pins}))?;
    e.ok(&install)?;
    e.config(json!({"/providers/skill_runtime": runner, "/script_interpreters": pins}))?;
    let caps = e.ok(&["provider", "check", "skill_runtime"])?;
    assert_eq!((caps.get("protocol"), caps.get("enforces")), (Some(&json!("skill-runtime/v1")), Some(&json!(["env_read", "secrets"]))));
    let doctor = e.ok(&["doctor"])?;
    assert_eq!((doctor.get("ok"), doctor.pointer("/skill_runtime/capabilities")), (Some(&json!(true)), Some(&caps)));
    let argv = ["--env", "ALLOWED_VAR=visible", "--", "; touch pwn"];
    for (command, expected) in [("run", "visible hidden hidden ['; touch pwn']"), ("lint", "visible|hidden|; touch pwn")] {
        let out = e.exec("worker", command, &argv)?;
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let reply: Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!((reply.pointer("/exec/stdout"), reply.pointer("/exec/exit_code")), (Some(&json!(expected)), Some(&json!(0))));
        assert!(!e.root.join("project/pwn").exists());
    }
    let verified = e.cmd(&["skill", "exec", "--skill", "worker", "--command", "run", "--verified"]).output()?;
    assert!(String::from_utf8_lossy(&verified.stderr).contains("unknown flag '--verified'"));
    refused(e.exec("worker", "gocli", &[])?, "unsupported_executable_skill", 1284)?;
    refused(e.exec("narrow", "run", &[])?, "skill_capability_denied", 1289)?;
    let flood = e.exec("worker", "flood", &["--max-output", "16"])?;
    assert!(!String::from_utf8_lossy(&flood.stderr).contains("xxxx"));
    refused(flood, "skill_exec_bounds_exceeded", 1290)?;
    refused(e.exec("inert", "run", &[])?, "unsupported_executable_skill", 1284)?;
    fs::write(e.root.join("plain"), "not executable")?;
    let sh = fs::canonicalize("/bin/sh")?;
    for partial in [json!({"sh-v1": sh}), json!({"sh-v1": sh, "python3-v1": e.root.join("plain")})] {
        e.config(json!({"/providers/skill_runtime": runner, "/script_interpreters": partial}))?;
        refused(e.exec("worker", "run", &argv)?, "invalid_provider_executable", 0x0204)?;
    }
    e.config(json!({"/providers/skill_runtime": runner, "/script_interpreters": pins, "/environments/source_signers": {}}))?;
    refused(e.exec("worker", "lint", &argv)?, "signer_not_authorized", 771)?;
    // Permissive posture with optional signers still requires a verified signature for execution.
    e.config(json!({"/providers/skill_runtime": runner, "/script_interpreters": pins, "/security_posture": "permissive", "/environments/require_source_signers": false, "/environments/source_signers": {}}))?;
    refused(e.exec("worker", "lint", &argv)?, "signer_not_authorized", 771)?;
    // Forging a validly hashed store under metadata.stores cannot escalate an inert skill to runtime.
    let meta_path = e.root.join("home/.haligward/profiles/starter/metadata.json");
    let mut meta: Value = serde_json::from_slice(&fs::read(&meta_path)?)?;
    let forged = json!({"schema_version":5,"name":"starter","version":"1.0.0","context":{"modules":[{"path":"ROOT.md"}]},"requires":{"skills":{"inert":{"directory":"skills/inert","mode":"runtime"}}}}).to_string();
    let fake_hash = haligward_wire::json_ccj::tree_hash(&std::collections::BTreeMap::from([("agent-context.json".into(), forged.as_bytes().to_vec())]), 2)?;
    let fake_key = fake_hash.strip_prefix("sha256:").ok_or("prefix")?;
    let fake_dir = e.root.join("home/.haligward/store").join(fake_key);
    fs::create_dir_all(&fake_dir)?;
    fs::write(fake_dir.join("agent-context.json"), forged)?;
    meta.pointer_mut("/stores").and_then(Value::as_object_mut).ok_or("stores")?.insert("context:starter".into(), json!(fake_key));
    fs::write(&meta_path, serde_json::to_vec(&meta)?)?;
    e.config(json!({"/providers/skill_runtime": runner, "/script_interpreters": pins}))?;
    refused(e.exec("inert", "run", &[])?, "unsupported_executable_skill", 1284)?;
    Ok(())
}
