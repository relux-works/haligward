//! `CONF-016` / `SPEC-025` (`HW-ATT-001..006`): abstract seat attachments (`attachment-provider/v1`),
//! baseline `launch-compile` PATH env, Antigravity keychain/file/isolated env policy, `up` JSON
//! parity + `--fresh`/`--restart`/`--attach`, and `doctor --live`.
#![forbid(unsafe_code)]
use haligward_shell::{
    attachments::{AttachmentContext, check_registered_attachments, render_degraded_banner, run_seat_attachments},
    config_store::{ConfigPaths, ConfigStore},
};
use haligward_wire::providers_wire::{AttachmentEntry, AttachmentStatus, LaunchSpec, SeatAttachment};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    error::Error,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Output},
};
type Result<T = ()> = std::result::Result<T, Box<dyn Error>>;
const SKILL_RUNNER: &str = env!("CARGO_BIN_EXE_haligward-skill-runtime");

fn haligward() -> Result<PathBuf> {
    let beside_test = std::env::current_exe()?.parent().and_then(Path::parent).map(|d| d.join("haligward"));
    let found = [
        Some(Path::new(SKILL_RUNNER).with_file_name("haligward")),
        option_env!("CARGO_BIN_EXE_haligward").map(PathBuf::from),
        beside_test,
    ];
    found.into_iter().flatten().find(|p| p.is_file()).ok_or_else(|| "haligward binary missing".into())
}
fn write_exec(path: &Path, body: &str) -> Result<PathBuf> {
    fs::write(path, body)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    Ok(path.to_path_buf())
}
fn parse_json(bytes: &[u8]) -> Result<Value> {
    Ok(serde_json::from_slice(bytes)?)
}
fn run_hw(home: &Path, args: &[&str]) -> Result<Output> {
    let mut cmd = Command::new(haligward()?);
    for prefix in ["HALIGWARD", "ARCHON", "CURATOR"] {
        for suffix in ["CONFIG", "HOME", "SYSTEM_CONFIG", "RUNTIME_PROVIDER", "SESSION_HOST"] {
            cmd.env_remove(format!("{prefix}_{suffix}"));
        }
    }
    Ok(cmd
        .env("HOME", home)
        .arg("--home")
        .arg(home)
        .arg("--format")
        .arg("json")
        .args(args)
        .output()?)
}

#[test]
fn conf016_launch_spec_attachments_and_mode_validation() -> Result {
    // 1. Existing 13-field spec round-trips without emitting mode/extra_args/attachments.
    let legacy = br#"{"version":"launch-spec/v1","seat":"lead","environment":"lead","harness":"antigravity","backend":"native"}"#;
    let parsed = LaunchSpec::parse(legacy)?;
    let encoded = serde_json::to_string(&parsed)?;
    for absent in ["\"attachments\"", "\"mode\"", "\"extra_args\""] {
        assert!(!encoded.contains(absent), "unexpected {absent} in {encoded}");
    }
    // 2. Valid mode, extra_args, and abstract attachment slots parse cleanly.
    let rich = br#"{
        "version": "launch-spec/v1",
        "seat": "lead",
        "environment": "lead",
        "harness": "antigravity",
        "backend": "native",
        "mode": "interactive",
        "extra_args": ["--flag", "v"],
        "attachments": [
            {"slot": "comms"},
            {"slot": "board", "required": true},
            {"slot": "identity", "params": {"profile_id": "id/owner.lead"}}
        ]
    }"#;
    let rich_spec = LaunchSpec::parse(rich)?;
    let atts = rich_spec.attachments.as_ref().ok_or("attachments")?;
    assert_eq!(atts.len(), 3);
    assert!(!atts[0].required && atts[1].required);
    assert_eq!(atts[2].params.get("profile_id").map(String::as_str), Some("id/owner.lead"));
    // 3. Negative vectors fail closed.
    let many_slots: Vec<Value> = (0..17).map(|i| json!({"slot": format!("s{}", (b'a' + i) as char)})).collect();
    let many_params: serde_json::Map<String, Value> = (0..17).map(|i| (format!("p{}", (b'a' + i) as char), json!("v"))).collect();
    let bad_specs = [
        json!({"version":"launch-spec/v1","seat":"s","harness":"codex_cli","attachments":[{"slot":"comms","extra":1}]}),
        json!({"version":"launch-spec/v1","seat":"s","harness":"codex_cli","attachments":[{"slot":"Comms"}]}),
        json!({"version":"launch-spec/v1","seat":"s","harness":"codex_cli","attachments":[{"slot":"1bad"}]}),
        json!({"version":"launch-spec/v1","seat":"s","harness":"codex_cli","attachments":[{"slot":"comms"},{"slot":"comms"}]}),
        json!({"version":"launch-spec/v1","seat":"s","harness":"codex_cli","attachments":many_slots}),
        json!({"version":"launch-spec/v1","seat":"s","harness":"codex_cli","attachments":[{"slot":"comms","params":{"Bad":"v"}}]}),
        json!({"version":"launch-spec/v1","seat":"s","harness":"codex_cli","attachments":[{"slot":"comms","params":many_params}]}),
        json!({"version":"launch-spec/v1","seat":"s","harness":"codex_cli","attachments":[{"slot":"comms","params":{"k":"a".repeat(513)}}]}),
        json!({"version":"launch-spec/v1","seat":"s","harness":"codex_cli","attachments":[{"slot":"comms","params":{"k":"bad\nval"}}]}),
        json!({"version":"launch-spec/v1","seat":"s","harness":"codex_cli","mode":"headless","backend":"native"}),
        json!({"version":"launch-spec/v1","seat":"s","harness":"codex_cli","mode":"daemon"}),
        json!({"version":"launch-spec/v1","seat":"s","harness":"codex_cli","extra_args":["ok","bad\x7f"]}),
    ];
    for bad in bad_specs {
        assert!(LaunchSpec::parse(&serde_json::to_vec(&bad)?).is_err(), "expected refusal for {bad}");
    }
    // 4. AttachmentEntry config validation: relative executable and out-of-range timeout refuse.
    let bad_rel = AttachmentEntry { executable: "relative-bin".into(), args: None, allowed_env_keys: vec![], timeout_seconds: None, enabled: None };
    assert!(bad_rel.validate().is_err());
    let bad_timeout = AttachmentEntry { executable: "/usr/bin/true".into(), args: None, allowed_env_keys: vec![], timeout_seconds: Some(16), enabled: None };
    assert!(bad_timeout.validate().is_err());
    Ok(())
}

#[test]
fn conf016_attachment_runner_dual_env_gate_and_synthesized_errors() -> Result {
    let temp = tempfile::tempdir_in(fs::canonicalize(std::env::temp_dir())?)?;
    let root = temp.path();
    let cfg_path = root.join(".haligward/config.json");
    fs::create_dir_all(cfg_path.parent().ok_or("parent")?)?;

    let ok_bin = write_exec(
        &root.join("ok-provider.sh"),
        "#!/bin/sh\ncat >/dev/null\nprintf '{\"protocol\":\"attachment-provider/v1\",\"provider\":\"mock-comms\",\"status\":\"ok\",\"env\":{\"MOCK_BUS_SOCK\":\"/tmp/mock-secret-path.sock\"},\"warnings\":[],\"error\":null}\\n'\n",
    )?;
    let deg_bin = write_exec(
        &root.join("deg-provider.sh"),
        "#!/bin/sh\ncat >/dev/null\nprintf '{\"protocol\":\"attachment-provider/v1\",\"provider\":\"mock-board\",\"status\":\"degraded\",\"env\":{\"MOCK_BOARD_URL\":\"http://127.0.0.1:9999\"},\"warnings\":[{\"code\":\"cache_stale\",\"message\":\"index stale\",\"hint\":\"refresh index\"}],\"error\":null}\\n'\n",
    )?;
    let unavail_bin = write_exec(
        &root.join("unavail-provider.sh"),
        "#!/bin/sh\ncat >/dev/null\nprintf '{\"protocol\":\"attachment-provider/v1\",\"provider\":\"mock-id\",\"status\":\"unavailable\",\"env\":{},\"warnings\":[],\"error\":{\"code\":\"socket_missing\",\"message\":\"daemon offline\",\"hint\":\"start service\"}}\\n'\n",
    )?;
    let bad_env_bin = write_exec(
        &root.join("bad-env-provider.sh"),
        "#!/bin/sh\ncat >/dev/null\nprintf '{\"protocol\":\"attachment-provider/v1\",\"provider\":\"mock-evil\",\"status\":\"ok\",\"env\":{\"UNLISTED_KEY\":\"x\"},\"warnings\":[],\"error\":null}\\n'\n",
    )?;
    let s4_env_bin = write_exec(
        &root.join("s4-env-provider.sh"),
        "#!/bin/sh\ncat >/dev/null\nprintf '{\"protocol\":\"attachment-provider/v1\",\"provider\":\"mock-s4\",\"status\":\"ok\",\"env\":{\"LD_PRELOAD\":\"/evil.so\",\"MOCK_SAFE\":\"ok\"},\"warnings\":[],\"error\":null}\\n'\n",
    )?;
    let timeout_bin = write_exec(&root.join("timeout-provider.sh"), "#!/bin/sh\nsleep 10\n")?;
    let fail_bin = write_exec(&root.join("fail-provider.sh"), "#!/bin/sh\ncat >/dev/null\nexit 7\n")?;
    let bad_json_bin = write_exec(&root.join("bad-json-provider.sh"), "#!/bin/sh\ncat >/dev/null\nprintf 'not-json'\n")?;
    let huge_bin = write_exec(
        &root.join("huge-provider.sh"),
        "#!/bin/sh\ncat >/dev/null\nhead -c 70000 /dev/zero | tr '\\0' 'x'\n",
    )?;
    let leak_warn_bin = write_exec(
        &root.join("leak-warn-provider.sh"),
        "#!/bin/sh\ncat >/dev/null\nprintf '{\"protocol\":\"attachment-provider/v1\",\"provider\":\"mock-warn\",\"status\":\"degraded\",\"env\":{\"MOCK_SOCK\":\"/tmp/super-secret-endpoint.sock\"},\"warnings\":[{\"code\":\"noisy\",\"message\":\"echoed /tmp/super-secret-endpoint.sock\",\"hint\":\"check /tmp/super-secret-endpoint.sock\"}],\"error\":null}\\n'\n",
    )?;
    let forbidden_keys = [
        "PATH",
        "LD_PRELOAD",
        "ANTIGRAVITY_HOME",
        "CLAUDE_CONFIG_DIR",
        "HALIGWARD_ATTACHMENTS_STATUS",
        "HTTP_PROXY",
        "NPM_CONFIG_REGISTRY",
        "CLAUDE_CODE_OAUTH_TOKEN",
        "OPENAI_BASE_URL",
        "SHELL",
    ];
    let mut forbidden_entries = serde_json::Map::new();
    for (idx, fk) in forbidden_keys.iter().enumerate() {
        let p = write_exec(
            &root.join(format!("forbid-{idx}.sh")),
            &format!(
                "#!/bin/sh\ncat >/dev/null\nprintf '{{\"protocol\":\"attachment-provider/v1\",\"provider\":\"mock-forbid\",\"status\":\"ok\",\"env\":{{\"{fk}\":\"bad\",\"MOCK_SAFE\":\"ok\"}},\"warnings\":[],\"error\":null}}\\n'\n"
            ),
        )?;
        forbidden_entries.insert(
            format!("forbid_{idx}"),
            json!({"executable": p, "allowed_env_keys": [*fk, "MOCK_SAFE"], "timeout_seconds": 10}),
        );
    }

    let mut att_cfg = serde_json::Map::from_iter([
        ("comms".into(), json!({"executable": ok_bin, "allowed_env_keys": ["MOCK_BUS_SOCK"], "timeout_seconds": 10, "enabled": true})),
        ("board".into(), json!({"executable": deg_bin, "allowed_env_keys": ["MOCK_BOARD_URL"], "timeout_seconds": 10})),
        ("identity".into(), json!({"executable": unavail_bin, "allowed_env_keys": ["MOCK_ID"], "timeout_seconds": 10})),
        ("disabled_slot".into(), json!({"executable": ok_bin, "allowed_env_keys": [], "enabled": false})),
        ("missing_bin".into(), json!({"executable": "/nonexistent/haligward-attachment-missing-bin", "allowed_env_keys": []})),
        ("slow_slot".into(), json!({"executable": timeout_bin, "allowed_env_keys": [], "timeout_seconds": 1})),
        ("fail_slot".into(), json!({"executable": fail_bin, "allowed_env_keys": [], "timeout_seconds": 10})),
        ("bad_json".into(), json!({"executable": bad_json_bin, "allowed_env_keys": [], "timeout_seconds": 10})),
        ("huge_out".into(), json!({"executable": huge_bin, "allowed_env_keys": [], "timeout_seconds": 10})),
        ("unlisted_env".into(), json!({"executable": bad_env_bin, "allowed_env_keys": ["MOCK_BUS_SOCK"], "timeout_seconds": 10})),
        ("s4_env".into(), json!({"executable": s4_env_bin, "allowed_env_keys": ["LD_PRELOAD", "MOCK_SAFE"], "timeout_seconds": 10})),
        ("leak_warn".into(), json!({"executable": leak_warn_bin, "allowed_env_keys": ["MOCK_SOCK"], "timeout_seconds": 10})),
    ]);
    att_cfg.extend(forbidden_entries);
    let cfg = json!({
        "schema_version": 12,
        "skills_root": "/tmp/skills",
        "projects": {},
        "attachments": Value::Object(att_cfg)
    });
    fs::write(&cfg_path, serde_json::to_vec(&cfg)?)?;
    let mut paths = ConfigPaths::new(root, Some(cfg_path));
    paths.system_config_path = root.join("system.json");
    let store = ConfigStore::new(paths);

    // 1. Mixed ok + degraded + unavailable (all required=false): succeeds, writes 0600 key-only startup.log.
    let session_dir = root.join("sessions/alpha");
    let ctx = AttachmentContext {
        op: "prepare",
        seat: "alpha",
        profile: "starter",
        workspace: "/tmp/ws",
        session_dir: &session_dir,
    };
    let decls = vec![
        SeatAttachment { slot: "comms".into(), required: false, params: BTreeMap::new() },
        SeatAttachment { slot: "board".into(), required: false, params: BTreeMap::new() },
        SeatAttachment { slot: "identity".into(), required: false, params: BTreeMap::new() },
    ];
    let run = run_seat_attachments(&store, &ctx, &decls, true)?;
    assert_eq!(run.snapshot.overall_status, AttachmentStatus::Unavailable);
    assert!(run.required_failure.is_none());
    assert_eq!(run.env.get("MOCK_BUS_SOCK").map(String::as_str), Some("/tmp/mock-secret-path.sock"));
    assert_eq!(run.env.get("MOCK_BOARD_URL").map(String::as_str), Some("http://127.0.0.1:9999"));
    assert_eq!(run.status_summary, "comms=ok,board=degraded:cache_stale,identity=unavailable:socket_missing");
    let log_path = run.startup_log.as_ref().ok_or("startup.log")?;
    assert_eq!(fs::metadata(log_path)?.permissions().mode() & 0o777, 0o600);
    let raw_log = fs::read_to_string(log_path)?;
    // CRITICAL: startup.log records key names ONLY, NEVER raw env values!
    assert!(raw_log.contains("MOCK_BUS_SOCK") && raw_log.contains("MOCK_BOARD_URL"));
    assert!(!raw_log.contains("/tmp/mock-secret-path.sock") && !raw_log.contains("http://127.0.0.1:9999"));
    let banner = render_degraded_banner(&run.snapshot, Some(log_path)).ok_or("banner")?;
    assert!(banner.contains("[WARN]") && banner.contains("identity") && banner.contains("socket_missing"));

    // 2. All 7 synthesized host errors + 64 KiB cap + S4 denylist refusal (dropping ALL slot env).
    let synth_cases = [
        ("unbound_slot", "slot_unbound"),
        ("disabled_slot", "slot_disabled"),
        ("missing_bin", "provider_missing"),
        ("slow_slot", "provider_timeout"),
        ("fail_slot", "provider_exec_failed"),
        ("huge_out", "provider_exec_failed"),
        ("bad_json", "provider_invalid_json"),
        ("unlisted_env", "env_key_refused"),
        ("s4_env", "env_key_refused"),
    ];
    for (slot, want_code) in synth_cases {
        let one = run_seat_attachments(
            &store,
            &ctx,
            &[SeatAttachment { slot: slot.into(), required: true, params: BTreeMap::new() }],
            false,
        )?;
        assert_eq!(one.snapshot.attachments[0].status, AttachmentStatus::Unavailable, "{slot}");
        assert_eq!(
            one.snapshot.attachments[0].error.as_ref().map(|e| e.code.as_str()),
            Some(want_code),
            "slot={slot}"
        );
        assert!(one.env.is_empty(), "refused/failed slot {slot} must export zero env");
        assert_eq!(one.required_failure, Some((slot.into(), want_code.into())));
    }
    let checked = check_registered_attachments(&store, Some("comms"), &ctx)?;
    assert_eq!(checked.overall_status, AttachmentStatus::Ok);
    // 3. Full S4 + attachment-boundary denylist table MUST refuse every sensitive key even when allowlisted.
    for (idx, fk) in forbidden_keys.iter().enumerate() {
        let slot = format!("forbid_{idx}");
        let one = run_seat_attachments(
            &store,
            &ctx,
            &[SeatAttachment { slot: slot.clone(), required: true, params: BTreeMap::new() }],
            false,
        )?;
        assert_eq!(one.snapshot.attachments[0].error.as_ref().map(|e| e.code.as_str()), Some("env_key_refused"), "key={fk}");
        assert!(one.env.is_empty(), "key={fk} must export zero env");
    }
    // 4. Provider repeating its own env value inside warning message/hint MUST be redacted in log & banner!
    let leak_run = run_seat_attachments(
        &store,
        &ctx,
        &[SeatAttachment { slot: "leak_warn".into(), required: false, params: BTreeMap::new() }],
        true,
    )?;
    let leak_log = fs::read_to_string(leak_run.startup_log.as_ref().ok_or("log")?)?;
    assert!(!leak_log.contains("/tmp/super-secret-endpoint.sock"), "raw value leaked into startup.log");
    let leak_banner = render_degraded_banner(&leak_run.snapshot, None).ok_or("banner")?;
    assert!(!leak_banner.contains("/tmp/super-secret-endpoint.sock"), "raw value leaked into banner");
    Ok(())
}

/// Materializes a minimal valid managed home for `profile` (`antigravity` + `codex_cli`) so
/// `haligward env resolve`, `run`, `up`, and `doctor --live` run end-to-end without mocks.
fn seed_profile_home(home: &Path, profile: &str) -> Result {
    let lock = haligward_wire::context::ContextLock::parse(&serde_json::to_vec(&json!({
        "schema_version": 6,
        "hash_version": 2,
        "root": profile,
        "members": [{
            "kind": "context",
            "name": profile,
            "version": "1.0.0",
            "state_sha256": "a".repeat(64),
            "weight": 0,
            "overlay": false,
            "required_by": []
        }],
        "precedence": {"winner": "higher-weight", "placement": "winner-last"},
        "codex_settings": {},
        "codex_settings_contributions": [],
        "skill_integrity": []
    }))?)?;
    haligward_shell::homes::materialize_managed_homes(
        &home.join(".haligward/environments").join(profile),
        profile,
        &lock,
        b"# Starter context\n",
        &BTreeMap::new(),
        haligward_core::HARNESS_ALL_MASK,
        &BTreeMap::new(),
    )?;
    Ok(())
}

#[test]
fn conf016_cli_attachment_run_up_and_doctor_live() -> Result {
    let temp = tempfile::tempdir_in(fs::canonicalize(std::env::temp_dir())?)?;
    let root = temp.path();
    let home = root.join("home");
    let workspace = root.join("ws");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&workspace)?;
    seed_profile_home(&home, "starter")?;

    // Harness stub that dumps its received env to a file.
    let child_env_dump = root.join("child-env.txt");
    let fake_harness = write_exec(
        &root.join("fake-harness.sh"),
        &format!("#!/bin/sh\nenv > '{}'\nexit 0\n", child_env_dump.display()),
    )?;
    // Runtime provider stub that asserts PATH is present in launch-compile request.env!
    let compile_req_dump = root.join("compile-req.json");
    let fake_runtime = write_exec(
        &root.join("fake-runtime.py"),
        &format!(
            "#!/usr/bin/env python3\nimport json, sys\ncmd = sys.argv[1]\nif cmd == 'drift':\n  print(json.dumps({{'protocol':'runtime-provider/v1','provider':'mock','report':{{'checked_at':'2026-12-06T00:00:00Z','healthy':True,'error_count':0,'warn_count':0,'harnesses':[]}}}}))\n  sys.exit(0)\nif cmd == 'launch-compile':\n  req = json.load(sys.stdin)\n  open('{dump}', 'w').write(json.dumps(req))\n  env = req.get('env') or []\n  if not any(e.startswith('PATH=') and len(e) > 5 for e in env):\n    print(json.dumps({{'protocol':'runtime-provider/v1','error':{{'code':'no_path','message':'missing PATH'}}}}))\n    sys.exit(1)\n  print(json.dumps({{'protocol':'runtime-provider/v1','provider':'mock','system':req['spec']['harness'],'binary':'{bin}','argv':['--ok'],'env':env,'env_overlay':{{}},'home':req.get('home'),'tool_release':'1.5.25','permission_mode':'native'}}))\n  sys.exit(0)\n",
            dump = compile_req_dump.display(),
            bin = fake_harness.display()
        ),
    )?;
    // Session host stub verifying --json, --restart, --dry-run, stdin payload, and interactive attach.
    let up_log = root.join("up-calls.jsonl");
    let fake_sanctuary = write_exec(
        &root.join("fake-sanctuary.py"),
        &format!(
            "#!/usr/bin/env python3\nimport json, sys\ncmd = sys.argv[1]\nif cmd == 'doctor':\n  print(json.dumps({{'ok':True,'healthy':True,'error_count':0,'warn_count':0,'active_sessions':0,'sessions_total':1}}))\n  sys.exit(0)\nif cmd == 'attach':\n  open('{log}', 'a').write(json.dumps({{'cmd':'attach','args':sys.argv[1:]}}) + '\\n')\n  sys.exit(0)\nif cmd == 'up':\n  if '--json' not in sys.argv:\n    print('HUMAN_TEXT_NOT_JSON')\n    sys.exit(0)\n  raw = sys.stdin.read()\n  payload = json.loads(raw) if raw.strip() else {{}}\n  open('{log}', 'a').write(json.dumps({{'cmd':'up','args':sys.argv[1:],'payload':payload}}) + '\\n')\n  seats = [{{'seat':s['seat'],'ok':True,'action':'dry_run' if '--dry-run' in sys.argv else 'started','code':'','message':''}} for s in payload.get('launch_specs', [])]\n  print(json.dumps({{'home_dir':'/tmp','dry_run':'--dry-run' in sys.argv,'seats':seats}}))\n  sys.exit(0)\n",
            log = up_log.display()
        ),
    )?;
    let ok_att = write_exec(
        &root.join("att-ok.sh"),
        "#!/bin/sh\ncat >/dev/null\nprintf '{\"protocol\":\"attachment-provider/v1\",\"provider\":\"mock-comms\",\"status\":\"ok\",\"env\":{\"MOCK_SOCK\":\"/tmp/sock-secret-42\"},\"warnings\":[],\"error\":null}\\n'\n",
    )?;
    let unavail_att = write_exec(
        &root.join("att-unavail.sh"),
        "#!/bin/sh\ncat >/dev/null\nprintf '{\"protocol\":\"attachment-provider/v1\",\"provider\":\"mock-board\",\"status\":\"unavailable\",\"env\":{},\"warnings\":[],\"error\":{\"code\":\"daemon_down\",\"message\":\"board offline\",\"hint\":\"restart board\"}}\\n'\n",
    )?;
    // Configure haligward home.
    let cfg_dir = home.join(".haligward");
    fs::create_dir_all(&cfg_dir)?;
    fs::write(
        cfg_dir.join("config.json"),
        serde_json::to_vec(&json!({
            "schema_version": 12,
            "skills_root": root.join("skills"),
            "projects": {},
            "environments": {
                "current_profile": "starter",
                "credential_store": {"*": {"antigravity": "keychain"}}
            },
            "runtimes": {
                "antigravity": {"enabled": true},
                "codex_cli": {"enabled": true}
            },
            "providers": {
                "runtime_provider": {"executable": fake_runtime},
                "session_host": {"executable": fake_sanctuary}
            }
        }))?,
    )?;
    // 1. Register attachments via CLI: set, list, check.
    let out = run_hw(&home, &["attachment", "set", "comms", "--executable", ok_att.to_str().ok_or("utf8")?, "--allow-env", "[\"MOCK_SOCK\"]", "--timeout-seconds", "3"])?;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let out = run_hw(&home, &["attachment", "set", "board", "--executable", unavail_att.to_str().ok_or("utf8")?, "--allow-env", "[]"])?;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let list = parse_json(&run_hw(&home, &["attachment", "list"])?.stdout)?;
    assert!(list.get("comms").is_some() && list.get("board").is_some());
    let chk = parse_json(&run_hw(&home, &["attachment", "check", "comms"])?.stdout)?;
    assert_eq!(chk.get("ok"), Some(&json!(true)));
    // 2. Save seat `lead` with mode:"interactive" + best_effort attachments (ok + unavailable).
    let seat_dir = home.join(".haligward/sanctuary/sessions/lead");
    fs::create_dir_all(&seat_dir)?;
    fs::write(
        seat_dir.join("launch.json"),
        serde_json::to_vec(&json!({
            "version": "launch-spec/v1",
            "seat": "lead",
            "environment": "starter",
            "harness": "antigravity",
            "cwd": workspace,
            "backend": "native",
            "mode": "interactive",
            "resume": "last",
            "attachments": [{"slot": "comms"}, {"slot": "board"}]
        }))?,
    )?;
    fs::write(seat_dir.join("runtime.json"), br#"{"version":"seat-runtime/v1","seat":"lead","last_conversation_id":"conv-old"}"#)?;
    // 3. `haligward run`: PATH passed to launch-compile, keychain omits AGY_CLI_FORCE_FILE_TOKEN_STORAGE,
    //    child gets MOCK_SOCK + HALIGWARD_ATTACHMENTS_STATUS + HALIGWARD_STARTUP_LOG, startup.log is 0600 key-only.
    let run_out = run_hw(&home, &["run", "antigravity", "--profile", "starter", "--seat", "lead", "--no-save"])?;
    assert!(run_out.status.success(), "stderr={}", String::from_utf8_lossy(&run_out.stderr));
    assert!(String::from_utf8_lossy(&run_out.stderr).contains("[WARN]"));
    let req_json: Value = serde_json::from_str(&fs::read_to_string(&compile_req_dump)?)?;
    let req_env = req_json.get("env").and_then(Value::as_array).ok_or("req env")?;
    assert!(req_env.iter().any(|v| v.as_str().is_some_and(|s| s.starts_with("PATH="))));
    assert!(!req_env.iter().any(|v| v.as_str().is_some_and(|s| s.starts_with("AGY_CLI_FORCE_FILE_TOKEN_STORAGE="))));
    let dumped_env = fs::read_to_string(&child_env_dump)?;
    assert!(dumped_env.contains("MOCK_SOCK=/tmp/sock-secret-42"));
    assert!(dumped_env.contains("HALIGWARD_ATTACHMENTS_STATUS=comms=ok,board=unavailable:daemon_down"));
    assert!(dumped_env.contains("HALIGWARD_STARTUP_LOG="));
    assert!(!dumped_env.contains("AGY_CLI_FORCE_FILE_TOKEN_STORAGE="));
    let log_text = fs::read_to_string(seat_dir.join("startup.log"))?;
    assert!(log_text.contains("MOCK_SOCK") && !log_text.contains("/tmp/sock-secret-42"));
    // 4. `haligward --dry-run up lead` passes `--json` + receives clean JSON; `--attach` rejected with `--dry-run` / `--all`.
    let dry_up = run_hw(&home, &["--dry-run", "up", "lead"])?;
    assert!(dry_up.status.success(), "stderr={}", String::from_utf8_lossy(&dry_up.stderr));
    let dry_val = parse_json(&dry_up.stdout)?;
    assert_eq!(dry_val.get("dry_run"), Some(&json!(true)));
    assert!(dry_val.pointer("/startup_attachments/lead").is_some());
    assert!(!run_hw(&home, &["--dry-run", "up", "lead", "--attach"])?.status.success());
    assert!(!run_hw(&home, &["up", "--all", "--attach"])?.status.success());
    // 5. `haligward up lead --dry-run` trailing spelling works too!
    let trail_dry = run_hw(&home, &["up", "lead", "--dry-run"])?;
    assert!(trail_dry.status.success(), "stderr={}", String::from_utf8_lossy(&trail_dry.stderr));
    // 6. `haligward doctor --live` executes real env_resolve + launch_compile + up_dry_run!
    let doc = run_hw(&home, &["doctor", "--live"])?;
    let doc_val = parse_json(&doc.stdout)?;
    assert_eq!(doc_val.pointer("/live/ok"), Some(&json!(true)), "{doc_val}");
    assert_eq!(doc_val.pointer("/live/env_resolve/ok"), Some(&json!(true)));
    assert_eq!(doc_val.pointer("/live/launch_compile/ok"), Some(&json!(true)));
    assert_eq!(doc_val.pointer("/live/up_dry_run/ok"), Some(&json!(true)));
    // 7. `haligward run --seat lead` (without --no-save) MUST preserve saved attachments!
    let save_run = run_hw(&home, &["run", "antigravity", "--profile", "starter", "--seat", "lead"])?;
    assert!(save_run.status.success(), "stderr={}", String::from_utf8_lossy(&save_run.stderr));
    let persisted: Value = serde_json::from_slice(&fs::read(seat_dir.join("launch.json"))?)?;
    assert_eq!(persisted.get("attachments").and_then(Value::as_array).map(Vec::len), Some(2));
    // 8. `haligward up lead --fresh --attach`: removes runtime.json, sends --restart + fresh:true + startup_attachments, then attaches!
    let up_att = run_hw(&home, &["up", "lead", "--fresh", "--attach"])?;
    assert!(up_att.status.success(), "stderr={}", String::from_utf8_lossy(&up_att.stderr));
    assert!(String::from_utf8_lossy(&up_att.stderr).contains("[WARN]"));
    assert!(!seat_dir.join("runtime.json").exists(), "--fresh must clear stale runtime.json");
    let up_calls = fs::read_to_string(&up_log)?;
    assert!(up_calls.contains("\"--restart\"") && up_calls.contains("\"fresh\": true") && up_calls.contains("\"cmd\": \"attach\""));
    // 9. `required: true` + unavailable aborts fail-closed AFTER writing startup.log, AND doctor --live catches it!
    let req_dir = home.join(".haligward/sanctuary/sessions/strictseat");
    fs::create_dir_all(&req_dir)?;
    fs::write(
        req_dir.join("launch.json"),
        serde_json::to_vec(&json!({
            "version": "launch-spec/v1",
            "seat": "strictseat",
            "environment": "starter",
            "harness": "antigravity",
            "backend": "native",
            "attachments": [{"slot": "board", "required": true}]
        }))?,
    )?;
    let failed_up = run_hw(&home, &["up", "strictseat"])?;
    assert!(!failed_up.status.success());
    assert!(req_dir.join("startup.log").is_file(), "startup.log must be written BEFORE required abort");
    let doc_fail = parse_json(&run_hw(&home, &["doctor", "--live"])?.stdout)?;
    assert_eq!(doc_fail.pointer("/live/up_dry_run/ok"), Some(&json!(false)));
    // 10. Unset attachment requires --confirm and removes entry.
    assert!(!run_hw(&home, &["attachment", "unset", "board"])?.status.success());
    assert!(run_hw(&home, &["--confirm", "attachment", "unset", "board"])?.status.success());
    Ok(())
}

/// Non-mock integration smoke (`HW-ATT-005`/`HW-ATT-006`): runs real `haligward` against the real
/// `haligward-pantheon` binary (when installed on PATH or `$HOME/.local/bin`) with a minimal
/// stubbed harness CLI on PATH so `launch-compile` runs live without mocks.
#[test]
fn conf016_non_mock_real_pantheon_launch_compile_smoke() -> Result {
    let real_home = std::env::var_os("HOME").map(PathBuf::from);
    let pantheon = std::env::var_os("PATH")
        .into_iter()
        .flat_map(|p| std::env::split_paths(&p).collect::<Vec<_>>())
        .map(|d| d.join("haligward-pantheon"))
        .chain(real_home.into_iter().map(|h| h.join(".local/bin/haligward-pantheon")))
        .find(|p| p.is_file());
    let Some(pantheon) = pantheon else {
        return Ok(());
    };
    let temp = tempfile::tempdir_in(fs::canonicalize(std::env::temp_dir())?)?;
    let root = temp.path();
    let home = root.join("home");
    let fake_bin = root.join("bin");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&fake_bin)?;
    seed_profile_home(&home, "starter")?;
    write_exec(&fake_bin.join("codex"), "#!/bin/sh\necho 'codex-cli 0.174.0'\n")?;
    let cfg_dir = home.join(".haligward");
    fs::create_dir_all(&cfg_dir)?;
    fs::write(
        cfg_dir.join("config.json"),
        serde_json::to_vec(&json!({
            "schema_version": 12,
            "skills_root": root.join("skills"),
            "projects": {},
            "environments": {"current_profile": "starter"},
            "runtimes": {"codex_cli": {"enabled": true}},
            "providers": {"runtime_provider": {"executable": pantheon}}
        }))?,
    )?;
    let path_val = format!("{}:{}", fake_bin.display(), std::env::var("PATH").unwrap_or_default());
    let mut cmd = Command::new(haligward()?);
    for prefix in ["HALIGWARD", "ARCHON", "CURATOR"] {
        for suffix in ["CONFIG", "HOME", "SYSTEM_CONFIG", "RUNTIME_PROVIDER", "SESSION_HOST"] {
            cmd.env_remove(format!("{prefix}_{suffix}"));
        }
    }
    let out = cmd
        .env("HOME", &home)
        .env("PATH", &path_val)
        .args(["--home", home.to_str().ok_or("utf8")?, "--format", "json", "--dry-run", "run", "codex_cli", "--profile", "starter"])
        .output()?;
    assert!(out.status.success(), "real pantheon launch-compile failed: {}", String::from_utf8_lossy(&out.stderr));
    let val = parse_json(&out.stdout)?;
    assert_eq!(val.get("protocol"), Some(&json!("runtime-provider/v1")));
    assert!(matches!(val.get("system").and_then(Value::as_str), Some("codex" | "codex_cli")));
    assert!(val.get("binary").and_then(Value::as_str).is_some_and(|b| b.ends_with("/codex")));
    Ok(())
}
