//! `CONF-015` (`SPEC-024`): the `dir053-parity.json` vectors, the `d617` compose render vectors,
//! the built-in harness table, Security Audit S4, SemVer range resolution and the amended Gate 4
//! ceilings. Every checker that gates acceptance here has a control proving it can fail.
#![forbid(unsafe_code)]

use haligward_conformance::{
    Ctx, gate4, loc,
    outcome::Coded,
    replay_case, replay_suite,
    report::Report,
    vectors::{self, Case, Presence, Suite, Vector},
};
use haligward_core::{Harness, marker_schema_readable};
use haligward_shell::{
    gitops::{self, ResolvedGitRef},
    homes::harness_env_spec,
    mcp_native::{FORBIDDEN_MCP_ENV_NAMES, McpPolicy, validate_mcp_env_name},
    profiles::ProfileError,
};
use haligward_wire::{
    context::{LockMember, chapter_part, preferred_marker_version, validate_module_bytes},
    ident::{HarnessExt, SourceId},
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    process::Command,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const SUITE: &str = "dir053-parity.json";
const D617: &str = "d617-meta-keeper.json";
const CATALOG: [Harness; 4] = [
    Harness::Antigravity,
    Harness::ClaudeCode,
    Harness::CodexCli,
    Harness::KimiCode,
];

fn ctx() -> Ctx {
    let mut ctx = Ctx::discover();
    ctx.probe_exe = std::env::var_os("CARGO_BIN_EXE_haligward-conformance")
        .map(PathBuf::from)
        .filter(|p| p.is_file())
        .or_else(|| option_env!("CARGO_BIN_EXE_haligward-conformance").map(PathBuf::from));
    ctx
}

fn suite(file: &str) -> Result<Suite, Box<dyn std::error::Error>> {
    Ok(vectors::load_suite(&ctx().vectors_dir.join(file))?)
}

/// Fails with every non-passing line, not just the first one.
fn assert_green(report: &Report) -> TestResult {
    let bad: Vec<String> = report
        .render()
        .into_iter()
        .filter(|l| l.starts_with("VECTOR") && l.contains("status=FAIL"))
        .collect();
    if !bad.is_empty() {
        return Err(format!("{} failing vector(s):\n{}", bad.len(), bad.join("\n")).into());
    }
    if report.passed() == 0 {
        return Err("nothing was executed".into());
    }
    Ok(())
}

fn verdict(expect: &haligward_conformance::outcome::Expect) -> &str {
    expect.verdict.as_str()
}

// Proves: every vector of `dir053-parity.json` (HW-PARITY-002 compose bytes from the Go
// `contextmaterialize` oracle, HW-PARITY-004 config knobs and revocation grammar, HW-PARITY-007
// marker v1..v4/v7 reads and empty `commands: []`) passes against the Rust stack.
#[test]
fn conf015_dir053_parity_vectors_pass() -> TestResult {
    let ctx = ctx();
    let suite = suite(SUITE)?;
    let report = replay_suite(&suite, &ctx);
    assert_green(&report)?;
    assert_eq!(report.passed(), suite.vectors.len());
    Ok(())
}

/// Text of every `class: "system"` module across the packages of one compose vector.
fn system_module_texts(packages: &BTreeMap<String, vectors::ComposePackage>) -> Vec<String> {
    let mut out = Vec::new();
    for package in packages.values() {
        let modules = package
            .manifest
            .pointer("/context/modules")
            .and_then(Value::as_array);
        for module in modules.into_iter().flatten() {
            if module.get("class") == Some(&json!("system"))
                && let Some(text) = module
                    .get("path")
                    .and_then(Value::as_str)
                    .and_then(|p| package.files.get(p))
            {
                out.push(text.clone());
            }
        }
    }
    out
}

// Proves: the suite witnesses HW-PARITY-002/004/007 with every category the spec lists: admitted
// pinned compose bytes for all four catalog harnesses (no `class: "system"` text inside them, the
// root chapter part present, the claude_code-only member chaptered for claude_code alone), the
// drop/error/allow policies, refusals for CRLF / missing LF / double LF / empty module bytes,
// every unwired config knob both active (refused) and idle (admitted), revocations both ways,
// markers v1..v4 and v7 readable with v0/v5/v6/v8 refused, and `commands: []` admitted while a
// non-empty array is refused. Limit: coverage of categories, not of every input.
#[test]
fn conf015_suite_covers_every_category() -> TestResult {
    let suite = suite(SUITE)?;
    let rules = [
        "CONF-015",
        "HW-PARITY-002",
        "HW-PARITY-004",
        "HW-PARITY-007",
    ];
    assert_eq!(suite.requirements, rules);
    for rule in rules.iter().skip(1) {
        assert!(
            suite
                .vectors
                .iter()
                .any(|v| v.refs.iter().any(|r| r == rule)),
            "{rule} has no witness"
        );
    }

    let (mut rendered, mut policies, mut refused_bytes) = (BTreeSet::new(), BTreeSet::new(), 0);
    let mut byte_classes = BTreeSet::new();
    for v in &suite.vectors {
        let Case::ComposeRender {
            harness,
            transitive_system_modules,
            packages,
            expected_text,
            expect,
            ..
        } = &v.case
        else {
            continue;
        };
        policies.insert(transitive_system_modules.clone().unwrap_or_default());
        if verdict(expect) == "Refuse" {
            for text in packages.values().flat_map(|p| p.files.values()) {
                let class = if text.is_empty() {
                    "empty"
                } else if text.contains('\r') {
                    "crlf"
                } else if text.ends_with("\n\n") {
                    "double-lf"
                } else if !text.ends_with('\n') {
                    "missing-lf"
                } else {
                    continue;
                };
                byte_classes.insert(class);
                refused_bytes += 1;
            }
            continue;
        }
        let Presence::Value(text) = expected_text else {
            continue;
        };
        rendered.insert(harness.clone());
        for system in system_module_texts(packages) {
            assert!(
                !text.contains(&system),
                "{}: system module text rendered",
                v.id
            );
        }
        assert!(
            text.contains("---\n\n## Context: parity-root 1.0.0\n"),
            "{}: root chapter part missing",
            v.id
        );
        assert_eq!(
            text.contains("## Context: parity-tail "),
            harness == "claude_code",
            "{}: parity-tail chapter must exist for claude_code only",
            v.id
        );
    }
    let all: BTreeSet<String> = CATALOG.iter().map(|h| h.canonical().to_owned()).collect();
    assert_eq!(rendered, all, "admitted pinned renders per harness");
    for policy in ["", "drop", "error", "allow"] {
        assert!(policies.contains(policy), "policy {policy:?} unused");
    }
    assert_eq!(
        byte_classes,
        BTreeSet::from(["crlf", "double-lf", "empty", "missing-lf"])
    );
    assert!(refused_bytes >= 4);

    let cores: Vec<(&str, &Value, &str)> = suite
        .vectors
        .iter()
        .filter_map(|v| match &v.case {
            Case::Core { op, args, expect } => Some((op.as_str(), args, verdict(expect))),
            _ => None,
        })
        .collect();
    // An unwired knob is active when it carries a value; its idle legacy carrier is empty,
    // `false` or `null`. Revocations are active either way and differ only by grammar.
    let active = |x: &Value| match x {
        Value::Bool(b) => *b,
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
        _ => false,
    };
    let config = |want: &str, pointer: &str, is_active: bool| {
        cores.iter().any(|(op, args, verdict)| {
            *op == "machine_config"
                && *verdict == want
                && args
                    .pointer(pointer)
                    .is_some_and(|x| active(x) == is_active)
        })
    };
    for knob in [
        "/doc/audit_registries",
        "/doc/disable_builtin_registries",
        "/doc/audit/source_policy",
        "/doc/execution",
        "/doc/script_diagnostics_dir",
        "/doc/projects",
    ] {
        assert!(config("Refuse", knob, true), "{knob}: no active refusal");
        assert!(config("Admit", knob, false), "{knob}: no idle admission");
    }
    for want in ["Admit", "Refuse"] {
        assert!(
            config(want, "/doc/audit/revocations", true),
            "revocations: no {want}"
        );
    }
    let schemas = |want: &str| -> BTreeSet<u64> {
        cores
            .iter()
            .filter(|(op, _, verdict)| *op == "marker_schema" && *verdict == want)
            .filter_map(|(_, args, _)| args.get("schema").and_then(Value::as_u64))
            .collect()
    };
    assert_eq!(schemas("Admit"), BTreeSet::from([1, 2, 3, 4, 7]));
    assert_eq!(schemas("Refuse"), BTreeSet::from([0, 5, 6, 8]));

    let mut read = BTreeSet::new();
    let mut unreadable = BTreeSet::new();
    for v in &suite.vectors {
        if let Case::MarkerRead {
            version,
            readable,
            parse,
            ..
        } = &v.case
        {
            if verdict(readable) == "Admit" && verdict(parse) == "Admit" {
                read.insert(*version);
            }
            if verdict(readable) == "Refuse" {
                unreadable.insert(*version);
            }
        }
    }
    assert_eq!(read, BTreeSet::from([1, 2, 3, 4, 7]));
    assert_eq!(unreadable, BTreeSet::from([5, 6, 8]));

    let commands = |want: &str, empty: bool| {
        suite.vectors.iter().any(|v| match &v.case {
            Case::SkillManifest { manifest, expect } => {
                verdict(expect) == want
                    && manifest
                        .get("commands")
                        .and_then(Value::as_array)
                        .is_some_and(|a| a.is_empty() == empty)
            }
            _ => false,
        })
    };
    assert!(commands("Admit", true), "empty commands array not admitted");
    assert!(
        commands("Refuse", false),
        "non-empty commands array not refused"
    );
    Ok(())
}

/// Wrong claims for one expectation object: each must make the vector fail.
fn wrong_claims(expect: Option<&Value>) -> Vec<Value> {
    let empty = json!({});
    let expect = expect.unwrap_or(&empty);
    let verdict = expect
        .get("verdict")
        .cloned()
        .unwrap_or_else(|| json!("Admit"));
    if verdict == "Admit" {
        let mut wrong = vec![json!({"verdict": "Refuse", "code": "control_flip"})];
        if expect.get("value").is_some() {
            wrong.push(json!({"value": {"control": "wrong value"}}));
        }
        wrong
    } else {
        vec![
            json!({"verdict": "Admit"}),
            json!({"verdict": verdict, "code": "control_flip"}),
        ]
    }
}

/// Planted variants of one raw vector, each claiming something false about it.
fn plants(vector: &Value) -> Result<Vec<(String, Value)>, Box<dyn std::error::Error>> {
    let object = vector.as_object().ok_or("vector is not an object")?;
    let kind = object.get("kind").and_then(Value::as_str).unwrap_or("");
    let with = |key: &str, value: Value| -> Value {
        let mut planted = object.clone();
        planted.insert(key.to_owned(), value);
        Value::Object(planted)
    };
    let mut out = Vec::new();
    if kind == "marker_read" {
        // `upgrade` is evaluated only after the marker parses; a refused parse pins no upgrade.
        let parse_refused = object
            .get("parse")
            .and_then(|p| p.get("verdict"))
            .is_some_and(|v| v != "Admit");
        for key in ["readable", "upgrade", "parse"] {
            if key == "upgrade" && parse_refused {
                continue;
            }
            for claim in wrong_claims(object.get(key)) {
                out.push((format!("{key}={claim}"), with(key, claim)));
            }
        }
        return Ok(out);
    }
    for claim in wrong_claims(object.get("expect")) {
        out.push((format!("expect={claim}"), with("expect", claim)));
    }
    if kind == "compose_render" && object.get("expect").is_none() {
        match object.get("expected_text") {
            Some(Value::String(text)) => {
                let mut changed = object.clone();
                changed.remove("expected_sha256");
                changed.insert("expected_text".into(), json!(format!("{text}x")));
                out.push(("expected_text+x".into(), Value::Object(changed)));
                out.push((
                    "expected_text=null".into(),
                    with("expected_text", Value::Null),
                ));
                out.push((
                    "expected_sha256=0".into(),
                    with("expected_sha256", json!("0".repeat(64))),
                ));
            }
            _ => out.push((
                "expected_text=doc".into(),
                with("expected_text", json!("x\n")),
            )),
        }
        let dropped = object.get("dropped").and_then(Value::as_array);
        let wrong = if dropped.is_some_and(|d| d.is_empty()) {
            json!([["parity-root", "root.md"]])
        } else {
            json!([])
        };
        out.push((format!("dropped={wrong}"), with("dropped", wrong)));
    }
    Ok(out)
}

// Proves (control): every claim of every `dir053-parity.json` vector is load-bearing. Flipping a
// verdict, changing a code or a pinned value, altering the pinned compose bytes, digest, "no
// document" claim or drop list, and flipping a marker's readable/upgrade/parse verdict each make
// that vector's replay fail, so the green suite cannot come from claims that accept anything.
// Limit: a marker whose parse is refused never evaluates `upgrade`, so that claim is not flipped.
#[test]
fn conf015_control_every_vector_claim_is_falsifiable() -> TestResult {
    let ctx = ctx();
    let raw: Value = serde_json::from_slice(&fs::read(ctx.vectors_dir.join(SUITE))?)?;
    let all = raw
        .get("vectors")
        .and_then(Value::as_array)
        .ok_or("no vectors")?;
    let mut flipped = 0;
    let mut survivors = Vec::new();
    for vector in all {
        let id = vector.get("id").and_then(Value::as_str).unwrap_or("?");
        for (label, planted) in plants(vector)? {
            let planted: Vector = serde_json::from_value(planted)?;
            if replay_case(&planted, &ctx).is_ok() {
                survivors.push(format!("{id}: {label}"));
            }
            flipped += 1;
        }
    }
    assert!(
        survivors.is_empty(),
        "claims that still pass:\n{}",
        survivors.join("\n")
    );
    assert!(
        flipped > 2 * all.len(),
        "only {flipped} claims were flipped"
    );
    Ok(())
}

// Proves: `d617-meta-keeper.json` carries at least ten pinned `compose_render` vectors and every
// one of them passes (HW-PARITY-002 byte identity with the Go `Monolithic` oracle).
#[test]
fn conf015_d617_compose_render_vectors_pass() -> TestResult {
    let ctx = ctx();
    let d617 = suite(D617)?;
    let compose: Vec<&Vector> = d617
        .vectors
        .iter()
        .filter(|v| matches!(v.case, Case::ComposeRender { .. }))
        .collect();
    assert!(
        compose.len() >= 10,
        "only {} compose_render vectors",
        compose.len()
    );
    let failing: Vec<String> = compose
        .iter()
        .filter_map(|v| replay_case(v, &ctx).err().map(|e| format!("{}: {e}", v.id)))
        .collect();
    assert!(failing.is_empty(), "{}", failing.join("\n"));
    assert!(d617.requirements.iter().any(|r| r == "HW-PARITY-002"));
    Ok(())
}

// Proves (`HW-PARITY-002` pure helpers): module bytes must be UTF-8, CR-free and end in exactly
// one LF (including invalid UTF-8, which a JSON vector cannot carry), and the chapter part is
// exactly `---` LF LF `## Context: <name> <version>` LF.
#[test]
fn conf015_module_bytes_and_chapter_part() -> TestResult {
    for ok in [
        &b"a\n"[..],
        b"# Title\n\nbody\n",
        "\u{e9}t\u{e9}\n".as_bytes(),
    ] {
        assert!(validate_module_bytes(ok).is_ok(), "{ok:?}");
    }
    for bad in [
        &b""[..],
        b"\n\n",
        b"a",
        b"a\n\n",
        b"a\r\n",
        b"a\rb\n",
        b"\xff\n",
        b"a\xc3\n",
    ] {
        assert!(validate_module_bytes(bad).is_err(), "{bad:?}");
    }
    let member = LockMember {
        kind: "context".into(),
        name: "parity-overlay".into(),
        source: String::new(),
        directory: String::new(),
        version: "2.0.0-rc.1".into(),
        commit: String::new(),
        state_sha256: String::new(),
        weight: 40,
        required_by: Vec::new(),
        overlay: true,
    };
    assert_eq!(
        chapter_part(&member),
        b"---\n\n## Context: parity-overlay 2.0.0-rc.1\n".to_vec()
    );
    Ok(())
}

// Proves (`HW-PARITY-007`): the managed-home marker writer chooses v3, or v7 for a Codex seed
// home, never v4, and both written versions stay readable.
#[test]
fn conf015_marker_writer_prefers_v3_or_v7_never_v4() {
    assert_eq!(preferred_marker_version(false), 3);
    assert_eq!(preferred_marker_version(true), 7);
    for seed in [false, true] {
        let version = preferred_marker_version(seed);
        assert_ne!(version, 4);
        assert!(marker_schema_readable(version).is_ok());
    }
}

// Proves (`HW-PARITY-007`): the built-in launch table names the home selector of each of the four
// catalog harnesses, forces `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true` for antigravity only, and the
// `HW-PARITY-005` native MCP paths; the selectors are distinct and S4 refuses each of them as an
// MCP env name, so no MCP server can redirect a managed home. A fifth harness does not parse.
#[test]
fn conf015_harness_env_spec_covers_the_four_catalog_harnesses() -> TestResult {
    let expected = [
        (
            Harness::Antigravity,
            "ANTIGRAVITY_HOME",
            vec![("AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "true")],
            "config/mcp_config.json",
        ),
        (
            Harness::ClaudeCode,
            "CLAUDE_CONFIG_DIR",
            vec![],
            ".agent-context/mcp/claude_code.json",
        ),
        (
            Harness::CodexCli,
            "CODEX_HOME",
            vec![],
            "curator-mcp.config.toml",
        ),
        (Harness::KimiCode, "KIMI_CODE_HOME", vec![], "mcp.json"),
    ];
    let unbounded = McpPolicy {
        passable_env_names: None,
        ..McpPolicy::default()
    };
    let mut selectors = BTreeSet::new();
    for (harness, env_var, extra, mcp_path) in expected {
        let spec = harness_env_spec(harness);
        let id = harness.canonical();
        assert_eq!(spec.env_var, env_var, "{id}");
        assert_eq!(spec.extra_env.to_vec(), extra, "{id}");
        assert_eq!(spec.mcp_path, mcp_path, "{id}");
        assert!(!spec.context_path.is_empty() && !spec.skills_path.is_empty());
        assert!(selectors.insert(spec.env_var), "{env_var} reused");
        assert!(
            validate_mcp_env_name(spec.env_var, &unbounded).is_err(),
            "{env_var} passes S4"
        );
        for (name, _) in spec.extra_env {
            assert!(validate_mcp_env_name(name, &unbounded).is_err(), "{name}");
        }
    }
    assert_eq!(selectors.len(), CATALOG.len());
    for alias in ["antigravity", "claude_code", "codex_cli", "kimi_code"] {
        assert!(Harness::parse(alias).is_ok(), "{alias}");
    }
    assert!(Harness::parse("unknown_harness").is_err());
    Ok(())
}

fn s4_code(result: Result<(), ProfileError>) -> Option<(&'static str, String)> {
    result.err().map(|e| (Coded::verdict(&e), Coded::code(&e)))
}

// Proves (`HW-PARITY-005` S4): loader, shell-hook, manager and credential env names are refused
// with `mcp_contribution_policy_refused` even under the most permissive policy and even when the
// operator lists them as passable, malformed names are refused, while clean names (including
// near misses such as `XPATH` or `PATHS`) pass; the `passable_env_names` ceiling then bounds the
// clean names, and an unbounded ceiling is refused under hardened posture.
#[test]
fn conf015_s4_forbidden_mcp_env_names() -> TestResult {
    let unbounded = McpPolicy {
        passable_env_names: None,
        ..McpPolicy::default()
    };
    let forbidden = [
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "PATH",
        "HOME",
        "TMPDIR",
        "IFS",
        "ENV",
        "BASH_ENV",
        "SHELLOPTS",
        "BASHOPTS",
        "PS4",
        "PROMPT_COMMAND",
        "HALIGWARD_SECRET",
        "ARCHON_TOKEN",
        "CURATOR_HOME",
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "NODE_OPTIONS",
        "PERL5OPT",
        "RUBYOPT",
        "AWS_SECRET_ACCESS_KEY",
        "ANTHROPIC_API_KEY",
        "OPENAI_API_KEY",
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "GIT_SSH_COMMAND",
        "GIT_CONFIG_GLOBAL",
        "SSH_AUTH_SOCK",
        "HTTPS_PROXY",
    ];
    for name in forbidden {
        let listed = McpPolicy {
            passable_env_names: Some(BTreeSet::from([name.to_owned()])),
            ..McpPolicy::default()
        };
        for policy in [&unbounded, &listed] {
            assert_eq!(
                s4_code(validate_mcp_env_name(name, policy)),
                Some(("Refuse", "mcp_contribution_policy_refused".to_owned())),
                "{name}"
            );
        }
    }
    for malformed in ["", "1ABC", "A-B", "A B", "A=B", "BASH_FUNC_x%%", "A\0B"] {
        assert!(
            validate_mcp_env_name(malformed, &unbounded).is_err(),
            "{malformed:?}"
        );
    }
    for clean in [
        "EXAMPLE_API_URL",
        "LOG_LEVEL",
        "SERVICE_TOKEN",
        "XPATH",
        "PATHS",
        "_PRIVATE",
    ] {
        assert!(!FORBIDDEN_MCP_ENV_NAMES.contains(&clean));
        validate_mcp_env_name(clean, &unbounded)?;
    }
    let ceiling = McpPolicy {
        passable_env_names: Some(BTreeSet::from(["LOG_LEVEL".to_owned()])),
        hardened: true,
        ..McpPolicy::default()
    };
    validate_mcp_env_name("LOG_LEVEL", &ceiling)?;
    assert!(validate_mcp_env_name("SERVICE_TOKEN", &ceiling).is_err());
    let hardened_unbounded = McpPolicy {
        hardened: true,
        ..unbounded
    };
    assert!(validate_mcp_env_name("LOG_LEVEL", &hardened_unbounded).is_err());
    Ok(())
}

/// Runs `git` with ambient global/system configuration and signing switched off.
fn git(dir: &Path, args: &[&str]) -> Result<String, Box<dyn std::error::Error>> {
    let output = Command::new("git")
        .args([
            "-c",
            "commit.gpgsign=false",
            "-c",
            "tag.gpgsign=false",
            "-c",
            "user.name=Conformance",
            "-c",
            "user.email=conformance@example.invalid",
        ])
        .args(args)
        .current_dir(dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()?;
    if !output.status.success() {
        return Err(format!("git {args:?}: {}", String::from_utf8_lossy(&output.stderr)).into());
    }
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}

/// A source repository whose commits carry the given tags (`annotated` marks `git tag -a`),
/// mirrored into the Haligward cache. Returns the cache path and the commit of each tag.
fn tagged_repo(
    root: &Path,
    tags: &[(&str, bool)],
) -> Result<(PathBuf, BTreeMap<String, String>), Box<dyn std::error::Error>> {
    let source = root.join("source");
    fs::create_dir_all(&source)?;
    git(&source, &["init", "-q", "--initial-branch=main"])?;
    let mut commits = BTreeMap::new();
    fs::write(source.join("ROOT.md"), "Untagged root.\n")?;
    git(&source, &["add", "."])?;
    git(&source, &["commit", "-q", "-m", "initial"])?;
    for (tag, annotated) in tags {
        fs::write(source.join("ROOT.md"), format!("Root {tag}.\n"))?;
        git(&source, &["add", "."])?;
        git(&source, &["commit", "-q", "-m", tag])?;
        commits.insert((*tag).to_owned(), git(&source, &["rev-parse", "HEAD"])?);
        if *annotated {
            git(&source, &["tag", "-a", tag, "-m", tag])?;
        } else {
            git(&source, &["tag", tag])?;
        }
    }
    let id = SourceId::parse("example.com/parity/profile")?;
    let home = root.join("home");
    let raw = source.to_str().ok_or("source path is not UTF-8")?;
    let cached = gitops::fetch_or_open_repo(&gitops::repo_cache_dir(&home, &id), raw, &id)?;
    Ok((cached, commits))
}

/// `code|detail` of a resolution refusal.
fn refusal(result: Result<ResolvedGitRef, ProfileError>) -> String {
    match result {
        Ok(r) => format!("resolved {}", r.commit),
        Err(ProfileError::Shell(e)) => format!("{}|{}", e.code(), e.detail().unwrap_or("")),
        Err(other) => format!("{other:?}"),
    }
}

// Proves (`HW-PARITY-006` P1-2, positive and negative): on a real temporary Git repository caret,
// tilde, comparator-set and `=` ranges and `latest` resolve to the highest satisfying tag (a bare
// tag, a `v` tag and an annotated tag alike) and pin that tag's exact commit; `latest` skips a
// prerelease; a prerelease is selected only when a comparator names one; an unmatched range
// refuses with `range_conflict`, a malformed range with `invalid semver range`, and an untagged
// repository resolves `latest` to its default branch while still refusing `^1`.
#[test]
fn conf015_semver_range_resolution_on_temp_repo() -> TestResult {
    let dir = tempfile::tempdir()?;
    let tags = [
        ("v1.0.0", false),
        ("v1.2.0", false),
        ("1.2.5", false),
        ("v1.3.0", true),
        ("v2.0.0", false),
        ("v2.1.0-beta.1", false),
    ];
    let (repo, commits) = tagged_repo(dir.path(), &tags)?;
    for (range, tag, annotated) in [
        ("^1.0.0", "v1.3.0", true),
        ("~1.2", "1.2.5", false),
        ("~1.2.0", "1.2.5", false),
        ("=1.0.0", "v1.0.0", false),
        (">=1.0.0 <1.2.0", "v1.0.0", false),
        ("^1 || ^2", "v2.0.0", false),
        ("latest", "v2.0.0", false),
        (">=2.1.0-beta.0", "v2.1.0-beta.1", false),
    ] {
        let resolved = gitops::resolve_semver_range(&repo, range)?;
        assert_eq!(Some(&resolved.commit), commits.get(tag), "{range}");
        assert_eq!(resolved.expected_tag.as_deref(), Some(tag), "{range}");
        assert_eq!(resolved.is_tag, annotated, "{range}");
        assert_eq!(resolved.object != resolved.commit, annotated, "{range}");
    }
    for range in ["^3.0.0", ">=9", "~2.1", "<1.0.0"] {
        let outcome = refusal(gitops::resolve_semver_range(&repo, range));
        assert!(
            outcome.starts_with("invalid_knob_value|range_conflict:"),
            "{range}: {outcome}"
        );
    }
    for range in ["", " ^1", "^1.y.z", "v^1", "1.2.3.4"] {
        let outcome = refusal(gitops::resolve_semver_range(&repo, range));
        assert!(
            outcome.starts_with("invalid_knob_value|invalid semver range"),
            "{range:?}: {outcome}"
        );
    }

    let bare = tempfile::tempdir()?;
    let (untagged, _) = tagged_repo(bare.path(), &[])?;
    let head = git(&bare.path().join("source"), &["rev-parse", "HEAD"])?;
    let latest = gitops::resolve_semver_range(&untagged, "latest")?;
    assert_eq!(
        (latest.commit.as_str(), latest.is_tag),
        (head.as_str(), false)
    );
    assert!(refusal(gitops::resolve_semver_range(&untagged, "^1")).contains("range_conflict"));
    Ok(())
}

/// `HW-PARITY-008` ceilings checked on one measurement, test suites included.
fn parity_ceilings(m: &loc::Measurement) -> Result<(), String> {
    let c = loc::Ceilings::SPEC;
    let checks = [
        ("production", m.production(), c.total),
        ("tests", m.tests, c.tests),
        ("grand_total", m.grand_total(), c.grand_total),
        ("core", m.core, c.core),
        ("shell", m.shell, c.shell),
        ("lean", m.lean, c.lean),
    ];
    let over: Vec<String> = checks
        .iter()
        .filter(|(_, actual, limit)| actual > limit)
        .map(|(label, actual, limit)| format!("{label} {actual} > {limit}"))
        .collect();
    if over.is_empty() {
        Ok(())
    } else {
        Err(over.join(", "))
    }
}

// Proves (`HW-PARITY-008`): the ceilings are the amended ones (production <= 20,930, tests <=
// 14,000, grand total <= 34,930), the real workspace is within all of them, Gate 4 is green and
// the strip boundary reports zero hits.
#[test]
fn conf015_gate4_amended_ceilings_and_strip_boundary() -> TestResult {
    let c = loc::Ceilings::SPEC;
    assert_eq!(
        (c.total, c.tests, c.grand_total, c.core, c.shell, c.lean),
        (20_930, 14_000, 34_930, 7_490, 9_640, 3_800)
    );
    let ctx = ctx();
    let m = loc::measure(&ctx.workspace_root)?;
    assert!(m.production() > 0 && m.tests > 0, "measured {m:?}");
    parity_ceilings(&m)?;
    loc::strip_boundary(&ctx.workspace_root)?;
    assert_green(&gate4(&ctx))?;
    Ok(())
}

// Proves (control for the ceiling check above): one line over any amended ceiling is reported,
// naming that ceiling, while a measurement exactly at every ceiling passes.
#[test]
fn conf015_control_parity_ceilings_detect_overflow() {
    let at = loc::Measurement {
        core: 7_490,
        shell: 9_640,
        std_other: 0,
        lean: 3_800,
        tests: 14_000,
        conformance: 0,
    };
    assert_eq!(at.production(), 20_930);
    assert_eq!(at.grand_total(), 34_930);
    assert!(parity_ceilings(&at).is_ok());
    let cases = [
        (
            loc::Measurement {
                tests: 14_001,
                ..at
            },
            "tests",
        ),
        (loc::Measurement { std_other: 1, ..at }, "production"),
        (loc::Measurement { core: 7_491, ..at }, "core"),
        (loc::Measurement { shell: 9_641, ..at }, "shell"),
        (loc::Measurement { lean: 3_801, ..at }, "lean"),
    ];
    for (m, label) in cases {
        let result = parity_ceilings(&m);
        assert!(
            result.as_ref().is_err_and(|e| e.contains(label)),
            "{label}: {result:?}"
        );
    }
    let over_tests = loc::Measurement {
        tests: 14_001,
        ..at
    };
    assert!(parity_ceilings(&over_tests).is_err_and(|e| e.contains("grand_total")));
}

// Proves (control for `strip-boundary` with the `SPEC-024` exceptions): `.gemini` is shielded only
// in `crates/haligward-shell/src/homes.rs`, and `NPM_CONFIG` / `GEMINI_API_KEY` only in
// `crates/haligward-shell/src/mcp_native.rs`; the same words in another owned file, and a bare
// `gemini` in `mcp_native.rs`, each trip the boundary and name that file. Limit: control plants
// in a scratch tree, not the real workspace.
#[test]
fn conf015_control_scoped_strip_boundary_exceptions() -> TestResult {
    let homes = "crates/haligward-shell/src/homes.rs";
    let mcp = "crates/haligward-shell/src/mcp_native.rs";
    let gemini_dir = "const NATIVE: &str = \".gemini\";\n";
    let s4 = "const S4: [&str; 2] = [\"NPM_CONFIG\", \"GEMINI_API_KEY\"];\n";
    for (file, plant, red) in [
        (homes, gemini_dir, false),
        ("crates/haligward-cli/src/main.rs", gemini_dir, true),
        (mcp, gemini_dir, true),
        (mcp, s4, false),
        ("crates/haligward-wire/src/context.rs", s4, true),
        ("crates/haligward-shell/src/profiles.rs", s4, true),
    ] {
        let dir = tempfile::tempdir()?;
        for krate in loc::OWNED_CRATES {
            fs::create_dir_all(dir.path().join(krate).join("src"))?;
        }
        fs::write(dir.path().join(file), plant)?;
        let result = loc::strip_boundary(dir.path());
        assert_eq!(result.is_err(), red, "{file} {plant:?}: {result:?}");
        if let Err(hits) = result {
            assert!(hits.contains(file), "{hits}");
        }
    }
    Ok(())
}
