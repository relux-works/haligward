//! `CONF-013` gates. Each gate is a separate test (separate process under nextest), and
//! every checker that gates acceptance has a control that proves it can fail.
use haligward_conformance::{
    Ctx, REQUIRED_DEFECTS, differential, gate1, gate2, gate3_coverage, gate4, gate5, loc, paths,
    record_differential, replay_case, replay_suite,
    report::{Backend, Report, Status},
    vectors::{self, Suite},
};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn probe_exe() -> Option<PathBuf> {
    std::env::var_os("CARGO_BIN_EXE_haligward-conformance")
        .map(PathBuf::from)
        .filter(|p| p.is_file())
        .or_else(|| option_env!("CARGO_BIN_EXE_haligward-conformance").map(PathBuf::from))
}

fn ctx() -> Ctx {
    let mut ctx = Ctx::discover();
    ctx.probe_exe = probe_exe();
    ctx
}

/// Fails with every non-passing line, not just the first one.
fn assert_green(report: &Report) -> TestResult {
    let bad: Vec<String> = report
        .render()
        .into_iter()
        .filter(|l| l.starts_with("VECTOR") && (l.contains("status=FAIL")))
        .collect();
    if !bad.is_empty() {
        return Err(format!("{} failing vector(s):\n{}", bad.len(), bad.join("\n")).into());
    }
    if report.passed() == 0 {
        return Err("nothing was executed".into());
    }
    Ok(())
}

fn suite(ctx: &Ctx, file: &str) -> Result<Suite, Box<dyn std::error::Error>> {
    Ok(vectors::load_suite(&ctx.vectors_dir.join(file))?)
}

// Proves: every vector of the dir036 suite (CCJ-1, EmittedOrder, closure, skills, harnesses, SSHSIG) passes.
#[test]
fn gate1_dir036_rust_lean_parity() -> TestResult {
    let ctx = ctx();
    assert_green(&replay_suite(
        &suite(&ctx, "dir036-rust-lean-parity.json")?,
        &ctx,
    ))
}

// Proves: every vector of the d617 meta-keeper suite (lock v1/v2/v4/v5/v6, markers v1..v4, v7 config, tiers) passes.
#[test]
fn gate1_d617_meta_keeper() -> TestResult {
    let ctx = ctx();
    assert_green(&replay_suite(&suite(&ctx, "d617-meta-keeper.json")?, &ctx))
}

// Proves: every vector of the B1..B22 regression suite passes against the Rust stack.
#[test]
fn gate1_b1_b22_regressions() -> TestResult {
    let ctx = ctx();
    assert_green(&replay_suite(
        &suite(&ctx, "b1-b22-regressions.json")?,
        &ctx,
    ))
}

// Proves: all three suite files parse strictly and carry the ids the spec's vector paths promise.
#[test]
fn gate1_all_three_suites_load() -> TestResult {
    let ctx = ctx();
    let (report, suites) = gate1(&ctx);
    assert_eq!(suites.len(), 3, "suites loaded");
    assert!(
        report.render().iter().all(|l| !l.contains("id=load:")),
        "a suite failed to load"
    );
    Ok(())
}

// Proves: all five mock provider roles answer through ProviderRunner with their protocol envelope, disabled
// roles are refused, hardened env overrides are refused and >1 MiB output closes.
#[test]
fn gate2_mock_provider_replaceability() -> TestResult {
    let report = gate2(&ctx());
    assert_green(&report)?;
    assert!(
        report
            .results
            .iter()
            .all(|r| r.backend == Backend::MockProviders)
    );
    Ok(())
}

// Proves: every required defect id has at least one witness vector and every witness passes.
#[test]
fn gate3_b_regressions_cover_every_required_defect() -> TestResult {
    let ctx = ctx();
    let s = suite(&ctx, "b1-b22-regressions.json")?;
    let replayed = replay_suite(&s, &ctx);
    let coverage = gate3_coverage(&[s], &replayed);
    assert_eq!(coverage.results.len(), REQUIRED_DEFECTS.len());
    assert_green(&replayed)?;
    assert_green(&coverage)
}

// Proves: the coverage checker fails when a required defect has no witness (control for the checker itself).
#[test]
fn gate3_control_missing_witness_is_detected() -> TestResult {
    let ctx = ctx();
    let mut s = suite(&ctx, "b1-b22-regressions.json")?;
    for v in &mut s.vectors {
        v.refs.retain(|r| r != "B14");
    }
    let replayed = replay_suite(&s, &ctx);
    let coverage = gate3_coverage(&[s], &replayed);
    let failing: Vec<_> = coverage
        .results
        .iter()
        .filter(|r| r.status == Status::Fail)
        .map(|r| r.id.as_str())
        .collect();
    assert_eq!(
        failing,
        ["coverage:B14"],
        "exactly the stripped defect must fail"
    );
    Ok(())
}

// Proves: the real workspace is within the HW-CORE-002 ceilings and keeps the strip boundary.
#[test]
fn gate4_owned_loc_ceiling_and_strip_boundary() -> TestResult {
    let ctx = ctx();
    let report = gate4(&ctx);
    assert_green(&report)?;
    let m = loc::measure(&ctx.workspace_root)?;
    assert!(m.core > 0 && m.std_side > 0 && m.lean > 0, "measured {m:?}");
    assert!(m.total() <= 20_930 && m.core <= 7_490, "measured {m:?}");
    Ok(())
}

fn plant_tree(root: &Path, core_lines: usize, wire_lines: usize, lean_lines: usize) -> TestResult {
    let put = |rel: &str, lines: usize, head: &str| -> TestResult {
        let path = root.join(rel);
        fs::create_dir_all(path.parent().ok_or("parent")?)?;
        fs::write(path, format!("{head}{}", "x\n".repeat(lines)))?;
        Ok(())
    };
    put(
        "crates/haligward-core/src/lib.rs",
        core_lines,
        "#![no_std]\n#![forbid(unsafe_code)]\n",
    )?;
    for krate in ["wire", "shell", "cli", "configurator"] {
        put(
            &format!("crates/haligward-{krate}/src/lib.rs"),
            if krate == "wire" { wire_lines } else { 1 },
            "",
        )?;
    }
    put("lean/HaligwardCore/Proofs.lean", lean_lines, "")?;
    put("lean/HaligwardCore/CheckAxioms.lean", 1, "")?;
    // Excluded by contract: generated extraction output and test crates.
    put("lean/HaligwardCore/HaligwardCore.lean", 100_000, "")?;
    put("crates/haligward-core-tests/src/lib.rs", 100_000, "")?;
    Ok(())
}

fn failing(results: Vec<(String, Result<(), String>)>) -> Vec<String> {
    results
        .into_iter()
        .filter(|(_, r)| r.is_err())
        .map(|(id, _)| id)
        .collect()
}

// Proves: the ceiling checker passes a tree under the ceilings and fails exactly the exceeded ceiling,
// and ignores the generated Lean file and test crates (control plants, not the real workspace).
#[test]
fn gate4_control_ceilings_detect_overflow_and_ignore_excluded_files() -> TestResult {
    let ceilings = loc::Ceilings {
        total: 60,
        core: 30,
        std_side: 30,
        lean: 30,
    };
    let ok = tempfile::tempdir()?;
    plant_tree(ok.path(), 10, 10, 10)?;
    assert_eq!(
        failing(loc::gate(ok.path(), ceilings)),
        Vec::<String>::new(),
        "under-ceiling plant must pass"
    );
    let core_over = tempfile::tempdir()?;
    plant_tree(core_over.path(), 29, 10, 10)?;
    assert_eq!(failing(loc::gate(core_over.path(), ceilings)), ["loc-core"]);
    let lean_over = tempfile::tempdir()?;
    plant_tree(lean_over.path(), 10, 10, 30)?;
    assert_eq!(failing(loc::gate(lean_over.path(), ceilings)), ["loc-lean"]);
    let std_over = tempfile::tempdir()?;
    plant_tree(std_over.path(), 10, 28, 10)?;
    assert_eq!(
        failing(loc::gate(std_over.path(), ceilings)),
        ["loc-std-side"]
    );
    let total_over = tempfile::tempdir()?;
    plant_tree(total_over.path(), 28, 27, 29)?;
    assert_eq!(
        failing(loc::gate(total_over.path(), ceilings)),
        ["loc-total"]
    );
    Ok(())
}

// Proves: the strip-boundary and no_std checks fail on a planted stripped-subsystem reference, a missing
// `#![no_std]`, and a `std` import in core.
#[test]
fn gate4_control_strip_boundary_and_core_purity_detect_violations() -> TestResult {
    let big = loc::Ceilings {
        total: 10_000,
        core: 10_000,
        std_side: 10_000,
        lean: 10_000,
    };
    let clean = tempfile::tempdir()?;
    plant_tree(clean.path(), 3, 3, 3)?;
    assert!(failing(loc::gate(clean.path(), big)).is_empty());
    let planted = tempfile::tempdir()?;
    plant_tree(planted.path(), 3, 3, 3)?;
    fs::write(
        planted.path().join("crates/haligward-shell/src/lib.rs"),
        "use crate::scriptworker::run;\n",
    )?;
    assert_eq!(failing(loc::gate(planted.path(), big)), ["strip-boundary"]);
    let planted_path = tempfile::tempdir()?;
    plant_tree(planted_path.path(), 3, 3, 3)?;
    fs::write(
        planted_path.path().join("crates/haligward-cli/src/lib.rs"),
        "// see cmd/curator\n",
    )?;
    assert_eq!(
        failing(loc::gate(planted_path.path(), big)),
        ["strip-boundary"]
    );
    let impure = tempfile::tempdir()?;
    plant_tree(impure.path(), 3, 3, 3)?;
    fs::write(
        impure.path().join("crates/haligward-core/src/lib.rs"),
        "#![no_std]\n#![forbid(unsafe_code)]\nuse std::fs;\n",
    )?;
    assert_eq!(failing(loc::gate(impure.path(), big)), ["core-purity"]);
    let std_core = tempfile::tempdir()?;
    plant_tree(std_core.path(), 3, 3, 3)?;
    fs::write(
        std_core.path().join("crates/haligward-core/src/lib.rs"),
        "#![forbid(unsafe_code)]\n",
    )?;
    assert_eq!(failing(loc::gate(std_core.path(), big)), ["core-purity"]);
    Ok(())
}

// Proves: without both binaries configured the live differential is not run and is reported as skipped,
// never as passed; a single configured binary is not enough.
#[test]
fn gate5_is_skipped_unless_both_binaries_are_configured() -> TestResult {
    use std::ffi::OsString;
    let some = |s: &str| Some(OsString::from(s));
    assert!(differential::plan_from(None, None, None).is_none());
    assert!(differential::plan_from(some("go"), None, None).is_none());
    assert!(differential::plan_from(None, some("rust"), None).is_none());
    assert!(differential::plan_from(some(""), some("rust"), None).is_none());
    let plan =
        differential::plan_from(some("go"), some("rust"), some("config.json")).ok_or("plan")?;
    assert_eq!(plan.config, Some(PathBuf::from("config.json")));
    if differential::plan_from_env().is_none() {
        let report = gate5();
        assert_eq!(report.passed() + report.failed(), 0);
        assert_eq!(report.count(Status::Skip), 1);
        assert!(
            report
                .render()
                .iter()
                .all(|l| l.contains("[backend=differential-go]"))
        );
    }
    Ok(())
}

fn build_rust_configurator(root: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(cargo)
        .args([
            "build",
            "-p",
            "haligward-configurator",
            "--message-format=json-render-diagnostics",
        ])
        .current_dir(root)
        .stderr(Stdio::inherit())
        .output()?;
    if !output.status.success() {
        return Err("cargo build -p haligward-configurator failed".into());
    }
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let is_bin =
            v.pointer("/target/name").and_then(|n| n.as_str()) == Some("haligward-configurator");
        if let (true, Some(exe)) = (is_bin, v.get("executable").and_then(|e| e.as_str())) {
            return Ok(PathBuf::from(exe));
        }
    }
    Err("cargo did not report the configurator executable".into())
}

// Proves: the differential hook runs identical commands on two binaries over cloned configs, finds parity when
// both sides are the real Rust configurator, and verifies Rust fixes B1/B2/B7 (Rust stands in for both sides;
// this validates the hook, not Go).
#[test]
fn gate5_hook_passes_with_real_configurator_on_both_sides() -> TestResult {
    let exe = build_rust_configurator(&ctx().workspace_root)?;
    let plan = differential::Plan {
        go: exe.clone(),
        rust: exe,
        config: None,
    };
    let mut report = Report::default();
    record_differential(&mut report, &plan);
    assert_eq!(report.results.len(), 8);
    assert_green(&report)?;
    let notes: Vec<_> = report
        .results
        .iter()
        .filter(|r| r.id.starts_with("rust-fixes"))
        .map(|r| r.detail.as_str())
        .collect();
    assert_eq!(notes, ["go-also-correct"; 3]);
    Ok(())
}

// Proves: the differential hook FAILS when the "Go" side diverges (control with a scripted fake that accepts
// everything and mutates nothing), so a green gate 5 is not vacuous.
#[test]
fn gate5_control_diverging_go_side_is_detected() -> TestResult {
    let exe = build_rust_configurator(&ctx().workspace_root)?;
    let dir = tempfile::tempdir()?;
    let fake = dir.path().join("fake-go-configurator");
    fs::write(&fake, "#!/bin/sh\necho '{\"ok\":true}'\nexit 0\n")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o700))?;
    }
    let plan = differential::Plan {
        go: fake,
        rust: exe,
        config: None,
    };
    let mut report = Report::default();
    record_differential(&mut report, &plan);
    let failed: Vec<_> = report
        .results
        .iter()
        .filter(|r| r.status == Status::Fail)
        .map(|r| r.id.as_str())
        .collect();
    // Commands the fake wrongly accepts (it exits 0 without touching the config) must be flagged.
    assert!(
        failed.contains(&"parity-unset-requires-confirm"),
        "failed: {failed:?}"
    );
    assert!(
        failed.contains(&"parity-invalid-enum-refused"),
        "failed: {failed:?}"
    );
    assert!(
        failed.contains(&"parity-set-overlays-allowed"),
        "failed: {failed:?}"
    );
    assert!(
        failed.contains(&"parity-credential-store-set"),
        "failed: {failed:?}"
    );
    // The Rust-fixes cases still pass and report that this "Go" reproduces the defects.
    assert!(
        report
            .results
            .iter()
            .any(|r| r.id == "rust-fixes-b1-source-signers-dots"
                && r.detail == "go-defect-reproduced")
    );
    Ok(())
}

// Proves: path resolution prefers HALIGWARD_VECTORS_DIR, then the runtime manifest dir, then the compile-time
// one, and never trusts a runtime directory that holds no vectors (HAR-02).
#[test]
fn path_resolution_prefers_runtime_over_compile_time() -> TestResult {
    use std::ffi::OsString;
    let ws = tempfile::tempdir()?;
    let vectors = ws.path().join("conformance/vectors");
    fs::create_dir_all(&vectors)?;
    fs::create_dir_all(ws.path().join("crates/haligward-core/src"))?;
    let manifest = ws.path().join("crates/haligward-conformance");
    let rt = Some(OsString::from(&manifest));
    assert_eq!(paths::resolve_vectors_dir(None, rt.clone()), vectors);
    let custom = tempfile::tempdir()?;
    assert_eq!(
        paths::resolve_vectors_dir(Some(custom.path().into()), rt.clone()),
        custom.path()
    );
    // An override that does not exist falls through to the runtime workspace.
    assert_eq!(
        paths::resolve_vectors_dir(Some("/nonexistent-example-dir".into()), rt.clone()),
        vectors
    );
    assert_eq!(paths::resolve_workspace_root(rt), ws.path());
    // A stale runtime manifest dir falls back to the compile-time workspace, which really has the vectors.
    let stale = Some(OsString::from(
        "/nonexistent-example/crates/haligward-conformance",
    ));
    let resolved = paths::resolve_vectors_dir(None, stale.clone());
    assert!(resolved.is_dir(), "{} must exist", resolved.display());
    assert!(
        paths::resolve_workspace_root(stale)
            .join("crates/haligward-core/src")
            .is_dir()
    );
    Ok(())
}

fn run_binary(dir: Option<&Path>) -> Result<(bool, Vec<String>), Box<dyn std::error::Error>> {
    let exe = probe_exe().ok_or("binary path unavailable")?;
    let mut command = Command::new(exe);
    command
        .arg("run")
        .env_remove("HALIGWARD_GO_CONFIGURATOR_BIN")
        .env_remove("HALIGWARD_RUST_CONFIGURATOR_BIN");
    match dir {
        Some(d) => command.env("HALIGWARD_VECTORS_DIR", d),
        None => command.env_remove("HALIGWARD_VECTORS_DIR"),
    };
    let out = command.output()?;
    let lines = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_owned)
        .collect();
    Ok((out.status.success(), lines))
}

// Proves: the binary exits 0, every VECTOR/SUMMARY line carries exactly one backend tag, and all three
// backends report a SUMMARY (HAR-06). Limit: gate 5 is reported SKIP because no Go binary is configured.
#[test]
fn binary_tags_every_vector_and_summary_line_with_a_backend() -> TestResult {
    let (ok, lines) = run_binary(None)?;
    let tagged = [
        "[backend=rust-core]",
        "[backend=differential-go]",
        "[backend=mock-providers]",
    ];
    let mut summaries = 0;
    for line in lines
        .iter()
        .filter(|l| l.starts_with("VECTOR") || l.starts_with("SUMMARY"))
    {
        assert_eq!(
            tagged.iter().filter(|t| line.contains(*t)).count(),
            1,
            "untagged line: {line}"
        );
        if line.starts_with("SUMMARY") {
            summaries += 1;
        }
    }
    assert!(
        lines
            .iter()
            .all(|l| l.starts_with("VECTOR") || l.starts_with("SUMMARY")),
        "unexpected stdout line"
    );
    assert_eq!(summaries, 3, "one SUMMARY per backend: {lines:?}");
    assert!(
        ok,
        "binary failed:\n{}",
        lines
            .iter()
            .filter(|l| l.contains("FAIL"))
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
    Ok(())
}

// Proves: one corrupted vector makes the binary exit non-zero and print a FAIL line for exactly that vector,
// while every other lane and vector still runs and reports (no stop at the first red lane).
#[test]
fn control_binary_reports_every_lane_when_one_vector_is_red() -> TestResult {
    let ctx = ctx();
    let dir = tempfile::tempdir()?;
    for file in paths::SUITE_FILES {
        let text = fs::read_to_string(ctx.vectors_dir.join(file))?;
        let text = if file == "dir036-rust-lean-parity.json" {
            let mut doc: serde_json::Value = serde_json::from_str(&text)?;
            let vector = doc
                .get_mut("vectors")
                .and_then(|v| v.as_array_mut())
                .and_then(|vs| {
                    vs.iter_mut().find(|v| {
                        v.get("id").and_then(|i| i.as_str()) == Some("ccj1-sorted-keys-nested")
                    })
                })
                .ok_or("control target vector not found")?;
            // Plant: pin an unsorted (wrong) canonical form for this vector.
            vector["canonical"] = serde_json::json!("{\"b\":1,\"a\":{\"c\":null,\"d\":[3,2,1]}}");
            serde_json::to_string(&doc)?
        } else {
            text
        };
        fs::write(dir.path().join(file), text)?;
    }
    let (ok, lines) = run_binary(Some(dir.path()))?;
    assert!(!ok, "a red vector must fail the run");
    let red: Vec<_> = lines.iter().filter(|l| l.contains("status=FAIL")).collect();
    assert_eq!(red.len(), 1, "exactly one red vector: {red:?}");
    assert!(red.iter().all(|l| l.contains("id=ccj1-sorted-keys-nested")));
    for backend in ["[backend=rust-core]", "[backend=mock-providers]"] {
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("SUMMARY") && l.contains(backend)),
            "{backend} lane did not run"
        );
    }
    Ok(())
}

// Proves: a vector that claims the wrong verdict is reported FAIL by the replay engine (so green means the
// claim matched), and a refusal pinned without a code is rejected as malformed rather than accepted.
#[test]
fn control_replay_detects_wrong_claims() -> TestResult {
    let ctx = ctx();
    let make = |expect: &str| -> Result<Suite, Box<dyn std::error::Error>> {
        let doc = format!(
            r#"{{"schema":"haligward-conformance-vectors/v1","suite":"control","description":"d","requirements":["X"],"vectors":[
            {{"id":"c1","refs":["X"],"kind":"core","op":"closure_budget","args":{{"nodes":257,"edges":0}},"expect":{expect}}}]}}"#
        );
        Ok(serde_json::from_str(&doc)?)
    };
    let right = replay_suite(
        &make(r#"{"verdict":"Close","code":"closure_budget_exceeded"}"#)?,
        &ctx,
    );
    assert_eq!(right.passed(), 1);
    for wrong in [
        r#"{"verdict":"Admit"}"#,
        r#"{"verdict":"Refuse","code":"closure_budget_exceeded"}"#,
        r#"{"verdict":"Close","code":"other"}"#,
        r#"{"verdict":"Close"}"#,
    ] {
        let report = replay_suite(&make(wrong)?, &ctx);
        assert_eq!(report.failed(), 1, "claim {wrong} must fail");
    }
    let unknown_op = vectors::Vector {
        id: "u".into(),
        refs: vec!["X".into()],
        case: serde_json::from_str(r#"{"kind":"core","op":"no_such_op","args":{}}"#)?,
    };
    assert!(replay_case(&unknown_op, &ctx).is_err());
    Ok(())
}

// Proves: a suite with duplicate JSON keys, a duplicate vector id, a wrong schema tag or an unknown case kind
// is refused at load time instead of being replayed leniently.
#[test]
fn control_vector_loader_is_strict() -> TestResult {
    let dir = tempfile::tempdir()?;
    let write = |name: &str, body: &str| -> Result<PathBuf, Box<dyn std::error::Error>> {
        let p = dir.path().join(name);
        fs::write(&p, body)?;
        Ok(p)
    };
    let head = r#""schema":"haligward-conformance-vectors/v1","suite":"s","description":"d","requirements":["X"]"#;
    let v = r#"{"id":"a","refs":["X"],"kind":"core","op":"cycle","args":{"emitted":1,"total":1}}"#;
    assert!(
        vectors::load_suite(&write("ok.json", &format!("{{{head},\"vectors\":[{v}]}}"))?).is_ok(),
        "control: valid suite loads"
    );
    assert!(
        vectors::load_suite(&write(
            "dupkey.json",
            &format!("{{{head},\"suite\":\"t\",\"vectors\":[{v}]}}")
        )?)
        .is_err()
    );
    assert!(
        vectors::load_suite(&write(
            "dupid.json",
            &format!("{{{head},\"vectors\":[{v},{v}]}}")
        )?)
        .is_err()
    );
    assert!(
        vectors::load_suite(&write(
            "schema.json",
            &format!(
                "{{{},\"vectors\":[]}}",
                head.replace("vectors/v1", "vectors/v9")
            )
        )?)
        .is_err()
    );
    let unknown = v.replace("\"core\"", "\"teleport\"");
    assert!(
        vectors::load_suite(&write(
            "kind.json",
            &format!("{{{head},\"vectors\":[{unknown}]}}")
        )?)
        .is_err()
    );
    let norefs = v.replace("\"refs\":[\"X\"]", "\"refs\":[]");
    assert!(
        vectors::load_suite(&write(
            "refs.json",
            &format!("{{{head},\"vectors\":[{norefs}]}}")
        )?)
        .is_err()
    );
    Ok(())
}
