//! Gate 5: optional live Go-vs-Rust configurator differential.
//!
//! Enabled only when both `HALIGWARD_GO_CONFIGURATOR_BIN` and
//! `HALIGWARD_RUST_CONFIGURATOR_BIN` are set. Identical `q` / `m` commands run
//! against private clones of the same config on both binaries.
use serde_json::{Value, json};
use std::{
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

pub const GO_ENV: &str = "HALIGWARD_GO_CONFIGURATOR_BIN";
pub const RUST_ENV: &str = "HALIGWARD_RUST_CONFIGURATOR_BIN";
pub const CONFIG_ENV: &str = "HALIGWARD_CLONED_CONFIG_PATH";

#[derive(Debug, Clone)]
pub struct Plan {
    pub go: PathBuf,
    pub rust: PathBuf,
    /// Real config cloned for the parity cases; a synthetic v12 config otherwise.
    pub config: Option<PathBuf>,
}

/// Reads the plan from explicit values (testable without touching the environment).
pub fn plan_from(
    go: Option<OsString>,
    rust: Option<OsString>,
    config: Option<OsString>,
) -> Option<Plan> {
    let go = go.filter(|v| !v.is_empty())?;
    let rust = rust.filter(|v| !v.is_empty())?;
    Some(Plan {
        go: PathBuf::from(go),
        rust: PathBuf::from(rust),
        config: config.filter(|v| !v.is_empty()).map(PathBuf::from),
    })
}

pub fn plan_from_env() -> Option<Plan> {
    plan_from(
        std::env::var_os(GO_ENV),
        std::env::var_os(RUST_ENV),
        std::env::var_os(CONFIG_ENV),
    )
}

#[derive(Clone, Copy)]
enum Baseline {
    Cloned,
    V12,
}

type Check = fn(&Run) -> Result<(), String>;

enum Expectation {
    /// Exit classification and post-state must be identical.
    Parity,
    /// As `Parity`, except that the `runtimes.<harness>.credential_store` mirror is compared
    /// separately: Rust keeps it equal to the single `environments.credential_store` authority
    /// (`B22`), while Go writes only the authority.
    ParityModuloMirror,
    /// Rust must be correct; Go's behaviour is reported, not required.
    RustFixes(Check),
}

struct DiffCase {
    id: &'static str,
    refs: &'static str,
    baseline: Baseline,
    /// Each step is the argument list after `--config <clone>`.
    steps: &'static [&'static [&'static str]],
    expectation: Expectation,
}

#[derive(Debug)]
pub struct Run {
    pub codes: Vec<i32>,
    pub config: Option<Value>,
    pub baseline: Value,
}

const SOURCE: &str = "github.com/example-org/repo";

fn synthetic_v12() -> Value {
    json!({"schema_version": 12, "skills_root": "skills", "projects": {}})
}

const CASES: [DiffCase; 8] = [
    DiffCase {
        id: "parity-status",
        refs: "CONF-006",
        baseline: Baseline::Cloned,
        steps: &[&["q", "status()", "--format", "json"]],
        expectation: Expectation::Parity,
    },
    DiffCase {
        id: "parity-set-overlays-allowed",
        refs: "CONF-006",
        baseline: Baseline::Cloned,
        steps: &[&[
            "m",
            "set_env(knob=\"overlays_allowed\", value=true)",
            "--format",
            "json",
        ]],
        expectation: Expectation::Parity,
    },
    DiffCase {
        id: "parity-unset-requires-confirm",
        refs: "CONF-006",
        baseline: Baseline::Cloned,
        steps: &[&[
            "m",
            "unset_env(knob=\"overlays_allowed\")",
            "--format",
            "json",
        ]],
        expectation: Expectation::Parity,
    },
    DiffCase {
        id: "parity-invalid-enum-refused",
        refs: "CONF-006",
        baseline: Baseline::Cloned,
        steps: &[&[
            "m",
            "set_env(knob=\"security_posture\", value=\"banana\")",
            "--format",
            "json",
        ]],
        expectation: Expectation::Parity,
    },
    DiffCase {
        id: "parity-credential-store-set",
        refs: "CONF-006,B22",
        baseline: Baseline::Cloned,
        steps: &[&[
            "m",
            "set_credential_store(harness=\"codex\", store=\"file\")",
            "--format",
            "json",
        ]],
        expectation: Expectation::ParityModuloMirror,
    },
    DiffCase {
        id: "rust-fixes-b1-source-signers-dots",
        refs: "B1,B1a,B1b",
        baseline: Baseline::V12,
        steps: &[&[
            "m",
            "set_env(knob=\"source_signers.github.com/example-org/repo\", value=[{type:\"gpg\", fingerprint:\"0123456789ABCDEF0123456789ABCDEF01234567\"}])",
            "--format",
            "json",
        ]],
        expectation: Expectation::RustFixes(check_b1),
    },
    DiffCase {
        id: "rust-fixes-b2-schema-monotone",
        refs: "B2",
        baseline: Baseline::V12,
        steps: &[&[
            "m",
            "set_credential_store(harness=\"codex\", store=\"file\")",
            "--format",
            "json",
        ]],
        expectation: Expectation::RustFixes(check_b2),
    },
    DiffCase {
        id: "rust-fixes-b7-dry-run-parity",
        refs: "B7",
        baseline: Baseline::V12,
        steps: &[
            &[
                "m",
                "set_env(knob=\"require_source_signers\", value=\"banana\")",
                "--dry-run",
                "--format",
                "json",
            ],
            &[
                "m",
                "set_env(knob=\"require_source_signers\", value=\"banana\")",
                "--format",
                "json",
            ],
        ],
        expectation: Expectation::RustFixes(check_b7),
    },
];

fn check_b1(run: &Run) -> Result<(), String> {
    let config = run.config.as_ref().ok_or("no config after the command")?;
    if run.codes.first() != Some(&0) {
        return Err(format!("exit codes {:?}", run.codes));
    }
    let signers = config
        .pointer("/environments/source_signers")
        .and_then(Value::as_object);
    let keyed = signers.is_some_and(|m| m.contains_key(SOURCE) && m.len() == 1);
    if keyed {
        Ok(())
    } else {
        Err(format!(
            "source_signers is not keyed by {SOURCE}: {signers:?}"
        ))
    }
}

fn check_b2(run: &Run) -> Result<(), String> {
    let config = run.config.as_ref().ok_or("no config after the command")?;
    let schema = config.get("schema_version").and_then(Value::as_u64);
    if run.codes.first() == Some(&0) && schema == Some(12) {
        Ok(())
    } else {
        Err(format!(
            "schema_version {schema:?} after codes {:?}",
            run.codes
        ))
    }
}

fn check_b7(run: &Run) -> Result<(), String> {
    let both_refused = run.codes.len() == 2 && run.codes.iter().all(|c| *c != 0);
    let untouched = run.config.as_ref() == Some(&run.baseline);
    if both_refused && untouched {
        Ok(())
    } else {
        Err(format!(
            "dry-run/apply codes {:?}, config untouched: {untouched}",
            run.codes
        ))
    }
}

fn normalise(text: &str, home: &Path) -> Result<Value, String> {
    let replaced = text.replace(&home.to_string_lossy().into_owned(), "<HOME>");
    serde_json::from_str(&replaced).map_err(|e| format!("config is not JSON after the run: {e}"))
}

fn execute(binary: &Path, case: &DiffCase, plan: &Plan) -> Result<Run, String> {
    let home = crate::sandbox::temp_dir()?;
    let clone = home.path().join("config.json");
    let baseline_value = match (case.baseline, &plan.config) {
        (Baseline::Cloned, Some(path)) => {
            let text = fs::read_to_string(path).map_err(|e| format!("{CONFIG_ENV}: {e}"))?;
            serde_json::from_str(&text).map_err(|e| format!("{CONFIG_ENV} is not JSON: {e}"))?
        }
        (Baseline::Cloned, None) | (Baseline::V12, _) => synthetic_v12(),
    };
    let bytes = serde_json::to_vec(&baseline_value).map_err(|e| e.to_string())?;
    fs::write(&clone, &bytes).map_err(|e| format!("clone config: {e}"))?;
    let mut codes = Vec::new();
    for step in case.steps {
        let output = Command::new(binary)
            .arg("--config")
            .arg(&clone)
            .args(*step)
            .env_clear()
            .env("HOME", home.path())
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("spawn {}: {e}", binary.display()))?;
        codes.push(output.status.code().unwrap_or(-1));
    }
    let text = fs::read_to_string(&clone).map_err(|e| format!("read clone: {e}"))?;
    let baseline = normalise(&String::from_utf8_lossy(&bytes), home.path())?;
    Ok(Run {
        codes,
        config: Some(normalise(&text, home.path())?),
        baseline,
    })
}

/// Splits the credential mirror off a config: `(config without mirror, mirror values by harness)`.
type Mirrored = (Option<Value>, Vec<(String, Value)>);

fn take_mirror(config: Option<Value>) -> Mirrored {
    let Some(mut config) = config else {
        return (None, Vec::new());
    };
    let mut mirror = Vec::new();
    let mut emptied = false;
    if let Some(runtimes) = config.get_mut("runtimes").and_then(Value::as_object_mut) {
        for (harness, entry) in runtimes.iter_mut() {
            if let Some(store) = entry
                .as_object_mut()
                .and_then(|o| o.remove("credential_store"))
            {
                mirror.push((harness.clone(), store));
            }
        }
        runtimes.retain(|_, entry| entry.as_object().is_none_or(|o| !o.is_empty()));
        emptied = runtimes.is_empty();
    }
    if emptied && let Some(root) = config.as_object_mut() {
        root.remove("runtimes");
    }
    (Some(config), mirror)
}

/// Rust's mirror must equal the authority for every harness it mirrors, and must not be absent.
fn check_mirror(rust: &Mirrored) -> Result<(), String> {
    let config = rust.0.as_ref().ok_or("no config after the command")?;
    if rust.1.is_empty() {
        return Err("Rust wrote no runtime credential mirror".into());
    }
    for (harness, store) in &rust.1 {
        let authority = config.pointer(&format!("/environments/credential_store/*/{harness}"));
        if authority != Some(store) {
            return Err(format!(
                "mirror for {harness} ({store}) differs from the authority {authority:?}"
            ));
        }
    }
    Ok(())
}

fn classify(codes: &[i32]) -> Vec<bool> {
    codes.iter().map(|c| *c == 0).collect()
}

/// Runs every case; each `(id, refs, result)` is one differential vector.
pub fn run(plan: &Plan) -> Vec<(String, String, Result<String, String>)> {
    CASES
        .iter()
        .map(|case| {
            let outcome = (|| -> Result<String, String> {
                let rust = execute(&plan.rust, case, plan).map_err(|e| format!("rust: {e}"))?;
                let go = execute(&plan.go, case, plan).map_err(|e| format!("go: {e}"))?;
                match &case.expectation {
                    Expectation::Parity => {
                        if classify(&rust.codes) != classify(&go.codes) {
                            return Err(format!(
                                "exit status differs: go {:?} vs rust {:?}",
                                go.codes, rust.codes
                            ));
                        }
                        if rust.config != go.config {
                            return Err("post-state config differs between Go and Rust".into());
                        }
                        Ok(String::new())
                    }
                    Expectation::ParityModuloMirror => {
                        if classify(&rust.codes) != classify(&go.codes) {
                            return Err(format!(
                                "exit status differs: go {:?} vs rust {:?}",
                                go.codes, rust.codes
                            ));
                        }
                        let (rust_mirror, go_mirror) =
                            (take_mirror(rust.config), take_mirror(go.config));
                        if rust_mirror.0 != go_mirror.0 {
                            return Err("post-state config differs between Go and Rust".into());
                        }
                        check_mirror(&rust_mirror)?;
                        Ok(String::new())
                    }
                    Expectation::RustFixes(check) => {
                        check(&rust).map_err(|e| format!("rust does not fix the defect: {e}"))?;
                        let go_note = match check(&go) {
                            Ok(()) => "go-also-correct",
                            Err(_) => "go-defect-reproduced",
                        };
                        Ok(go_note.to_owned())
                    }
                }
            })();
            (case.id.to_owned(), case.refs.to_owned(), outcome)
        })
        .collect()
}
