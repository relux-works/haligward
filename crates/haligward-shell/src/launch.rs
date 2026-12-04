//! Declarative seat persistence and pure runtime-provider wire helpers.
#![forbid(unsafe_code)]
use crate::{
    homes::CATALOG,
    profiles::{ProfileError, atomic_write, read_file, reject_symlinks},
};
use haligward_wire::{
    config::MachineConfig,
    ident::{HarnessExt, ProfileId},
    json_ccj,
    providers_wire::{DriftReport, LaunchCompileRequest, LaunchSpec, RuntimeSnapshot},
};
use serde_json::Value;
use std::{
    fs,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone)]
pub struct SeatStore {
    pub sanctuary_home: PathBuf,
}
impl SeatStore {
    pub fn new(sanctuary_home: impl Into<PathBuf>) -> Self {
        Self { sanctuary_home: sanctuary_home.into() }
    }
    /// First existing sanctuary wins; new seats default to the current name.
    /// An inaccessible tier closes discovery rather than silently falling back.
    pub fn discover_from(operator_home: &Path) -> Result<Self, ProfileError> {
        for name in [".haligward", ".archon", ".curator"] {
            let candidate = operator_home.join(name).join("sanctuary");
            reject_symlinks(&candidate)?;
            match fs::metadata(&candidate) {
                Ok(m) if m.is_dir() => return Ok(Self::new(candidate)),
                Ok(_) => return Err(ProfileError::Invalid("sanctuary is not a directory")),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(Self::new(operator_home.join(".haligward/sanctuary")))
    }
    fn path(&self, seat: &str, file: &str) -> Result<PathBuf, ProfileError> {
        ProfileId::parse(seat)?;
        if seat.len() > 64 || seat.contains("..") {
            return Err(ProfileError::Invalid("seat name"));
        }
        Ok(self.sanctuary_home.join("sessions").join(seat).join(file))
    }
    pub fn write_launch(&self, spec: &LaunchSpec) -> Result<(), ProfileError> {
        spec.validate()?;
        atomic_write(&self.path(&spec.seat, "launch.json")?, &json_ccj::canonical(spec)?)
    }
    pub fn read_launch(&self, seat: &str) -> Result<LaunchSpec, ProfileError> {
        let spec = LaunchSpec::parse(&read_file(&self.path(seat, "launch.json")?)?)?;
        if spec.seat != seat {
            return Err(ProfileError::Invalid("launch seat mismatch"));
        }
        Ok(spec)
    }
    pub fn write_runtime(&self, snapshot: &RuntimeSnapshot) -> Result<(), ProfileError> {
        let bytes = json_ccj::canonical(snapshot)?;
        RuntimeSnapshot::parse(&bytes)?;
        atomic_write(&self.path(&snapshot.seat, "runtime.json")?, &bytes)
    }
    pub fn read_runtime(&self, seat: &str) -> Result<RuntimeSnapshot, ProfileError> {
        let runtime = RuntimeSnapshot::parse(&read_file(&self.path(seat, "runtime.json")?)?)?;
        if runtime.seat != seat {
            return Err(ProfileError::Invalid("runtime seat mismatch"));
        }
        Ok(runtime)
    }
}
fn cell(value: &str) -> String {
    value.replace('|', "\\|").replace(['\r', '\n'], " ")
}
fn strings(value: Option<&Value>) -> String {
    value
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(cell)
        .collect::<Vec<_>>()
        .join(", ")
}
fn enabled_runtime<'a>(config: &'a Value, name: &str) -> Option<&'a Value> {
    config.get("runtimes")?.get(name).filter(|runtime| runtime.get("enabled").and_then(Value::as_bool) == Some(true))
}
/// SPEC-010 inventory and tier routing, rendered without provider execution.
pub fn render_runtime_guide(config: &MachineConfig) -> String {
    let mut out = String::from(
        "# Haligward Host Runtime Guide\n\n| Harness | Model | Reasoning efforts | Credential store | Tiers |\n| --- | --- | --- | --- | --- |\n",
    );
    let raw = config.raw();
    for h in CATALOG {
        let name = h.canonical();
        let Some(runtime) = enabled_runtime(raw, name) else {
            continue;
        };
        let runtime = Some(runtime);
        let credential = raw
            .get("environments")
            .and_then(|v| v.get("credential_store"))
            .and_then(|v| v.get("*"))
            .and_then(|v| v.get(name))
            .and_then(Value::as_str)
            .or_else(|| runtime.and_then(|v| v.get("credential_store")).and_then(Value::as_str))
            .unwrap_or("native");
        let models = runtime.and_then(|v| v.get("allowed_models")).and_then(Value::as_array);
        if let Some(models) = models.filter(|a| !a.is_empty()) {
            for model in models {
                out.push_str(&format!(
                    "| {name} | {} | {} | {credential} | {} |\n",
                    cell(model.get("id").and_then(Value::as_str).unwrap_or("")),
                    strings(model.get("reasoning")),
                    strings(model.get("tiers"))
                ));
            }
        } else {
            out.push_str(&format!("| {name} | native default | native default | {credential} | — |\n"));
        }
    }
    out.push_str("\n## Tier routing\n\n| Tier | Harness / model |\n| --- | --- |\n");
    for tier in ["lead", "flagship", "heavy", "mid", "fast"] {
        let mut routes = Vec::new();
        for h in CATALOG {
            let name = h.canonical();
            let Some(runtime) = enabled_runtime(raw, name) else {
                continue;
            };
            let runtime = Some(runtime);
            for model in runtime.and_then(|v| v.get("allowed_models")).and_then(Value::as_array).into_iter().flatten() {
                if model
                    .get("tiers")
                    .and_then(Value::as_array)
                    .is_some_and(|a| a.iter().any(|v| v.as_str() == Some(tier)))
                {
                    routes.push(format!("{name} / {}", cell(model.get("id").and_then(Value::as_str).unwrap_or(""))));
                }
            }
        }
        out.push_str(&format!(
            "| {tier} | {} |\n",
            if routes.is_empty() { "unassigned".into() } else { routes.join(", ") }
        ));
    }
    out
}
/// Explicit caller overrides remain wire data. Runtime providers compile them;
/// session hosts consume the result through their own declared provider role.
pub fn build_launch_compile_request(
    spec: LaunchSpec,
    runtime: Option<RuntimeSnapshot>,
    env_id: Option<String>,
    home: Option<String>,
    work_dir: Option<String>,
) -> LaunchCompileRequest {
    LaunchCompileRequest {
        spec: Some(spec),
        runtime,
        env_id,
        home,
        work_dir,
        fallback_cwd: None,
        model: None,
        effort: None,
        permission_mode: None,
        r#continue: None,
        resume_id: None,
        native_args: None,
        context: None,
        env: None,
        tool_release: None,
        banner_mode: None,
    }
}
pub fn render_drift_report(report: &DriftReport) -> String {
    let mut out = format!(
        "Runtime drift: {} ({} errors, {} warnings)\nChecked: {}\n",
        if report.healthy { "healthy" } else { "unhealthy" },
        report.error_count,
        report.warn_count,
        cell(&report.checked_at)
    );
    for harness in report.harnesses.iter().flatten() {
        out.push_str(&format!("{}: {:?}\n", cell(&harness.system), harness.status));
        for finding in harness.findings.iter().flatten() {
            out.push_str(&format!("- {}: {}\n", cell(&finding.code), cell(&finding.detail)));
            if let Some(hint) = &finding.hint {
                out.push_str(&format!("  Hint: {}\n", cell(hint)));
            }
        }
    }
    out
}
