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
    /// All writes use this current-tier root.
    pub sanctuary_home: PathBuf,
    read_roots: Vec<PathBuf>,
    write_root: PathBuf,
}
impl SeatStore {
    pub fn new(sanctuary_home: impl Into<PathBuf>) -> Self {
        let requested = sanctuary_home.into();
        // Normalize even explicit nested legacy paths to the current tier.
        // Choosing the outermost tier prevents a .haligward nested in .archon.
        let home = requested
            .ancestors()
            .filter(|path| {
                path.file_name().is_some_and(|name| {
                    [".haligward", ".archon", ".curator"].iter().any(|tier| name == *tier)
                })
            })
            .last()
            .and_then(Path::parent)
            .map(Path::to_owned)
            .unwrap_or_else(|| requested.clone());
        let write_root = home.join(".haligward/sanctuary");
        Self {
            sanctuary_home: write_root.clone(),
            write_root,
            read_roots: [".haligward", ".archon", ".curator"]
                .iter()
                .map(|name| home.join(name).join("sanctuary"))
                .collect(),
        }
    }
    /// Reads try the current tier, then both read-only legacy tiers.
    /// Writes always land under .haligward, even when only a legacy tier exists.
    pub fn discover_from(operator_home: &Path) -> Result<Self, ProfileError> {
        let read_roots: Vec<_> = [".haligward", ".archon", ".curator"]
            .iter()
            .map(|name| operator_home.join(name).join("sanctuary"))
            .collect();
        for candidate in &read_roots {
            reject_symlinks(candidate)?;
            match fs::metadata(candidate) {
                Ok(m) if m.is_dir() => break,
                Ok(_) => return Err(ProfileError::Invalid("sanctuary is not a directory")),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(Self::new(operator_home.join(".haligward/sanctuary")))
    }
    fn read(&self, seat: &str, file: &str) -> Result<Vec<u8>, ProfileError> {
        let relative = self
            .path(seat, file)?
            .strip_prefix(&self.write_root)
            .map_err(|_| ProfileError::Invalid("seat path"))?
            .to_owned();
        for root in &self.read_roots {
            match read_file(&root.join(&relative)) {
                Ok(bytes) => return Ok(bytes),
                Err(ProfileError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        Err(std::io::Error::from(std::io::ErrorKind::NotFound).into())
    }
    fn path(&self, seat: &str, file: &str) -> Result<PathBuf, ProfileError> {
        ProfileId::parse(seat)?;
        if seat.len() > 64 || seat.contains("..") {
            return Err(ProfileError::Invalid("seat name"));
        }
        Ok(self.write_root.join("sessions").join(seat).join(file))
    }
    pub fn write_launch(&self, spec: &LaunchSpec) -> Result<(), ProfileError> {
        spec.validate()?;
        atomic_write(&self.path(&spec.seat, "launch.json")?, &json_ccj::canonical(spec)?)
    }
    pub fn read_launch(&self, seat: &str) -> Result<LaunchSpec, ProfileError> {
        let spec = LaunchSpec::parse(&self.read(seat, "launch.json")?)?;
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
        let runtime = RuntimeSnapshot::parse(&self.read(seat, "runtime.json")?)?;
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
    config
        .get("runtimes")?
        .get(name)
        .filter(|runtime| runtime.get("enabled").and_then(Value::as_bool) == Some(true))
}
/// SPEC-010 inventory and tier routing, rendered without provider execution.
pub fn render_runtime_guide(config: &MachineConfig) -> String {
    render_runtime_guide_for_profile(config, None)
}
/// Apply wildcard credentials first, then the selected profile override.
pub fn render_runtime_guide_for_profile(config: &MachineConfig, profile: Option<&str>) -> String {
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
        let selected =
            profile.or_else(|| raw.pointer("/environments/current_profile").and_then(Value::as_str));
        let stores = crate::profiles::credential_stores(config, selected.unwrap_or(""));
        let credential = cell(
            stores
                .get(name)
                .map(String::as_str)
                .or_else(|| runtime.and_then(|v| v.get("credential_store")).and_then(Value::as_str))
                .unwrap_or("native"),
        );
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
            for model in
                runtime.and_then(|v| v.get("allowed_models")).and_then(Value::as_array).into_iter().flatten()
            {
                if model
                    .get("tiers")
                    .and_then(Value::as_array)
                    .is_some_and(|a| a.iter().any(|v| v.as_str() == Some(tier)))
                {
                    routes.push(format!(
                        "{name} / {}",
                        cell(model.get("id").and_then(Value::as_str).unwrap_or(""))
                    ));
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
/// Providers own extensions.claude_auth policy, credential provisioning and
/// environment/argv scrubbing. None here means no caller overrides, never an
/// instruction to inherit ambient credentials or pass unsanitized native args.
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
