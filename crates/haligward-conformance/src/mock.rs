//! Gate 2: executable mock providers for all five roles behind `ProviderRunner`.
use crate::{
    outcome::{Expect, check_outcome, outcome},
    probe,
    sandbox::{temp_dir, write_file},
    shell_cases::store_at,
};
use haligward_core::{Harness, ProviderRole};
use haligward_shell::{
    config_store::{ConfigOp, ConfigStore},
    providers::ProviderRunner,
};
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use tempfile::TempDir;

/// `(role, mock executable, protocol identifier)`.
pub const ROLES: [(ProviderRole, &str, &str); 5] = [
    (
        ProviderRole::RuntimeProvider,
        "figantheon",
        "runtime-provider/v1",
    ),
    (ProviderRole::SessionHost, "figantuary", "session-host/v1"),
    (ProviderRole::SeatProvider, "figaseat", "seat-provider/v1"),
    (
        ProviderRole::CapabilityProxy,
        "figaproxy",
        "capability-proxy/v1",
    ),
    (ProviderRole::EgressFirewall, "figafw", "egress-firewall/v1"),
];

/// Every scenario Gate 2 executes; JSON vectors may only name these.
pub const SCENARIOS: [&str; 9] = [
    "five_roles",
    "disabled_roles",
    "env_override_hardened",
    "overflow_stdout",
    "overflow_stderr",
    "exact_cap_accepted",
    "allowlist",
    "wrong_protocol",
    "config_error_closes",
];

pub struct Lab {
    pub temp: TempDir,
    pub store: ConfigStore,
}

impl Lab {
    pub fn new() -> Result<Self, String> {
        let temp = temp_dir()?;
        let store = store_at(temp.path());
        Ok(Self { temp, store })
    }

    pub fn script(&self, name: &str, body: &str) -> Result<String, String> {
        let path = self.temp.path().join(name);
        fs::write(&path, format!("#!/bin/sh\n{body}\n"))
            .map_err(|e| format!("script {name}: {e}"))?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
        Ok(path.to_string_lossy().into_owned())
    }

    pub fn register(&self, role: ProviderRole, entry: Value) -> Result<(), String> {
        let entry = serde_json::from_value(entry).map_err(|e| format!("entry: {e}"))?;
        self.store
            .apply_edit(ConfigOp::SetProvider(role, entry), false)
            .map(|_| ())
            .map_err(|e| format!("register: {}", e.code()))
    }

    pub fn runner(&self) -> ProviderRunner {
        ProviderRunner::new(self.store.clone())
    }
}

fn echo_script(proto: &str, role: &str) -> String {
    format!(
        "n=$(cat | wc -c | tr -d ' ')\nprintf '{{\"protocol\":\"%s\",\"role\":\"%s\",\"argv\":\"%s\",\"stdin_bytes\":%s}}' '{proto}' '{role}' \"$*\" \"$n\""
    )
}

fn refusal<T: std::fmt::Debug, E: crate::outcome::Coded>(
    r: Result<T, E>,
    verdict: &str,
    code: &str,
) -> Result<(), String> {
    check_outcome(
        &outcome(&r),
        &Expect {
            verdict: verdict.into(),
            code: Some(code.into()),
            value: None,
        },
    )
}

fn five_roles() -> Result<(), String> {
    let lab = Lab::new()?;
    for (role, exe, proto) in ROLES {
        let path = lab.script(exe, &echo_script(proto, exe))?;
        lab.register(role, json!({"executable": path, "timeout_seconds": 10}))?;
        let args = vec!["status".to_owned(), "--probe".to_owned()];
        let input = b"conformance-input";
        let answer = lab
            .runner()
            .invoke_role(role, &args, input)
            .map_err(|e| format!("{exe}: {}", e.code()))?;
        let want = json!({"protocol": proto, "role": exe, "argv": "status --probe", "stdin_bytes": input.len()});
        if answer != want {
            return Err(format!("{exe}: envelope {answer} != {want}"));
        }
    }
    // The typed runtime-provider surface accepts the same executable.
    let runtime = lab
        .runner()
        .runtime_capabilities(Some(Harness::CodexCli))
        .map_err(|e| e.code().to_owned())?;
    if runtime.get("protocol") != Some(&json!("runtime-provider/v1")) {
        return Err("runtime provider envelope lost its protocol".into());
    }
    Ok(())
}

fn disabled_roles() -> Result<(), String> {
    let lab = Lab::new()?;
    for (role, exe, proto) in ROLES {
        let path = lab.script(exe, &echo_script(proto, exe))?;
        lab.register(role, json!({"executable": path, "enabled": false}))?;
        refusal(
            lab.runner().invoke_role(role, &[], &[]),
            "Refuse",
            "provider_disabled",
        )?;
        // Positive control: re-enabling the same executable works, so the refusal is not blanket.
        lab.register(role, json!({"executable": path, "enabled": true}))?;
        lab.runner()
            .invoke_role(role, &[], &[])
            .map_err(|e| format!("{exe} re-enabled: {}", e.code()))?;
    }
    Ok(())
}

fn overflow(stream: &str) -> Result<(), String> {
    let lab = Lab::new()?;
    let redirect = if stream == "stderr" { " >&2" } else { "" };
    let path = lab.script("overflow", &format!("head -c 1048577 /dev/zero{redirect}"))?;
    lab.register(
        ProviderRole::RuntimeProvider,
        json!({"executable": path, "timeout_seconds": 10}),
    )?;
    refusal(
        lab.runner()
            .invoke_role(ProviderRole::RuntimeProvider, &[], &[]),
        "Close",
        "provider_response_overflow",
    )
}

fn exact_cap() -> Result<(), String> {
    let lab = Lab::new()?;
    let path = lab.script(
        "cap",
        "printf '{}'; head -c 1048574 /dev/zero | tr '\\000' ' '",
    )?;
    lab.register(
        ProviderRole::SessionHost,
        json!({"executable": path, "timeout_seconds": 10}),
    )?;
    let value = lab
        .runner()
        .invoke_role(ProviderRole::SessionHost, &[], &[])
        .map_err(|e| e.code().to_owned())?;
    if value == json!({}) {
        Ok(())
    } else {
        Err("exactly 1 MiB must be accepted unchanged".into())
    }
}

fn wrong_protocol() -> Result<(), String> {
    let lab = Lab::new()?;
    let path = lab.script("wrong", "printf '%s' '{\"protocol\":\"wrong/v1\"}'")?;
    lab.register(
        ProviderRole::RuntimeProvider,
        json!({"executable": path, "timeout_seconds": 10}),
    )?;
    refusal(
        lab.runner().runtime_capabilities(None),
        "Close",
        "provider_invalid_response",
    )
}

fn config_error() -> Result<(), String> {
    let lab = Lab::new()?;
    write_file(lab.temp.path(), ".haligward/config.json", b"{broken")?;
    refusal(
        lab.runner().resolve(ProviderRole::RuntimeProvider, None),
        "Close",
        "config_unavailable",
    )
}

/// Spawns this crate's binary as a probe with a controlled environment.
fn spawn_probe(
    probe_exe: &Path,
    mode: &str,
    root: &Path,
    env: &[(&str, &str)],
) -> Result<crate::outcome::Outcome, String> {
    let mut command = Command::new(probe_exe);
    command
        .args(["probe", mode])
        .arg(root)
        .env_clear()
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(path) = std::env::var_os("PATH") {
        command.env("PATH", path);
    }
    for (k, v) in env {
        command.env(k, v);
    }
    let output = command
        .output()
        .map_err(|e| format!("spawn {}: {e}", probe_exe.display()))?;
    if !output.status.success() {
        return Err(format!(
            "probe exited {:?}: {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    probe::parse_line(&String::from_utf8_lossy(&output.stdout))
}

fn seed_posture(root: &Path, posture: &str) -> Result<(), String> {
    let doc = json!({"schema_version":12,"skills_root":"skills","projects":{},"security_posture":posture});
    write_file(
        root,
        ".haligward/config.json",
        &serde_json::to_vec(&doc).map_err(|e| e.to_string())?,
    )
}

fn expect_probe(
    exe: &Path,
    mode: &str,
    root: &Path,
    env: &[(&str, &str)],
    want: &Expect,
    label: &str,
) -> Result<(), String> {
    let got = spawn_probe(exe, mode, root, env)?;
    check_outcome(&got, want).map_err(|e| format!("{label}: {e}"))
}

fn refusal_expect(verdict: &str, code: &str) -> Expect {
    Expect {
        verdict: verdict.into(),
        code: Some(code.into()),
        value: None,
    }
}

/// `B10` / `B12`: environment overrides of policy and provider.
///
/// * `HALIGWARD_RUNTIME_PROVIDER` is refused under hardened posture and tolerated under
///   permissive posture (the permissive override is the positive control).
/// * A nonempty `HALIGWARD_SYSTEM_CONFIG` whose target is not a trusted system file
///   closes with `policy_path_untrusted` under every posture: an environment variable
///   can never swap in, or drop, the system policy.
fn env_override(probe_exe: Option<&Path>) -> Result<(), String> {
    let exe = probe_exe.ok_or("probe executable unavailable")?;
    let hardened = temp_dir()?;
    seed_posture(hardened.path(), "hardened")?;
    let permissive = temp_dir()?;
    seed_posture(permissive.path(), "permissive")?;
    let admit = Expect::default();

    let provider = "HALIGWARD_RUNTIME_PROVIDER";
    expect_probe(
        exe,
        "provider_override",
        hardened.path(),
        &[(provider, "/tmp/ignored-example")],
        &refusal_expect("Refuse", "provider_env_override_refused"),
        "provider override under hardened",
    )?;
    expect_probe(
        exe,
        "provider_override",
        permissive.path(),
        &[(provider, "example-provider")],
        &admit,
        "provider override under permissive",
    )?;
    expect_probe(
        exe,
        "provider_override",
        hardened.path(),
        &[],
        &admit,
        "provider override absent",
    )?;

    let system = "HALIGWARD_SYSTEM_CONFIG";
    let untrusted = refusal_expect("Close", "policy_path_untrusted");
    for (posture, root) in [("hardened", &hardened), ("permissive", &permissive)] {
        expect_probe(
            exe,
            "system_config",
            root.path(),
            &[(system, "/tmp/ignored-example")],
            &untrusted,
            &format!("{system} to an absent path under {posture}"),
        )?;
    }
    // Positive control: without the variable the same homes load.
    for (posture, root) in [("hardened", &hardened), ("permissive", &permissive)] {
        expect_probe(
            exe,
            "system_config",
            root.path(),
            &[],
            &admit,
            &format!("{system} absent under {posture}"),
        )?;
    }
    // An empty value is "not set", so it must not close.
    expect_probe(
        exe,
        "system_config",
        hardened.path(),
        &[(system, "")],
        &admit,
        &format!("{system} empty"),
    )
}

fn allowlist(probe_exe: Option<&Path>) -> Result<(), String> {
    let exe = probe_exe.ok_or("probe executable unavailable")?;
    let lab = Lab::new()?;
    let path = lab.script(
        "figantuary",
        "test -z \"${EXAMPLE_SECRET_SENTINEL+x}\" || exit 8\ntest \"$STATIC_SETTING\" = example || exit 9\nprintf '%s' '{\"ok\":true}'",
    )?;
    lab.register(
        ProviderRole::SessionHost,
        json!({"executable": path, "env": {"STATIC_SETTING": "example"}}),
    )?;
    let got = spawn_probe(
        exe,
        "session_host",
        lab.temp.path(),
        &[("EXAMPLE_SECRET_SENTINEL", "synthetic-not-a-secret")],
    )?;
    check_outcome(&got, &Expect::default())
        .map_err(|e| format!("secret reached the child or static env lost: {e}"))
}

/// Runs one named scenario.
pub fn scenario(name: &str, probe_exe: Option<&Path>) -> Result<(), String> {
    match name {
        "five_roles" => five_roles(),
        "disabled_roles" => disabled_roles(),
        "env_override_hardened" => env_override(probe_exe),
        "overflow_stdout" => overflow("stdout"),
        "overflow_stderr" => overflow("stderr"),
        "exact_cap_accepted" => exact_cap(),
        "allowlist" => allowlist(probe_exe),
        "wrong_protocol" => wrong_protocol(),
        "config_error_closes" => config_error(),
        other => Err(format!("unknown provider scenario {other:?}")),
    }
}

/// Resolves the probe executable: explicit override, runtime Cargo variable,
/// compile-time Cargo variable, then the current executable.
pub fn default_probe_exe() -> Option<PathBuf> {
    std::env::var_os("CARGO_BIN_EXE_haligward-conformance")
        .map(PathBuf::from)
        .filter(|p| p.is_file())
        .or_else(|| std::env::current_exe().ok())
}
