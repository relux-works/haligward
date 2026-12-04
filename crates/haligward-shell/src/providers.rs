//! Closed provider registry. Executables are replaceable; policy decisions remain in core.
use crate::{Result, ShellError, config_store::ConfigStore};
use haligward_core::{CoreError, Harness, ProviderRole, homes_txn::validate_provider_timeout, policy};
use haligward_wire::{
    WireError,
    ident::{HarnessExt, provider_name},
    json_ccj,
    providers_wire::{
        DriftReport, HomePlanRequest, HomePlanResult, LaunchCompileRequest, LaunchCompileResult,
        ProviderEntry, RUNTIME_PROVIDER_PROTOCOL,
    },
};
use nix::{
    fcntl::{FcntlArg, OFlag, fcntl},
    sys::signal::{Signal, killpg},
    unistd::Pid,
};
use serde_json::Value;
use std::{
    io::{self, Read, Write},
    os::{fd::AsRawFd, unix::process::CommandExt},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

#[derive(Debug, Clone)]
pub struct ProviderRunner {
    pub store: ConfigStore,
}
fn role_defaults(role: ProviderRole) -> (&'static str, &'static str) {
    match role {
        ProviderRole::RuntimeProvider => ("HALIGWARD_RUNTIME_PROVIDER", "haligward-pantheon"),
        ProviderRole::SessionHost => ("HALIGWARD_SESSION_HOST", "haligward-sanctuary"),
        ProviderRole::SeatProvider => ("HALIGWARD_SEAT_PROVIDER", "haligward-seat"),
        ProviderRole::CapabilityProxy => ("HALIGWARD_CAPABILITY_PROXY", "haligward-proxy"),
        ProviderRole::EgressFirewall => ("HALIGWARD_EGRESS_FIREWALL", "haligward-firewall"),
    }
}
impl ProviderRunner {
    pub fn new(store: ConfigStore) -> Self {
        Self { store }
    }
    pub fn resolve(&self, role: ProviderRole, explicit: Option<&str>) -> Result<ProviderEntry> {
        let loaded = self
            .store
            .load_effective()
            .map_err(|_| CoreError::ConfigUnavailable)?;
        let (env_key, default) = role_defaults(role);
        let env = std::env::var_os(env_key);
        policy::evaluate_provider_env_override(loaded.posture(), env.is_some())?;
        let raw = loaded
            .effective
            .raw()
            .get("providers")
            .and_then(|v| v.get(provider_name(role)));
        let mut entry: ProviderEntry = match raw {
            Some(v) => serde_json::from_value(v.clone())?,
            None => ProviderEntry {
                executable: default.into(),
                args: None,
                timeout_seconds: None,
                env: None,
                enabled: None,
            },
        };
        if !entry.is_enabled() {
            return Err(CoreError::ProviderDisabled.into());
        }
        let replacement = explicit
            .map(str::to_owned)
            .or_else(|| env.as_ref().and_then(|s| s.to_str()).map(str::to_owned));
        if env.as_ref().is_some_and(|s| s.to_str().is_none()) {
            return Err(WireError::InvalidProviderExecutable.into());
        }
        if let Some(executable) = replacement {
            let locked = loaded
                .system_locks
                .iter()
                .any(|k| k == "providers" || k == &format!("providers.{}", provider_name(role)));
            policy::evaluate_locked_override(locked, executable == entry.executable)?;
            entry.executable = executable;
        }
        entry.validate()?;
        if loaded.posture() == haligward_core::Posture::Hardened
            && entry.env.as_ref().is_some_and(|env| {
                env.keys()
                    .any(|k| k == "PATH" || k.starts_with("DYLD_") || k.starts_with("LD_"))
            })
        {
            return Err(WireError::InvalidKnobValue.into());
        }
        let seconds = u32::try_from(entry.effective_timeout_seconds())
            .map_err(|_| CoreError::ProviderTimeoutOutOfBounds)?;
        validate_provider_timeout(seconds)?;
        // Only zero-config defaults receive the documented home-bin lookup.
        if raw.is_none()
            && explicit.is_none()
            && env.is_none()
            && !on_path(&entry.executable, entry.env.as_ref().and_then(|e| e.get("PATH")))
        {
            let fallback = self.store.paths.home_dir.join(".local/bin").join(default);
            if fallback.is_file() {
                entry.executable = fallback.to_string_lossy().into_owned();
            }
        }
        Ok(entry)
    }
    pub fn invoke_role(&self, role: ProviderRole, args: &[String], stdin: &[u8]) -> Result<Value> {
        self.invoke_role_with_executable(role, None, args, stdin)
    }
    pub fn invoke_role_with_executable(
        &self,
        role: ProviderRole,
        explicit: Option<&str>,
        args: &[String],
        stdin: &[u8],
    ) -> Result<Value> {
        let entry = self.resolve(role, explicit)?;
        let bytes = execute(&entry, args, stdin)?;
        json_ccj::parse(&bytes).map_err(|_| WireError::ProviderInvalidResponse.into())
    }
    pub fn runtime_capabilities(&self, harness: Option<Harness>) -> Result<Value> {
        let value = self.invoke_role(
            ProviderRole::RuntimeProvider,
            &harness_args("capabilities", harness),
            &[],
        )?;
        envelope(&value)?;
        Ok(value)
    }
    pub fn runtime_drift(&self, harness: Option<Harness>, strict: bool) -> Result<DriftReport> {
        let mut args = harness_args("drift", harness);
        if strict {
            args.push("--strict".into());
        }
        let value = self.invoke_role(ProviderRole::RuntimeProvider, &args, &[])?;
        envelope(&value)?;
        let report = value
            .get("report")
            .ok_or(WireError::ProviderInvalidResponse)?;
        json_ccj::decode(&json_ccj::canonical(report)?)
            .map_err(|_| WireError::ProviderInvalidResponse.into())
    }
    pub fn runtime_home_plan(&self, request: &HomePlanRequest) -> Result<HomePlanResult> {
        Harness::parse(&request.harness)?;
        let value = self.invoke_role(
            ProviderRole::RuntimeProvider,
            &["home-plan".into()],
            &serde_json::to_vec(request)?,
        )?;
        let result = HomePlanResult::parse(&json_ccj::canonical(&value)?)?;
        if Harness::parse(&result.harness)? != Harness::parse(&request.harness)?
            || result.op != request.op
        {
            return Err(WireError::ProviderInvalidResponse.into());
        }
        Ok(result)
    }
    pub fn runtime_launch_compile(&self, request: &LaunchCompileRequest) -> Result<LaunchCompileResult> {
        if let Some(spec) = &request.spec {
            spec.validate()?;
        }
        let value = self.invoke_role(
            ProviderRole::RuntimeProvider,
            &["launch-compile".into()],
            &serde_json::to_vec(request)?,
        )?;
        Ok(LaunchCompileResult::parse(&json_ccj::canonical(&value)?)?)
    }
}
fn envelope(value: &Value) -> Result<()> {
    if value.get("protocol").and_then(Value::as_str) != Some(RUNTIME_PROVIDER_PROTOCOL) {
        return Err(WireError::ProviderInvalidResponse.into());
    }
    Ok(())
}
fn harness_args(op: &str, harness: Option<Harness>) -> Vec<String> {
    let mut args = vec![op.into()];
    if let Some(h) = harness {
        args.extend(["--harness".into(), h.canonical().into()]);
    }
    args
}
fn on_path(executable: &str, configured_path: Option<&String>) -> bool {
    let path = configured_path
        .map(std::ffi::OsString::from)
        .or_else(|| std::env::var_os("PATH"));
    path.is_some_and(|path| std::env::split_paths(&path).any(|p| p.join(executable).is_file()))
}
fn nonblocking(pipe: &impl AsRawFd) -> Result<()> {
    fcntl(pipe.as_raw_fd(), FcntlArg::F_SETFL(OFlag::O_NONBLOCK))
        .map_err(|e| io::Error::from_raw_os_error(e as i32))?;
    Ok(())
}
struct Running(Child, bool);
impl Drop for Running {
    fn drop(&mut self) {
        if self.1 {
            return;
        }
        if let Ok(id) = i32::try_from(self.0.id()) {
            let _ = killpg(Pid::from_raw(id), Signal::SIGKILL);
        }
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn drain(pipe: &mut impl Read, output: &mut Vec<u8>, total: &mut u64) -> Result<bool> {
    let mut buffer = [0u8; 8192];
    // One read per iteration keeps the deadline fair even under continuous output.
    match pipe.read(&mut buffer) {
        Ok(0) => Ok(true),
        Ok(n) => {
            *total = total.saturating_add(n as u64);
            policy::evaluate_provider_response_cap(*total, false)?;
            output.extend_from_slice(buffer.get(..n).ok_or(CoreError::EvidenceUnavailable)?);
            Ok(false)
        }
        Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => Ok(false),
        Err(e) => Err(e.into()),
    }
}
fn execute(entry: &ProviderEntry, args: &[String], input: &[u8]) -> Result<Vec<u8>> {
    let mut command = Command::new(&entry.executable);
    command
        .args(entry.args.as_deref().unwrap_or_default())
        .args(args)
        .env_clear();
    for key in ["PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "LANG", "LC_ALL"] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    if let Some(env) = &entry.env {
        command.envs(env);
    }
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    let started = Instant::now();
    let seconds = u64::try_from(entry.effective_timeout_seconds())
        .map_err(|_| CoreError::ProviderTimeoutOutOfBounds)?;
    let deadline = Duration::from_secs(seconds);
    let child = command.spawn().map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            ShellError::ProviderNotFound
        } else {
            ShellError::ProviderExecFailed
        }
    })?;
    let mut child = Running(child, false);
    let mut stdin = child.0.stdin.take();
    let mut stdout = child
        .0
        .stdout
        .take()
        .ok_or(CoreError::EvidenceUnavailable)?;
    let mut stderr = child
        .0
        .stderr
        .take()
        .ok_or(CoreError::EvidenceUnavailable)?;
    if let Some(pipe) = &stdin {
        nonblocking(pipe)?;
    }
    nonblocking(&stdout)?;
    nonblocking(&stderr)?;
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let (mut out_done, mut err_done, mut written, mut total) = (false, false, 0, 0);
    loop {
        if started.elapsed() >= deadline {
            return Err(ShellError::ProviderTimeout);
        }
        if let Some(pipe) = &mut stdin {
            if let Some(remaining) = input.get(written..).filter(|v| !v.is_empty()) {
                match pipe.write(remaining) {
                    Ok(0) => return Err(ShellError::ProviderExecFailed),
                    Ok(n) => written += n,
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) => {}
                    Err(_) => return Err(ShellError::ProviderExecFailed),
                }
            } else {
                stdin = None;
            }
        }
        if !out_done {
            out_done = drain(&mut stdout, &mut out, &mut total)?;
        }
        if !err_done {
            err_done = drain(&mut stderr, &mut err, &mut total)?;
        }
        if let Some(status) = child.0.try_wait()? {
            child.1 = true;
            if !out_done || !err_done {
                thread::sleep(Duration::from_millis(1));
                continue;
            }
            if !status.success() {
                return Err(ShellError::ProviderExecFailed);
            }
            return Ok(out);
        }
        thread::sleep(Duration::from_millis(1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config_store::ConfigPaths;
    use serde_json::json;

    #[test]
    fn missing_v7_posture_refuses_runtime_override_in_subprocess() -> Result<()> {
        if let Some(home) = std::env::var_os("HALIGWARD_TEST_PROVIDER_HOME") {
            let mut paths = ConfigPaths::new(home, None);
            paths.system_config_path = paths.home_dir.join("system.json");
            let runner = ProviderRunner::new(ConfigStore::new(paths));
            assert_eq!(
                runner
                    .resolve(ProviderRole::RuntimeProvider, None)
                    .err()
                    .map(|e| e.code()),
                Some("provider_env_override_refused")
            );
            return Ok(());
        }
        let temp = tempfile::tempdir()?;
        std::fs::create_dir(temp.path().join(".haligward"))?;
        std::fs::write(
            temp.path().join(".haligward/config.json"),
            br#"{"schema_version":7,"skills_root":"/tmp/skills","projects":{}}"#,
        )?;
        let mut command = Command::new(std::env::current_exe()?);
        for prefix in ["HALIGWARD", "ARCHON", "CURATOR"] {
            for suffix in ["CONFIG", "HOME", "SYSTEM_CONFIG"] {
                command.env_remove(format!("{prefix}_{suffix}"));
            }
        }
        let output = command
            .args([
                "--exact",
                "providers::tests::missing_v7_posture_refuses_runtime_override_in_subprocess",
                "--nocapture",
            ])
            .env("HALIGWARD_TEST_PROVIDER_HOME", temp.path())
            .env("HALIGWARD_RUNTIME_PROVIDER", "/example/provider")
            .output()?;
        assert!(
            output.status.success(),
            "{} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    }
    #[test]
    fn hardened_provider_config_rejects_loader_and_path_overrides() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("config.json");
        let mut paths = ConfigPaths::new(temp.path(), Some(path.clone()));
        paths.system_config_path = temp.path().join("system.json");
        let runner = ProviderRunner::new(ConfigStore::new(paths));
        for key in ["DYLD_INSERT_LIBRARIES", "LD_PRELOAD", "PATH"] {
            for posture in ["hardened", "permissive"] {
                let raw = json!({"schema_version":12,"skills_root":"/tmp/skills","projects":{},"security_posture":posture,"providers":{"runtime_provider":{"executable":"example-provider","env":{key:"synthetic"}}}});
                std::fs::write(&path, serde_json::to_vec(&raw)?)?;
                assert_eq!(
                    runner.resolve(ProviderRole::RuntimeProvider, None).is_ok(),
                    posture == "permissive"
                );
            }
        }
        Ok(())
    }
}
