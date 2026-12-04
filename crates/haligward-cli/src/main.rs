//! Thin Edition 2024 adapter over the shared policy, storage and provider engines.
#![forbid(unsafe_code)]
use haligward_core::{CoreError, Harness, ProviderRole, harness_bit, harness_effect_allowed};
use haligward_shell::{
    Result, ShellError,
    agentapi::{AgentApi, ApiOptions, error_value},
    config_store::{ConfigPaths, ConfigStore},
    fs_safe::{Observation, read_state_observation},
    homes::{CATALOG, HomeMaterializeReport, inspect_managed_homes},
    launch::{SeatStore, build_launch_compile_request, render_drift_report, render_runtime_guide},
    profiles::{InstallRequest, ProfileError, ProfileManager},
    providers::ProviderRunner,
};
use haligward_wire::{
    WireError,
    agentquery::OutputFormat,
    context::{FileSelection, QuickValidateExit, SkillFile, SkillFilter, SkillManifest, quick_validate},
    ident::{HarnessExt, ProfileId, SourceId, provider_role},
    json_ccj,
    knob::{KnobAddress, parse_knob_string},
    providers_wire::LaunchSpec,
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Read,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

const HELP: &str = "haligward (curator compatible)\n\
Usage: haligward [--home DIR] [--config PATH] [--format compact|json] [--dry-run] [--confirm] COMMAND\n\
  guide | schema | q <dsl> | m <dsl>\n\
  profile install <source> [--name ID] [--ref REV] [--subdir PATH] [--replace]\n\
  profile sync [NAME] [--ref REV] | list | use NAME | remove NAME --confirm\n\
  profile status|compose|graph [NAME]\n\
  env status [--profile NAME] | resolve [--profile NAME] [--harness ID]\n\
  env config get|show|set|unset [KNOB] [VALUE]\n\
  runtime guide|list|set|enable|disable|unset [HARNESS] [--binary PATH] [--enabled BOOL] [--credential-store STORE] [--notes TEXT]\n\
  provider list|set|unset|check [ROLE] [--executable PATH] [--args JSON] [--env JSON] [--timeout-seconds N] [--enabled BOOL]\n\
  run HARNESS [--profile NAME] [--model M] [--reasoning R] [--workspace DIR] [--seat NAME] [-- ARGS]\n\
  up [SEAT|--all] | doctor [--harness ID] [--strict] | skill check PATH\n\
  --version, -V | --help, -h";
fn invalid<T>() -> Result<T> {
    Err(WireError::InvalidKnobValue.into())
}
fn profile_error(e: ProfileError) -> ShellError {
    match e {
        ProfileError::Wire(e) => e.into(),
        ProfileError::Core(e) => e.into(),
        ProfileError::Io(e) => e.into(),
        ProfileError::Invalid(_) => WireError::InvalidKnobValue.into(),
    }
}
fn read(path: &Path) -> Result<Vec<u8>> {
    match read_state_observation(path) {
        Observation::Present(bytes) => Ok(bytes),
        Observation::Absent => Err(CoreError::EvidenceUnavailable.into()),
        Observation::Unavailable(e) => Err(e.into()),
    }
}
struct Cli {
    api: AgentApi,
    options: ApiOptions,
    args: Vec<String>,
}
impl Cli {
    fn parse() -> Result<Self> {
        let mut home = std::env::var_os("HOME").map(PathBuf::from);
        let mut config = None;
        let mut options = ApiOptions::default();
        let mut args = Vec::new();
        let mut seen = BTreeSet::new();
        let mut input = std::env::args().skip(1);
        while let Some(arg) = input.next() {
            if arg == "--" {
                args.push(arg);
                args.extend(input);
                break;
            }
            if words("--home --config --format --json --dry-run --confirm", &arg) {
                let key = if arg == "--json" { "--format" } else { &arg };
                if !seen.insert(key.to_owned()) {
                    return Err(WireError::DuplicateArgument.into());
                }
            }
            match arg.as_str() {
                "--home" => home = Some(PathBuf::from(input.next().ok_or(WireError::InvalidKnobValue)?)),
                "--config" => config = Some(PathBuf::from(input.next().ok_or(WireError::InvalidKnobValue)?)),
                "--format" => {
                    options.format = match input.next().as_deref() {
                        Some("compact") => OutputFormat::Compact,
                        Some("json") => OutputFormat::Json,
                        _ => return invalid(),
                    }
                }
                "--json" => options.format = OutputFormat::Json,
                "--dry-run" => options.dry_run = true,
                "--confirm" => options.confirm = true,
                _ => args.push(arg),
            }
        }
        Ok(Self {
            api: AgentApi::new(ConfigStore::new(ConfigPaths::new(home.ok_or(WireError::ConfigUnavailable)?, config))),
            options,
            args,
        })
    }
    fn manager(&self) -> ProfileManager {
        ProfileManager::new(self.api.store.paths.home_dir.join(".haligward"))
    }
    fn runner(&self) -> ProviderRunner {
        ProviderRunner::new(self.api.store.clone())
    }
    fn selected(&self, explicit: Option<&str>) -> Result<Option<String>> {
        let loaded = self.api.store.load_effective()?;
        let selected = explicit.or_else(|| text(loaded.effective.raw(), "/environments/current_profile"));
        match selected {
            Some(name) => {
                ProfileId::parse(name)?;
                Ok(Some(name.into()))
            }
            None => shared(self.manager().current_profile()),
        }
    }
    fn current(&self, explicit: Option<&str>) -> Result<String> {
        self.selected(explicit)?.ok_or_else(|| WireError::InvalidKnobValue.into())
    }
    fn mask(&self) -> Result<u32> {
        let loaded = self.api.store.load_effective()?;
        Ok(CATALOG
            .into_iter()
            .filter(|h| {
                loaded.effective.raw().pointer(&format!("/runtimes/{}/enabled", h.canonical())).and_then(Value::as_bool)
                    == Some(true)
            })
            .fold(0, |mask, h| mask | harness_bit(h)))
    }
    fn api_call(&self, op: &str, args: BTreeMap<String, String>) -> Result<Value> {
        let env_json = if op == "set_env" {
            let address = parse_knob_string(args.get("knob").ok_or(WireError::InvalidKnobValue)?)?;
            !matches!(
                address,
                KnobAddress::SecurityPosture
                    | KnobAddress::CurrentProfile
                    | KnobAddress::Permissions { .. }
                    | KnobAddress::Isolation { .. }
                    | KnobAddress::CredentialStoreDefault { .. }
                    | KnobAddress::CredentialStoreProfile { .. }
                    | KnobAddress::NativeHome { .. }
            )
        } else {
            false
        };
        let arguments = args
            .into_iter()
            .map(|(key, value)| {
                let typed = words("enabled entry args timeout_seconds env", &key) || key == "value" && env_json;
                let value = if typed { json_ccj::parse(value.as_bytes())? } else { json!(value) };
                Ok(format!("{key}={value}"))
            })
            .collect::<Result<Vec<_>>>()?
            .join(",");
        let mutation =
            op.starts_with("set_") || op.starts_with("unset_") || op.ends_with("_runtime") || op == "use_profile";
        self.api.execute(&format!("{op}({arguments})"), mutation, self.options)
    }
    fn registry(&self, command: &str, action: &str, tail: &[String]) -> Result<Value> {
        if command == "runtime" && action == "guide" {
            Args::parse(tail, "", "", "")?;
            return Ok(json!(render_runtime_guide(&self.api.store.load_effective()?.effective)));
        }
        let runtime = command == "runtime";
        let key = if runtime { "harness" } else { "role" };
        let allowed = if runtime {
            "enabled binary credential_store notes"
        } else {
            "executable entry args timeout_seconds env enabled"
        };
        let (op, positional, flags): (String, &str, &str) = match action {
            "list" => (if runtime { "runtimes" } else { "providers" }.into(), "", ""),
            "set" => (format!("set_{command}"), if runtime { key } else { "role executable" }, allowed),
            "unset" => (format!("unset_{command}"), key, ""),
            "enable" | "disable" if runtime => (format!("{action}_runtime"), key, ""),
            "check" if !runtime => {
                let args = Args::parse(tail, key, "", "")?;
                let role = provider_role(args.required(key)?)?;
                return match role {
                    ProviderRole::RuntimeProvider => self.runner().runtime_capabilities(None),
                    _ => self.runner().invoke_role(
                        role,
                        &[match role {
                            ProviderRole::SessionHost => "doctor",
                            ProviderRole::CapabilityProxy => "health",
                            _ => "check",
                        }
                        .into()],
                        &[],
                    ),
                };
            }
            _ => return invalid(),
        };
        let args = Args::parse(tail, positional, flags, "")?;
        if action != "list" {
            args.required(key)?;
        }
        self.api_call(&op, args.values)
    }

    fn environment(&self, action: &str, tail: &[String]) -> Result<Value> {
        if action == "config" {
            let (action, tail) = split(tail, "show");
            let (op, positional): (&str, &str) = match action {
                "get" | "show" => ("env_effective", "knob"),
                "set" => ("set_env", "knob value"),
                "unset" => ("unset_env", "knob"),
                _ => return invalid(),
            };
            let args = Args::parse(tail, positional, positional, "")?;
            if ["set", "unset"].contains(&action) {
                args.required("knob")?;
            }
            return self.api_call(op, args.values);
        }

        let args = Args::parse(tail, "", if action == "resolve" { "profile harness" } else { "profile" }, "")?;
        if action == "resolve" {
            let mask = self.mask()?;
            let harness = match args.get("harness") {
                Some(h) => Harness::parse(h)?,
                None => CATALOG
                    .into_iter()
                    .find(|h| harness_effect_allowed(mask, *h).is_ok())
                    .ok_or(CoreError::HarnessDisabled)?,
            };
            return self.resolve(&self.current(args.get("profile"))?, harness);
        }
        if action != "status" {
            return invalid();
        }
        let loaded = self.api.store.load_effective()?;
        let raw = loaded.effective.raw();
        let profile = self.selected(args.get("profile"))?;
        let homes = match &profile {
            Some(name) => inspect_managed_homes(&self.manager().home.join("environments").join(name), self.mask()?)
                .map_err(profile_error)?,
            None => HomeMaterializeReport::default(),
        };
        Ok(
            json!({"security_posture":raw.get("security_posture"),"require_source_signers":raw.pointer("/environments/require_source_signers"),"current_profile":profile,"source_signers":raw.pointer("/environments/source_signers").cloned().unwrap_or(json!({})),"homes":home_values(homes)}),
        )
    }
    fn resolve(&self, profile: &str, harness: Harness) -> Result<Value> {
        harness_effect_allowed(self.mask()?, harness)?;
        ProfileId::parse(profile)?;
        let report = shared(self.manager().profile_status(profile))?;
        if !report.homes.homes.iter().any(|h| h.harness == harness.canonical() && h.drift.is_empty()) {
            return Err(CoreError::EvidenceUnavailable.into());
        }
        let home = self.manager().home.join("environments").join(profile).join(harness.canonical());
        let plan = self.runner().runtime_home_plan(&haligward_wire::providers_wire::HomePlanRequest {
            harness: harness.canonical().into(),
            op: "home".into(),
            scope: None,
            form: None,
            probe_output: None,
        })?;
        let key = text(&plan.result, "/environment").ok_or(WireError::ProviderInvalidResponse)?;
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_uppercase() || b == b'_' || b.is_ascii_digit()) {
            return Err(WireError::ProviderInvalidResponse.into());
        }
        Ok(json!({"profile":profile,"harness":harness.canonical(),"home":home,"env":{key:home}}))
    }
    fn profile(&self, action: &str, tail: &[String]) -> Result<Value> {
        let (positional, flags, switches) = match action {
            "install" => ("source", "name ref subdir", "replace"),
            "sync" => ("name", "ref", ""),
            "list" => ("", "", ""),
            "use" | "remove" | "status" | "compose" | "graph" => ("name", "", ""),
            _ => return invalid(),
        };
        let args = Args::parse(tail, positional, flags, switches)?;
        if words("use remove", action) {
            args.required("name")?;
        }
        let manager = self.manager();
        if action == "list" {
            return Ok(json!(shared(manager.list_profiles())?));
        }
        if action == "install" || action == "sync" {
            let config = self.api.store.load_effective()?.effective;
            let request = if action == "install" {
                let source = args.required("source")?.to_owned();
                let source_id = source_identity(&source)?;
                let default_name = source_id.as_str().rsplit('/').next().ok_or(WireError::InvalidKnobValue)?;
                let name = args.get("name").unwrap_or(default_name).to_owned();
                ProfileId::parse(&name)?;
                if shared(manager.list_profiles())?.contains(&name) && !args.has("replace") {
                    return invalid();
                }
                InstallRequest {
                    name,
                    source,
                    source_id: source_id.to_string(),
                    ref_spec: args.get("ref").unwrap_or("HEAD").into(),
                    directory: args.get("subdir").unwrap_or("").into(),
                    config,
                    enabled_mask: self.mask()?,
                }
            } else {
                let name = self.current(args.get("name"))?;
                // The shared manager owns publication; only its saved install inputs are adapted here.
                let saved = json_ccj::parse(&read(&manager.home.join("profiles").join(&name).join("metadata.json"))?)?;
                let field =
                    |key| saved.get(key).and_then(Value::as_str).map(str::to_owned).ok_or(WireError::InvalidKnobValue);
                InstallRequest {
                    name,
                    source: field("source")?,
                    source_id: field("source_id")?,
                    ref_spec: args.get("ref").map(str::to_owned).unwrap_or(field("ref_spec")?),
                    directory: field("directory")?,
                    config,
                    enabled_mask: self.mask()?,
                }
            };
            // Preview runs the identical manager pipeline in an ephemeral, private publication root.
            let scratch = self.options.dry_run.then(Scratch::new).transpose()?;
            let target = scratch.as_ref().map(|s| ProfileManager::new(&s.0)).unwrap_or(manager);
            let report = shared(target.install_profile(request))?;
            return Ok(
                json!({"ok":true,"dry_run":self.options.dry_run,"name":report.name,"lock_sha256":report.lock_sha256,"emitted_order":report.emitted_order}),
            );
        }
        let name = self.current(args.get("name"))?;
        match action {
            "use" => {
                shared(manager.profile_status(&name))?;
                let result = self.api_call("use_profile", BTreeMap::from([("profile".into(), name.clone())]))?;
                if !self.options.dry_run {
                    shared(manager.use_profile(&name))?;
                }
                Ok(result)
            }
            "remove" => {
                if !self.options.confirm {
                    return Err(ShellError::ConfirmationRequired);
                }
                shared(manager.profile_status(&name))?;
                if self.selected(None)?.as_deref() == Some(&name)
                    || shared(manager.current_profile())?.as_deref() == Some(&name)
                {
                    return invalid();
                }
                if !self.options.dry_run {
                    shared(manager.remove_profile(&name))?;
                }
                Ok(json!({"ok":true,"dry_run":self.options.dry_run,"name":name}))
            }
            "compose" => Ok(json!(
                String::from_utf8(shared(manager.compose_profile(&name))?).map_err(|_| WireError::InvalidKnobValue)?
            )),
            "graph" => Ok(json_ccj::parse(&shared(manager.profile_graph(&name))?)?),
            "status" => {
                let report = shared(manager.profile_status(&name))?;
                Ok(json!({"name":report.name,"lock_sha256":report.lock_sha256,"homes":home_values(report.homes)}))
            }
            _ => invalid(),
        }
    }
    fn launch(&self, tail: &[String]) -> Result<Value> {
        let args = Args::parse(
            tail,
            "harness",
            "profile model reasoning effort workspace seat permissions resume",
            "continue once no_save",
        )?;
        let harness = Harness::parse(args.required("harness")?)?;
        harness_effect_allowed(self.mask()?, harness)?;
        if args.has("continue") && args.has("resume")
            || args.get("effort").zip(args.get("reasoning")).is_some_and(|(a, b)| a != b)
        {
            return invalid();
        }
        let profile = self.current(args.get("profile"))?;
        let resolved = self.resolve(&profile, harness)?;
        let spec = LaunchSpec::parse(&serde_json::to_vec(
            &json!({"version":"launch-spec/v1","seat":args.get("seat").unwrap_or(harness.canonical()),"harness":harness.canonical(),"environment":profile,"model":args.get("model"),"effort":args.get("reasoning").or(args.get("effort")),"cwd":args.get("workspace"),"permissions":args.get("permissions"),"resume":args.get("resume"),"backend":"native"}),
        )?)?;
        let mut request = build_launch_compile_request(
            spec.clone(),
            None,
            Some(harness.canonical().into()),
            resolved.get("home").and_then(Value::as_str).map(str::to_owned),
            args.get("workspace").map(str::to_owned),
        );
        request.env = resolved.get("env").and_then(Value::as_object).map(|env| {
            env.iter().filter_map(|(key, value)| value.as_str().map(|value| format!("{key}={value}"))).collect()
        });
        request.native_args = Some(args.native.clone());
        request.r#continue = Some(args.has("continue"));
        let result = self.runner().runtime_launch_compile(&request)?;
        if Harness::parse(&result.system)? != harness {
            return Err(WireError::ProviderInvalidResponse.into());
        }
        if self.options.dry_run {
            return Ok(serde_json::to_value(result)?);
        }
        if args.has("seat") && !args.has("once") && !args.has("no_save") {
            SeatStore::discover_from(&self.api.store.paths.home_dir)
                .map_err(profile_error)?
                .write_launch(&spec)
                .map_err(profile_error)?;
        }
        let mut command = Command::new(&result.binary);
        command.args(result.argv.as_deref().unwrap_or_default()).env_clear();
        for key in ["PATH", "TERM", "LANG", "LC_ALL"] {
            if let Some(value) = std::env::var_os(key) {
                command.env(key, value);
            }
        }
        if let Some(env) = result.env_overlay {
            command.envs(env);
        }
        for binding in result.env.into_iter().flatten() {
            let (key, value) = binding.split_once('=').ok_or(WireError::ProviderInvalidResponse)?;
            command.env(key, value);
        }
        if let Some(cwd) = &spec.cwd {
            command.current_dir(cwd);
        }
        Ok(json!({"ok":command.status()?.success()}))
    }
    fn up(&self, tail: &[String]) -> Result<Value> {
        let args = Args::parse(tail, "seat", "", "all")?;
        if args.has("seat") && args.has("all") {
            return invalid();
        }
        let store = SeatStore::discover_from(&self.api.store.paths.home_dir).map_err(profile_error)?;
        let all = args.has("all") || !args.has("seat");
        let seats = if all {
            let root = store.sanctuary_home.join("sessions");
            let mut seats = Vec::new();
            if root.try_exists()? {
                for entry in fs::read_dir(root)? {
                    seats.push(entry?.file_name().into_string().map_err(|_| WireError::InvalidKnobValue)?);
                }
            }
            seats.sort();
            seats
        } else {
            vec![args.required("seat")?.into()]
        };
        let specs = seats.iter().map(|seat| shared(store.read_launch(seat))).collect::<Result<Vec<_>>>()?;
        for spec in &specs {
            harness_effect_allowed(self.mask()?, Harness::parse(&spec.harness)?)?;
        }
        let mut provider_args = vec!["up".into()];
        if all {
            provider_args.push("--all".into());
        } else {
            provider_args.push(args.required("seat")?.into());
        }
        provider_args.extend(["--home".into(), store.sanctuary_home.to_string_lossy().into_owned()]);
        if self.options.dry_run {
            provider_args.push("--dry-run".into());
        }
        self.runner().invoke_role(
            ProviderRole::SessionHost,
            &provider_args,
            &serde_json::to_vec(&json!({"launch_specs":specs}))?,
        )
    }
    fn doctor(&self, tail: &[String]) -> Result<Value> {
        let args = Args::parse(tail, "", "harness", "strict")?;
        let harness = args.get("harness").map(Harness::parse).transpose()?;
        if let Some(h) = harness {
            harness_effect_allowed(self.mask()?, h)?;
        }
        let config = self.api.store.show_status()?;
        // Keep both diagnostics even when one provider is unavailable.
        let runtime = self.runner().runtime_drift(harness, args.has("strict"));
        let session = self.runner().invoke_role(
            ProviderRole::SessionHost,
            &[
                "doctor".into(),
                "--home".into(),
                SeatStore::discover_from(&self.api.store.paths.home_dir)
                    .map_err(profile_error)?
                    .sanctuary_home
                    .to_string_lossy()
                    .into_owned(),
            ],
            &[],
        );
        let (runtime, human) = match runtime {
            Ok(report) => (serde_json::to_value(&report)?, render_drift_report(&report)),
            Err(e) => (error_value(&e), format!("Runtime provider: {}", e.code())),
        };
        let session = session.unwrap_or_else(|e| error_value(&e));
        let ok = runtime.get("healthy").and_then(Value::as_bool) == Some(true)
            && (session.get("ok").and_then(Value::as_bool) == Some(true)
                || session.get("healthy").and_then(Value::as_bool) == Some(true))
            && session.get("ok").and_then(Value::as_bool) != Some(false)
            && session.get("healthy").and_then(Value::as_bool) != Some(false)
            && (!args.has("strict") || runtime.get("warn_count").and_then(Value::as_i64) == Some(0));
        let human = format!(
            "{human}\nSession host: {}\n{}",
            if session.get("ok").and_then(Value::as_bool) == Some(false) { "unhealthy" } else { "checked" },
            self.api.render(&session, OutputFormat::Compact)?
        );
        Ok(json!({"ok":ok,"config":config,"runtime_provider":runtime,"session_host":session,"human_report":human}))
    }
    fn dispatch(&self) -> Result<Value> {
        let (command, tail) = split(&self.args, "guide");
        let (action, rest) = split(tail, "list");
        match command {
            "guide" => {
                Args::parse(tail, "", "", "")?;
                self.api.guide()
            }
            "schema" => {
                Args::parse(tail, "", "", "")?;
                Ok(self.api.schema())
            }
            "q" | "m" => match tail {
                [dsl] => self.api.execute(dsl, command == "m", self.options),
                _ => invalid(),
            },
            "runtime" | "provider" => self.registry(command, action, rest),
            "profile" => self.profile(action, rest),
            "env" => self.environment(action, rest),
            "run" => self.launch(tail),
            "up" => self.up(tail),
            "doctor" => self.doctor(tail),
            "skill" if action == "check" => {
                let args = Args::parse(rest, "path", "", "")?;
                skill_check(Path::new(args.required("path")?))
            }
            _ => Err(WireError::UnknownKnob.into()),
        }
    }
}
fn shared<T>(result: std::result::Result<T, ProfileError>) -> Result<T> {
    result.map_err(profile_error)
}
fn text<'a>(value: &'a Value, pointer: &str) -> Option<&'a str> {
    value.pointer(pointer).and_then(Value::as_str)
}
fn words(set: &str, key: &str) -> bool {
    set.split_whitespace().any(|word| word == key)
}
fn split<'a>(args: &'a [String], default: &'a str) -> (&'a str, &'a [String]) {
    args.split_first().map(|(head, tail)| (head.as_str(), tail)).unwrap_or((default, &[]))
}
fn home_values(report: HomeMaterializeReport) -> Vec<Value> {
    report
        .homes
        .into_iter()
        .map(|h| json!({"harness":h.harness,"marker_version":h.marker_version,"drift":h.drift}))
        .collect()
}
#[derive(Default)]
struct Args {
    values: BTreeMap<String, String>,
    native: Vec<String>,
}
impl Args {
    fn parse(input: &[String], positional: &str, flags: &str, switches: &str) -> Result<Self> {
        let mut out = Self::default();
        let mut input = input.iter();
        let mut position = positional.split_whitespace();
        while let Some(value) = input.next() {
            if value == "--" {
                if positional != "harness" || !words(flags, "workspace") {
                    return invalid();
                }
                out.native.extend(input.cloned());
                break;
            }
            let (key, value) = if let Some(key) = value.strip_prefix("--") {
                let key = key.replace('-', "_");
                let value = if words(switches, &key) {
                    "true".into()
                } else if words(flags, &key) {
                    input.next().ok_or(WireError::InvalidKnobValue)?.clone()
                } else {
                    return Err(WireError::UnknownField.into());
                };
                (key, value)
            } else {
                (position.next().ok_or(WireError::InvalidKnobValue)?.to_string(), value.clone())
            };
            if out.values.insert(key, value).is_some() {
                return Err(WireError::DuplicateArgument.into());
            }
        }
        Ok(out)
    }
    fn get(&self, key: &str) -> Option<&str> {
        self.values.get(key).map(String::as_str)
    }
    fn required(&self, key: &str) -> Result<&str> {
        self.get(key).ok_or_else(|| WireError::InvalidKnobValue.into())
    }
    fn has(&self, key: &str) -> bool {
        self.values.contains_key(key)
    }
}
fn source_identity(source: &str) -> Result<SourceId> {
    if Path::new(source).is_absolute() || source.starts_with("./") || source.starts_with("../") {
        let output = Command::new("git")
            .args(["-C", source, "config", "--get", "remote.origin.url"])
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()?;
        if !output.status.success() {
            return invalid();
        }
        return Ok(SourceId::parse(String::from_utf8(output.stdout).map_err(|_| WireError::InvalidKnobValue)?.trim())?);
    }
    Ok(SourceId::parse(source)?)
}
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Result<Self> {
        let root = fs::canonicalize(std::env::temp_dir())?.join(format!(
            "haligward-preview-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| CoreError::EvidenceUnavailable)?
                .as_nanos()
        ));
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(&root)?;
        Ok(Self(root))
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn skill_check(root: &Path) -> Result<Value> {
    fn walk(
        root: &Path,
        path: &Path,
        depth: u32,
        files: &mut BTreeMap<String, SkillFile>,
        total: &mut u64,
    ) -> Result<()> {
        if depth > 64 {
            return Err(CoreError::PathDepthExceeded.into());
        }
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() {
            return Err(CoreError::PathEscapeRefused.into());
        }
        if meta.is_dir() {
            for entry in fs::read_dir(path)? {
                walk(root, &entry?.path(), depth + 1, files, total)?;
            }
        } else if meta.is_file() {
            let mut bytes = Vec::new();
            fs::File::open(path)?.take(64 * 1024 * 1024 + 1).read_to_end(&mut bytes)?;
            *total += bytes.len() as u64;
            if files.len() >= 16384 || *total > 64 * 1024 * 1024 {
                return Err(CoreError::SkillBoundsExceeded.into());
            }
            let rel = path
                .strip_prefix(root)
                .map_err(|_| WireError::PathEscapeRefused)?
                .to_str()
                .ok_or(WireError::InvalidKnobValue)?
                .to_owned();
            files.insert(rel, SkillFile { bytes, executable: meta.permissions().mode() & 0o111 != 0, symlink: false });
        } else {
            return Err(CoreError::PathEscapeRefused.into());
        }
        Ok(())
    }
    let mut files = BTreeMap::new();
    // Refuse symlink ancestors before reading package files.
    for ancestor in root.ancestors() {
        if !ancestor.as_os_str().is_empty() && fs::symlink_metadata(ancestor)?.file_type().is_symlink() {
            return Err(CoreError::PathEscapeRefused.into());
        }
    }
    walk(root, root, 0, &mut files, &mut 0)?;
    let raw = files
        .get("agent-skill.json")
        .or_else(|| files.get("csk-skill.json"))
        .map(|f| json_ccj::parse(&f.bytes))
        .transpose()?
        .unwrap_or(json!({"schema_version":1,"name":"skill"}));
    haligward_core::check_skill_inert(
        raw.get("commands").and_then(Value::as_object).is_some_and(|m| !m.is_empty()),
        ["build", "driver", "execution_policy"].iter().any(|key| raw.get(key).is_some()),
    )?;
    let manifest = SkillManifest::parse(&json_ccj::canonical(&raw)?)?;
    let producer = manifest.raw().get("files").cloned().unwrap_or(json!({"include":[],"exclude":[]}));
    let filter = SkillFilter {
        producer: json_ccj::decode::<FileSelection>(&json_ccj::canonical(&producer)?)?,
        consumer: FileSelection::default(),
    };
    let issues = filter.check(&files)?;
    let quick = quick_validate(&files.get("SKILL.md").ok_or(CoreError::RequiredSkillFileMissing)?.bytes);
    Ok(
        json!({"ok":quick == QuickValidateExit::Valid && !issues.iter().any(|i| i.severity == "error"),"quick_validate":quick as u8,"issues":issues}),
    )
}
fn run() -> Result<bool> {
    let cli = Cli::parse()?;
    if matches!(cli.args.as_slice(), [arg] if ["--version", "-V", "version"].contains(&arg.as_str())) {
        println!("haligward {}", env!("CARGO_PKG_VERSION"));
        return Ok(true);
    }
    if cli.args.iter().take_while(|arg| arg.as_str() != "--").any(|arg| ["--help", "-h"].contains(&arg.as_str()))
        || matches!(cli.args.as_slice(), [arg] if arg == "help")
    {
        println!("{HELP}");
        return Ok(true);
    }
    let value = cli.dispatch()?;
    if let Some(text) = value
        .as_str()
        .or_else(|| text(&value, "/human_report"))
        .filter(|_| matches!(cli.options.format, OutputFormat::Compact))
    {
        println!("{text}");
    } else {
        println!("{}", cli.api.render(&value, cli.options.format)?);
    }
    Ok(value.get("ok").and_then(Value::as_bool) != Some(false))
}
fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("{}", error_value(&error));
            ExitCode::FAILURE
        }
    }
}
