//! Thin CLI adapter: all policy, parsing and transactions live in core/wire/shell.
#![forbid(unsafe_code)]
use haligward_shell::{
    ShellError,
    agentapi::{AgentApi, ApiOptions, error_value},
    config_store::{ConfigPaths, ConfigStore},
};
use haligward_wire::{
    WireError,
    agentquery::{Argument, OutputFormat, Query, Statement},
    json_ccj,
    knob::{KnobAddress, parse_knob_path, parse_knob_string, parse_knob_value},
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::{self, Write},
    path::PathBuf,
    process::ExitCode,
};

struct Cli {
    home: PathBuf,
    config: Option<PathBuf>,
    options: ApiOptions,
    args: Vec<String>,
}
fn invalid<T>() -> Result<T, ShellError> {
    Err(WireError::InvalidKnobValue.into())
}
fn parse_cli() -> Result<Cli, ShellError> {
    let mut home = std::env::var_os("HOME").map(PathBuf::from);
    let mut config = None;
    let mut options = ApiOptions::default();
    let mut args = Vec::new();
    let argv = std::env::args_os()
        .skip(1)
        .map(|a| a.into_string().map_err(|_| WireError::ConfigUnavailable))
        .collect::<Result<Vec<_>, _>>()?;
    let mut input = argv.into_iter();
    let mut seen = std::collections::BTreeSet::new();
    let mut subcmd_flags = false;
    while let Some(arg) = input.next() {
        let is_global = [
            "--home",
            "--config",
            "--format",
            "--json",
            "--dry-run",
            "--confirm",
        ]
        .contains(&arg.as_str());
        if is_global && (!args.is_empty() && !subcmd_flags) {
            args.push(arg);
            args.extend(input);
            break;
        }
        if is_global && !seen.insert(arg.clone()) {
            return Err(WireError::DuplicateArgument.into());
        }
        match arg.as_str() {
            "--home" => {
                home = Some(PathBuf::from(
                    input.next().ok_or(WireError::InvalidKnobValue)?,
                ))
            }
            "--config" => {
                config = Some(PathBuf::from(
                    input.next().ok_or(WireError::InvalidKnobValue)?,
                ))
            }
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
            "--" => {
                args.extend(input);
                break;
            }
            _ => {
                if args.is_empty()
                    && [
                        "q", "m", "guide", "schema", "status", "config", "show", "validate",
                    ]
                    .contains(&arg.as_str())
                {
                    subcmd_flags = true;
                    args.push(arg);
                } else if subcmd_flags {
                    args.push(arg);
                } else {
                    args.push(arg);
                    args.extend(input);
                    break;
                }
            }
        }
    }
    let home = home.ok_or(WireError::ConfigUnavailable)?;
    home.to_str().ok_or(WireError::ConfigUnavailable)?;
    if let Some(path) = &config {
        path.to_str().ok_or(WireError::ConfigUnavailable)?;
    }
    Ok(Cli {
        home,
        config,
        options,
        args,
    })
}
fn text_args(
    input: &[String],
    positional: &[&str],
    allowed: &[&str],
) -> Result<BTreeMap<String, String>, ShellError> {
    let mut args = BTreeMap::new();
    let mut values = input.iter();
    let mut index = 0;
    while let Some(value) = values.next() {
        let (key, value) = if let Some(key) = value.strip_prefix("--") {
            let key = key.replace('-', "_");
            if !allowed.contains(&key.as_str()) {
                return Err(WireError::UnknownField.into());
            }
            (
                key,
                values.next().ok_or(WireError::InvalidKnobValue)?.clone(),
            )
        } else {
            let key = positional.get(index).ok_or(WireError::InvalidKnobValue)?;
            index += 1;
            ((*key).to_owned(), value.clone())
        };
        if args.insert(key.to_owned(), value).is_some() {
            return Err(WireError::DuplicateArgument.into());
        }
    }
    Ok(args)
}
fn string_knob(address: &KnobAddress) -> bool {
    matches!(
        address,
        KnobAddress::SecurityPosture
            | KnobAddress::CurrentProfile
            | KnobAddress::Permissions { .. }
            | KnobAddress::Isolation { .. }
            | KnobAddress::CredentialStoreDefault { .. }
            | KnobAddress::CredentialStoreProfile { .. }
            | KnobAddress::NativeHome { .. }
    )
}
fn statement(op: &str, values: BTreeMap<String, String>) -> Result<Query, ShellError> {
    let mut args = BTreeMap::new();
    for (key, value) in values {
        let typed = [
            "path",
            "signers",
            "entry",
            "args",
            "env",
            "timeout_seconds",
            "enabled",
            "level",
        ]
        .contains(&key.as_str());
        args.insert(
            key,
            if typed {
                json_ccj::parse(value.as_bytes())?
            } else {
                Value::String(value)
            },
        );
    }
    if op == "set_env" {
        let address = match (args.get("knob"), args.get("path")) {
            (Some(k), None) => parse_knob_string(k.as_str().ok_or(WireError::InvalidKnobValue)?)?,
            (None, Some(p)) => parse_knob_path(
                &serde_json::from_value::<Vec<String>>(p.clone())
                    .map_err(|_| WireError::InvalidKnobValue)?,
            )?,
            (Some(_), Some(_)) => return Err(WireError::DuplicateArgument.into()),
            _ => return invalid(),
        };
        let value = args
            .get("value")
            .and_then(Value::as_str)
            .ok_or(WireError::InvalidKnobValue)?;
        let value = if string_knob(&address) {
            Value::String(value.into())
        } else {
            json_ccj::parse(value.as_bytes())?
        };
        parse_knob_value(&address, value.clone())?;
        args.insert("value".into(), value);
    }
    if op == "set_top" {
        let key = args
            .get("key")
            .and_then(Value::as_str)
            .ok_or(WireError::InvalidKnobValue)?;
        let value = args
            .get("value")
            .and_then(Value::as_str)
            .ok_or(WireError::InvalidKnobValue)?;
        let value = if [
            "default_agents",
            "allowed_sources",
            "disable_builtin_registries",
            "audit",
            "audit_registries",
            "execution",
            "script_interpreters",
        ]
        .contains(&key)
        {
            json_ccj::parse(value.as_bytes())?
        } else {
            json!(value)
        };
        args.insert("value".into(), value);
    }
    Ok(Query {
        statements: vec![Statement {
            operation: op.into(),
            args: args
                .into_iter()
                .map(|(key, value)| Argument {
                    key: Some(key),
                    value,
                })
                .collect(),
            fields: vec![],
        }],
    })
}
fn adapt(args: &[String]) -> Result<(Query, bool), ShellError> {
    let (command, tail) = args.split_first().ok_or(WireError::QuerySyntax)?;
    let mut tail = tail;
    let (op, positional, allowed): (&str, &[&str], &[&str]) = match command.as_str() {
        "guide" | "help" | "--help" | "-h" => ("guide", &[], &["topic"]),
        "schema" => ("schema", &[], &[]),
        "status" | "validate" => ("status", &[], &[]),
        "show" | "config" => ("config", &[], &[]),
        "get" => ("env_effective", &["knob"], &["knob", "path"]),
        "set" => ("set_top", &["key", "value"], &["key", "value"]),
        "unset" => ("unset_top", &["key"], &["key"]),
        "env" => {
            let action = tail.first().map(String::as_str).unwrap_or("show");
            if !tail.is_empty() {
                tail = tail.get(1..).ok_or(WireError::QuerySyntax)?;
            }
            match action {
                "show" | "get" => ("env_effective", &["knob"], &["knob", "path"]),
                "configured" => ("env_configured", &["knob"], &["knob", "path"]),
                "set" => ("set_env", &["knob", "value"], &["knob", "path", "value"]),
                "unset" => ("unset_env", &["knob"], &["knob", "path"]),
                _ => return invalid(),
            }
        }
        "source-signers" => {
            let action = tail.first().map(String::as_str).unwrap_or("list");
            if !tail.is_empty() {
                tail = tail.get(1..).ok_or(WireError::QuerySyntax)?;
            }
            match action {
                "list" => ("source_signers", &[], &[]),
                "get" => ("get_source_signers", &["source"], &["source"]),
                "set" => (
                    "set_source_signers",
                    &["source", "signers"],
                    &["source", "signers"],
                ),
                "unset" => ("unset_source_signer", &["source"], &["source"]),
                _ => return invalid(),
            }
        }
        "runtime" => {
            let action = tail.first().map(String::as_str).unwrap_or("list");
            if !tail.is_empty() {
                tail = tail.get(1..).ok_or(WireError::QuerySyntax)?;
            }
            match action {
                "list" => ("runtimes", &[], &[]),
                "guide" => ("guide", &[], &[]),
                "set" => (
                    "set_runtime",
                    &["harness"],
                    &["harness", "enabled", "binary", "credential_store", "notes"],
                ),
                "enable" => ("enable_runtime", &["harness"], &["harness"]),
                "disable" => ("disable_runtime", &["harness"], &["harness"]),
                "unset" => ("unset_runtime", &["harness"], &["harness"]),
                _ => return invalid(),
            }
        }
        "provider" => {
            let action = tail.first().map(String::as_str).unwrap_or("list");
            if !tail.is_empty() {
                tail = tail.get(1..).ok_or(WireError::QuerySyntax)?;
            }
            match action {
                "list" => ("providers", &[], &[]),
                "set" => (
                    "set_provider",
                    &["role", "executable"],
                    &[
                        "role",
                        "executable",
                        "entry",
                        "args",
                        "timeout_seconds",
                        "env",
                        "enabled",
                    ],
                ),
                "unset" => ("unset_provider", &["role"], &["role"]),
                _ => return invalid(),
            }
        }
        "credential-store" => {
            let action = tail.first().map(String::as_str).unwrap_or("get");
            if !tail.is_empty() {
                tail = tail.get(1..).ok_or(WireError::QuerySyntax)?;
            }
            if action == "get" {
                let values = text_args(tail, &["harness", "profile"], &["harness", "profile"])?;
                let harness = values.get("harness").ok_or(WireError::InvalidKnobValue)?;
                let profile = values.get("profile").map(String::as_str).unwrap_or("*");
                return Ok((
                    statement(
                        "env_effective",
                        BTreeMap::from([(
                            "path".into(),
                            json!(["credential_store", profile, harness]).to_string(),
                        )]),
                    )?,
                    false,
                ));
            }
            match action {
                "set" => (
                    "set_credential_store",
                    &["harness", "store", "profile"],
                    &["harness", "store", "profile"],
                ),
                "unset" => (
                    "unset_credential_store",
                    &["harness", "profile"],
                    &["harness", "profile"],
                ),
                _ => return invalid(),
            }
        }
        "startup-verification" => ("set_startup_verification", &["level"], &["level"]),
        _ => return Err(WireError::UnknownKnob.into()),
    };
    let values = text_args(tail, positional, allowed)?;
    let mutation = op.starts_with("set_")
        || op.starts_with("unset_")
        || op.ends_with("_runtime") && op != "runtimes";
    Ok((statement(op, values)?, mutation))
}
fn run() -> anyhow::Result<()> {
    let cli = parse_cli()?;
    if matches!(cli.args.as_slice(), [arg] if arg == "--version" || arg == "version") {
        writeln!(
            io::stdout().lock(),
            "haligward-configurator {}",
            env!("CARGO_PKG_VERSION")
        )?;
        return Ok(());
    }
    let api = AgentApi::new(ConfigStore::new(ConfigPaths::new(cli.home, cli.config)));
    let value = match cli.args.as_slice() {
        [command, dsl] if command == "q" || command == "m" => {
            api.execute(dsl, command == "m", cli.options)?
        }
        [] => api.guide()?,
        args => {
            let (query, mutation) = adapt(args)?;
            api.execute_query(&query, mutation, cli.options)?
        }
    };
    writeln!(
        io::stdout().lock(),
        "{}",
        api.render(&value, cli.options.format)?
    )?;
    Ok(())
}
fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            if error
                .downcast_ref::<io::Error>()
                .is_some_and(|e| e.kind() == io::ErrorKind::BrokenPipe)
            {
                return ExitCode::SUCCESS;
            }
            if let Some(error) = error.downcast_ref::<ShellError>() {
                let _ = writeln!(io::stderr().lock(), "{}", error_value(error));
            } else {
                let _ = writeln!(
                    io::stderr().lock(),
                    "{}",
                    json!({"ok":false,"error":{"code":"config_unavailable","verdict":"Close"}})
                );
            }
            ExitCode::FAILURE
        }
    }
}
