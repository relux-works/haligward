//! Shared guide/schema/query/mutation engine for both CLI frontends.
use crate::{
    Result, ShellError,
    config_store::{ConfigOp, ConfigStore, TOP_KEYS, path_text, redact},
};
use haligward_core::{Harness, VerdictKind, homes_txn::harness_from_index};
use haligward_wire::{
    WireError,
    agentquery::{self, OutputFormat, Query, Statement},
    ident::{HarnessExt, SourceId, provider_role},
    knob::{KnobAddress, ProfileSel, parse_knob_path, parse_knob_string, parse_knob_value},
    providers_wire::{ProviderEntry, valid_attachment_slot},
};
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy)]
pub struct ApiOptions {
    pub dry_run: bool,
    pub confirm: bool,
    pub format: OutputFormat,
}
impl Default for ApiOptions {
    fn default() -> Self {
        Self {
            dry_run: false,
            confirm: false,
            format: OutputFormat::Compact,
        }
    }
}
#[derive(Debug, Clone)]
pub struct AgentApi {
    pub store: ConfigStore,
}
struct Operation {
    name: &'static str,
    args: &'static [&'static str],
    mutation: bool,
}
const OPS: &[Operation] = &[
    Operation {
        name: "guide",
        args: &["topic"],
        mutation: false,
    },
    Operation {
        name: "schema",
        args: &[],
        mutation: false,
    },
    Operation {
        name: "status",
        args: &[],
        mutation: false,
    },
    Operation {
        name: "config",
        args: &[],
        mutation: false,
    },
    Operation {
        name: "env",
        args: &["knob", "path"],
        mutation: false,
    },
    Operation {
        name: "env_configured",
        args: &["knob", "path"],
        mutation: false,
    },
    Operation {
        name: "env_effective",
        args: &["knob", "path"],
        mutation: false,
    },
    Operation {
        name: "source_signers",
        args: &["source"],
        mutation: false,
    },
    Operation {
        name: "get_source_signers",
        args: &["source"],
        mutation: false,
    },
    Operation {
        name: "runtimes",
        args: &[],
        mutation: false,
    },
    Operation {
        name: "providers",
        args: &[],
        mutation: false,
    },
    Operation {
        name: "attachments",
        args: &[],
        mutation: false,
    },
    Operation {
        name: "set_env",
        args: &["knob", "value", "path"],
        mutation: true,
    },
    Operation {
        name: "unset_env",
        args: &["knob", "path"],
        mutation: true,
    },
    Operation {
        name: "set_source_signers",
        args: &["source", "signers"],
        mutation: true,
    },
    Operation {
        name: "unset_source_signer",
        args: &["source"],
        mutation: true,
    },
    Operation {
        name: "set_credential_store",
        args: &["harness", "store", "profile"],
        mutation: true,
    },
    Operation {
        name: "unset_credential_store",
        args: &["harness", "profile"],
        mutation: true,
    },
    Operation {
        name: "set_runtime",
        args: &["harness", "enabled", "binary", "credential_store", "notes"],
        mutation: true,
    },
    Operation {
        name: "enable_runtime",
        args: &["harness"],
        mutation: true,
    },
    Operation {
        name: "disable_runtime",
        args: &["harness"],
        mutation: true,
    },
    Operation {
        name: "unset_runtime",
        args: &["harness"],
        mutation: true,
    },
    Operation {
        name: "set_provider",
        args: &[
            "role",
            "entry",
            "executable",
            "args",
            "timeout_seconds",
            "env",
            "enabled",
        ],
        mutation: true,
    },
    Operation {
        name: "unset_provider",
        args: &["role"],
        mutation: true,
    },
    Operation {
        name: "set_attachment",
        args: &[
            "slot",
            "entry",
            "executable",
            "args",
            "allowed_env_keys",
            "ingress_args",
            "timeout_seconds",
            "enabled",
        ],
        mutation: true,
    },
    Operation {
        name: "unset_attachment",
        args: &["slot"],
        mutation: true,
    },
    Operation {
        name: "set_top",
        args: &["key", "value"],
        mutation: true,
    },
    Operation {
        name: "unset_top",
        args: &["key"],
        mutation: true,
    },
    Operation {
        name: "set_startup_verification",
        args: &["level"],
        mutation: true,
    },
    Operation {
        name: "use_profile",
        args: &["profile"],
        mutation: true,
    },
];
type Arguments = BTreeMap<String, Value>;
fn operation(name: &str) -> Result<&'static Operation> {
    OPS.iter()
        .find(|o| o.name == name)
        .ok_or_else(|| WireError::UnknownKnob.into())
}
fn required<'a>(args: &'a Arguments, name: &str) -> Result<&'a Value> {
    args.get(name)
        .ok_or_else(|| WireError::InvalidKnobValue.into())
}
fn string<'a>(args: &'a Arguments, name: &str) -> Result<&'a str> {
    required(args, name)?
        .as_str()
        .ok_or_else(|| WireError::InvalidKnobValue.into())
}
fn optional_string(args: &Arguments, name: &str) -> Result<Option<String>> {
    args.get(name)
        .map(|v| {
            v.as_str()
                .map(str::to_owned)
                .ok_or_else(|| WireError::InvalidKnobValue.into())
        })
        .transpose()
}
fn optional_bool(args: &Arguments, name: &str) -> Result<Option<bool>> {
    args.get(name)
        .map(|v| {
            v.as_bool()
                .ok_or_else(|| WireError::InvalidKnobValue.into())
        })
        .transpose()
}
fn address(args: &Arguments) -> Result<Option<KnobAddress>> {
    match (args.get("knob"), args.get("path")) {
        (Some(_), Some(_)) => Err(WireError::DuplicateArgument.into()),
        (Some(v), None) => Ok(Some(parse_knob_string(
            v.as_str().ok_or(WireError::InvalidKnobValue)?,
        )?)),
        (None, Some(v)) => {
            let path: Vec<String> =
                serde_json::from_value(v.clone()).map_err(|_| WireError::InvalidKnobValue)?;
            Ok(Some(parse_knob_path(&path)?))
        }
        (None, None) => Ok(None),
    }
}
fn must_address(args: &Arguments) -> Result<KnobAddress> {
    address(args)?.ok_or_else(|| WireError::InvalidKnobValue.into())
}
fn normalize(statement: &Statement) -> Result<Arguments> {
    let op = operation(&statement.operation)?;
    let args = statement.normalize_arguments(op.args, &["enabled", "confirm", "dry_run"])?;
    if args.keys().any(|k| {
        !op.args.contains(&k.as_str())
            && !(op.mutation && ["confirm", "dry_run"].contains(&k.as_str()))
    }) {
        return Err(WireError::UnknownField.into());
    }
    Ok(args)
}
fn mutation(name: &str, args: &Arguments) -> Result<ConfigOp> {
    let harness = || -> Result<Harness> { Ok(Harness::parse(string(args, "harness")?)?) };
    let profile = || -> Result<ProfileSel> {
        Ok(ProfileSel::parse(
            optional_string(args, "profile")?.as_deref().unwrap_or("*"),
        )?)
    };
    let source = || -> Result<SourceId> { Ok(SourceId::parse(string(args, "source")?)?) };
    Ok(match name {
        "set_env" => {
            let a = must_address(args)?;
            let v = parse_knob_value(&a, required(args, "value")?.clone())?;
            ConfigOp::SetEnv(a, v)
        }
        "unset_env" => ConfigOp::UnsetEnv(must_address(args)?),
        "set_source_signers" => {
            ConfigOp::SetSourceSigners(source()?, required(args, "signers")?.clone())
        }
        "unset_source_signer" => ConfigOp::UnsetSourceSigner(source()?),
        "set_credential_store" => {
            ConfigOp::SetCredentialStore(profile()?, harness()?, string(args, "store")?.into())
        }
        "unset_credential_store" => ConfigOp::UnsetCredentialStore(profile()?, harness()?),
        "set_runtime" | "enable_runtime" | "disable_runtime" => ConfigOp::SetRuntime {
            harness: harness()?,
            enabled: match name {
                "enable_runtime" => Some(true),
                "disable_runtime" => Some(false),
                _ => optional_bool(args, "enabled")?,
            },
            binary: optional_string(args, "binary")?,
            credential_store: optional_string(args, "credential_store")?,
            notes: optional_string(args, "notes")?,
        },
        "unset_runtime" => ConfigOp::UnsetRuntime(harness()?),
        "set_provider" => {
            let role = provider_role(string(args, "role")?)?;
            let value = if let Some(entry) = args.get("entry") {
                if args
                    .keys()
                    .any(|k| !["role", "entry", "confirm", "dry_run"].contains(&k.as_str()))
                {
                    return Err(WireError::DuplicateArgument.into());
                }
                entry.clone()
            } else {
                Value::Object(
                    args.iter()
                        .filter(|(k, _)| !["role", "confirm", "dry_run"].contains(&k.as_str()))
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect(),
                )
            };
            let entry: ProviderEntry = serde_json::from_value(value)?;
            entry.validate()?;
            ConfigOp::SetProvider(role, entry)
        }
        "unset_provider" => ConfigOp::UnsetProvider(provider_role(string(args, "role")?)?),
        "set_attachment" => {
            let slot = string(args, "slot")?;
            if !valid_attachment_slot(slot) {
                return Err(WireError::InvalidKnobValue.into());
            }
            let (patch, replace) = if let Some(entry) = args.get("entry") {
                if args
                    .keys()
                    .any(|k| !["slot", "entry", "confirm", "dry_run"].contains(&k.as_str()))
                {
                    return Err(WireError::DuplicateArgument.into());
                }
                (entry.clone(), true)
            } else {
                let fields: serde_json::Map<String, Value> = args
                    .iter()
                    .filter(|(k, _)| !["slot", "confirm", "dry_run"].contains(&k.as_str()))
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                if fields.is_empty() {
                    return Err(WireError::InvalidKnobValue.into());
                }
                (Value::Object(fields), false)
            };
            ConfigOp::SetAttachment {
                slot: slot.into(),
                patch,
                replace,
            }
        }
        "unset_attachment" => {
            let slot = string(args, "slot")?;
            if !valid_attachment_slot(slot) {
                return Err(WireError::InvalidKnobValue.into());
            }
            ConfigOp::UnsetAttachment(slot.into())
        }
        "set_top" => ConfigOp::SetTop(
            string(args, "key")?.into(),
            required(args, "value")?.clone(),
        ),
        "unset_top" => ConfigOp::UnsetTop(string(args, "key")?.into()),
        "set_startup_verification" => ConfigOp::SetStartupVerification(
            required(args, "level")?
                .as_u64()
                .and_then(|n| u8::try_from(n).ok())
                .ok_or(WireError::InvalidKnobValue)?,
        ),
        "use_profile" => ConfigOp::UseProfile(string(args, "profile")?.into()),
        _ => return Err(WireError::UnknownKnob.into()),
    })
}
impl AgentApi {
    pub fn new(store: ConfigStore) -> Self {
        Self { store }
    }
    pub fn schema(&self) -> Value {
        let ops: Vec<Value> = OPS.iter().map(|op| json!({"name":op.name,"arguments":op.args,"mutation":op.mutation,"destructive":op.name.starts_with("unset_"),"idempotent":true})).collect();
        json!({"schema":"haligward-agentapi/v1","batch_atomic":true,"batch_behavior":"All statements validate in order against a chained candidate; the final candidate commits once.","operations":ops,"top_level":TOP_KEYS,"formats":["compact","json"],"knob_address_forms":["knob string","path array"],"dry_run":"Full validation; no durable writes"})
    }
    pub fn guide(&self) -> Result<Value> {
        let harnesses: Vec<&str> = (0..4)
            .map(harness_from_index)
            .collect::<std::result::Result<Vec<_>, _>>()?
            .iter()
            .map(|h| h.canonical())
            .collect();
        Ok(
            json!({"schema":"haligward-configurator-guide/v1","host":{"os":std::env::consts::OS,"arch":std::env::consts::ARCH},"config":self.store.show_status()?,"vocabularies":{"harnesses":harnesses,"credential_stores":["native","file","keychain"],"postures":["permissive","hardened"],"isolation":["shared","isolated"],"schemas":[1,2,3,5,7,11,12],"startup_verification":[0,1,2,3]},"api":self.schema(),"examples":["m 'set_env(path=[\"isolation\",\"*\",\"codex\"], value=\"isolated\")' --dry-run","q 'env_configured(knob=\"source_signers.github.com/example-org/repo\")'","m 'unset_source_signer(source=\"github.com/example-org/repo\")' --confirm"]}),
        )
    }
    pub fn query(&self, dsl: &str, options: ApiOptions) -> Result<Value> {
        self.execute(dsl, false, options)
    }
    pub fn mutate(&self, dsl: &str, options: ApiOptions) -> Result<Value> {
        self.execute(dsl, true, options)
    }
    pub fn execute(&self, dsl: &str, mutations: bool, options: ApiOptions) -> Result<Value> {
        self.execute_query(&agentquery::parse(dsl)?, mutations, options)
    }
    pub fn execute_query(
        &self,
        query: &Query,
        mutations: bool,
        options: ApiOptions,
    ) -> Result<Value> {
        // Roundtrip through the bounded wire parser even for programmatically built CLI ASTs.
        let query = agentquery::parse(&agentquery::render(query)?)?;
        let mut prepared = Vec::new();
        for stmt in &query.statements {
            let op = operation(&stmt.operation)?;
            if op.mutation != mutations {
                return Err(WireError::UnknownKnob.into());
            }
            if op.mutation
                && stmt
                    .fields
                    .iter()
                    .any(|f| !["ok", "dry_run", "config", "path"].contains(&f.as_str()))
            {
                return Err(WireError::UnknownField.into());
            }
            let args = normalize(stmt)?;
            let dry_run = options.dry_run || optional_bool(&args, "dry_run")?.unwrap_or(false);
            let confirm = options.confirm || optional_bool(&args, "confirm")?.unwrap_or(false);
            if op.mutation && op.name.starts_with("unset_") && !confirm {
                return Err(ShellError::ConfirmationRequired);
            }
            let edit = if op.mutation {
                Some(mutation(op.name, &args)?)
            } else {
                None
            };
            prepared.push((stmt, args, edit, dry_run, confirm));
        }
        let edits = prepared
            .iter()
            .filter_map(|(_, _, edit, dry, confirm)| edit.clone().map(|op| (op, *dry, *confirm)))
            .collect::<Vec<_>>();
        let mut outcomes = if mutations {
            self.store.apply_edits(&edits)?
        } else {
            Vec::new()
        }
        .into_iter();
        let mut results = Vec::new();
        for (stmt, args, edit, dry_run, _) in prepared {
            let value = if edit.is_some() {
                let outcome = outcomes.next().ok_or(WireError::InvalidKnobValue)?;
                json!({"ok":true,"dry_run":dry_run,"config":redact(outcome.effective.raw().clone()),"path":path_text(&outcome.source_path)?})
            } else {
                self.read(&stmt.operation, &args)?
            };
            results.push(project(value, &stmt.fields)?);
        }
        if results.len() == 1 {
            results.pop().ok_or_else(|| WireError::QuerySyntax.into())
        } else {
            Ok(Value::Array(results))
        }
    }
    pub fn render(&self, value: &Value, format: OutputFormat) -> Result<String> {
        Ok(agentquery::render_output(value, format)?)
    }
    fn read(&self, name: &str, args: &Arguments) -> Result<Value> {
        match name {
            "guide" => {
                optional_string(args, "topic")?;
                self.guide()
            }
            "schema" => Ok(self.schema()),
            "status" => self.store.show_status(),
            "env" | "env_effective" => self.store.show_env_effective(address(args)?.as_ref()),
            "env_configured" => self.store.show_env_configured(address(args)?.as_ref()),
            "source_signers" | "get_source_signers" => {
                let source = optional_string(args, "source")?
                    .map(|s| SourceId::parse(&s))
                    .transpose()?;
                if name == "get_source_signers" && source.is_none() {
                    return Err(WireError::InvalidKnobValue.into());
                }
                self.store.show_source_signers(source)
            }
            "runtimes" => self.store.show_runtimes(),
            "providers" => self.store.show_providers(),
            "attachments" => self.store.show_attachments(),
            "config" => Ok(redact(self.store.load_effective()?.effective.raw().clone())),
            _ => Err(WireError::UnknownKnob.into()),
        }
    }
}
fn project(value: Value, fields: &[String]) -> Result<Value> {
    if fields.is_empty() {
        return Ok(value);
    }
    let object = value.as_object().ok_or(WireError::UnknownField)?;
    let mut out = serde_json::Map::new();
    for field in fields {
        out.insert(
            field.clone(),
            object.get(field).cloned().ok_or(WireError::UnknownField)?,
        );
    }
    Ok(Value::Object(out))
}
pub fn error_value(error: &ShellError) -> Value {
    let mut err = serde_json::Map::from_iter([
        ("code".into(), json!(error.code())),
        ("stable_code".into(), json!(error.stable_code())),
        (
            "verdict".into(),
            json!(match error.verdict_kind() {
                VerdictKind::Admit => "Admit",
                VerdictKind::Refuse => "Refuse",
                VerdictKind::Close => "Close",
            }),
        ),
    ]);
    if let Some(detail) = error.detail() {
        err.insert("detail".into(), json!(detail));
    }
    json!({"ok":false,"error":Value::Object(err)})
}
