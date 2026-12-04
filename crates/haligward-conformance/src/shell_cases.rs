//! Replay of the shell-level cases: scripted `AgentApi` sessions, dry-run parity,
//! cache keys, managed homes and read-modify-write atomicity.
use crate::{
    outcome::{Expect, check_outcome, outcome},
    sandbox::{Sandbox, options, temp_dir},
    vectors::{ParityCommand, Step},
};
use haligward_core::{HARNESS_ALL_MASK, Harness};
use haligward_shell::{
    config_store::{ConfigOp, ConfigPaths, ConfigStore},
    fs_safe, gitops, homes,
    providers::ProviderRunner,
};
use haligward_wire::{
    context::ContextLock,
    ident::{HarnessExt, SourceId, repo_cache_key},
    knob::{parse_knob_string, parse_knob_value},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fs, io::Read, os::unix::fs::PermissionsExt, path::Path};

fn pointer_checks(
    label: &str,
    doc: &Value,
    expected: &BTreeMap<String, Value>,
) -> Result<(), String> {
    for (ptr, want) in expected {
        let got = doc.pointer(ptr);
        if got != Some(want) {
            return Err(format!("{label} {ptr}: expected {want}, observed {got:?}"));
        }
    }
    Ok(())
}

fn run_step(sb: &Sandbox, step: &Step) -> Result<(), String> {
    let mut result: Option<Value> = None;
    let dsl = step.mutate.as_ref().or(step.query.as_ref());
    if let Some(dsl) = dsl {
        let api = sb.api();
        let opts = options(step.dry_run, step.confirm);
        let r = if step.mutate.is_some() {
            api.mutate(dsl, opts)
        } else {
            api.query(dsl, opts)
        };
        check_outcome(&outcome(&r), &step.expect).map_err(|e| format!("`{dsl}`: {e}"))?;
        result = r.ok();
    }
    if !step.json.is_empty() {
        let doc = result
            .as_ref()
            .ok_or("json checks need an admitted result")?;
        pointer_checks("result", doc, &step.json)?;
    }
    let wants_state = !step.user.is_empty()
        || !step.user_absent.is_empty()
        || !step.effective.is_empty()
        || step.source.is_some();
    if wants_state {
        let loaded = sb
            .store
            .load_effective()
            .map_err(|e| format!("reload: {}", e.code()))?;
        pointer_checks("user", &loaded.user_raw, &step.user)?;
        pointer_checks("effective", loaded.effective.raw(), &step.effective)?;
        for ptr in &step.user_absent {
            if loaded.user_raw.pointer(ptr).is_some() {
                return Err(format!("user {ptr} must be absent"));
            }
        }
        match &step.source {
            None => {}
            Some(Value::Null) => {
                if loaded.source_path.is_some() {
                    return Err("a config source was selected unexpectedly".into());
                }
            }
            Some(Value::String(suffix)) => {
                let ok = loaded
                    .source_path
                    .as_ref()
                    .is_some_and(|p| p.ends_with(suffix));
                if !ok {
                    return Err(format!(
                        "config source {:?} does not end with {suffix}",
                        loaded.source_path
                    ));
                }
            }
            Some(other) => return Err(format!("source must be a string or null, got {other}")),
        }
    }
    for rel in &step.unchanged {
        let want = sb
            .seeded()
            .get(rel)
            .ok_or_else(|| format!("{rel} was not seeded"))?;
        let now = fs::read(sb.temp.path().join(rel)).map_err(|e| format!("{rel}: {e}"))?;
        if &now != want {
            return Err(format!("{rel} was modified"));
        }
    }
    if let Some(written) = step.written
        && sb.store.paths.write_path().exists() != written
    {
        return Err(format!("write destination existence != {written}"));
    }
    Ok(())
}

pub fn agent_script(files: &BTreeMap<String, Value>, steps: &[Step]) -> Result<(), String> {
    let sb = Sandbox::new(files)?;
    for (i, step) in steps.iter().enumerate() {
        run_step(&sb, step).map_err(|e| format!("step {}: {e}", i + 1))?;
    }
    Ok(())
}

/// `HW-KNOB-004`: dry run and apply run the same pipeline and differ only in the write.
pub fn dry_run_parity(
    files: &BTreeMap<String, Value>,
    commands: &[ParityCommand],
) -> Result<(), String> {
    for cmd in commands {
        let (dry_box, apply_box) = (Sandbox::new(files)?, Sandbox::new(files)?);
        let had_destination = dry_box.store.paths.write_path().exists();
        let dry = dry_box.api().mutate(&cmd.dsl, options(true, true));
        let apply = apply_box.api().mutate(&cmd.dsl, options(false, true));
        check_outcome(&outcome(&dry), &cmd.expect)
            .map_err(|e| format!("dry-run `{}`: {e}", cmd.dsl))?;
        check_outcome(&outcome(&apply), &cmd.expect)
            .map_err(|e| format!("apply `{}`: {e}", cmd.dsl))?;
        dry_box.seed_intact()?;
        if dry_box.store.paths.write_path().exists() != had_destination {
            return Err(format!(
                "dry-run `{}` changed the write destination",
                cmd.dsl
            ));
        }
        match (&dry, &apply) {
            (Ok(d), Ok(a)) => {
                if d.get("config") != a.get("config") {
                    return Err(format!(
                        "dry-run result differs from apply for `{}`",
                        cmd.dsl
                    ));
                }
                if !apply_box.store.paths.write_path().exists() {
                    return Err(format!(
                        "apply `{}` wrote nothing (no positive control)",
                        cmd.dsl
                    ));
                }
            }
            _ => {
                if apply_box.store.paths.write_path().exists() != had_destination {
                    return Err(format!("refused apply `{}` left a partial write", cmd.dsl));
                }
            }
        }
    }
    Ok(())
}

/// `HW-KNOB-010` / `B13`: domain-separated hashed cache keys.
pub fn cache_keys(a: &str, b: &str) -> Result<(), String> {
    let (ida, idb) = (
        SourceId::parse(a).map_err(|e| e.code().to_owned())?,
        SourceId::parse(b).map_err(|e| e.code().to_owned())?,
    );
    let (ka, kb) = (repo_cache_key(&ida), repo_cache_key(&idb));
    let independent = hex::encode(Sha256::digest(
        format!("hw-repo-cache-v1:{}", ida.as_str()).as_bytes(),
    ));
    if ka != independent {
        return Err(format!(
            "cache key {ka} is not SHA-256(hw-repo-cache-v1:<id>) = {independent}"
        ));
    }
    let home = Path::new("/example-home");
    let (da, db) = (
        gitops::repo_cache_dir(home, &ida),
        gitops::repo_cache_dir(home, &idb),
    );
    if da != home.join("repos").join(&ka) {
        return Err("cache directory is not keyed by the hashed identity".into());
    }
    match (ida == idb, ka == kb, da == db) {
        (true, true, true) | (false, false, false) => Ok(()),
        _ => Err(format!("cache identity relation broken for {a} vs {b}")),
    }
}

fn catalog_lock() -> Result<ContextLock, String> {
    let lock = json!({"schema_version":6,"hash_version":2,"root":"root","members":[{"kind":"context","name":"root","version":"1.0.0","state_sha256":"a".repeat(64),"weight":0,"overlay":false,"required_by":[]}],"precedence":{"winner":"higher-weight","placement":"winner-last"},"codex_settings":{},"codex_settings_contributions":[],"skill_integrity":[]});
    let bytes = serde_json::to_vec(&lock).map_err(|e| e.to_string())?;
    ContextLock::parse(&bytes).map_err(|e| e.code().to_owned())
}

/// `HW-CORE-005`: disabled harnesses get zero filesystem effect.
pub fn managed_homes(
    mask: u32,
    present: &[String],
    absent: &[String],
    expect: &Expect,
) -> Result<(), String> {
    let temp = temp_dir()?;
    let env_root = temp.path().join("environments/example");
    let lock = catalog_lock()?;
    let result = homes::materialize_managed_homes(
        &env_root,
        "example",
        &lock,
        b"root context\n",
        &BTreeMap::new(),
        mask,
        &BTreeMap::new(),
    );
    check_outcome(&outcome(&result), expect)?;
    for name in present {
        Harness::parse(name).map_err(|e| e.code().to_owned())?;
        if !env_root
            .join(name)
            .join(".agent-environment.json")
            .is_file()
        {
            return Err(format!("enabled harness {name} has no managed home"));
        }
    }
    for name in absent {
        if env_root.join(name).exists() {
            return Err(format!("disabled harness {name} was touched"));
        }
    }
    let created: Vec<String> = match fs::read_dir(&env_root) {
        Ok(rd) => rd
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect(),
        Err(_) => Vec::new(),
    };
    let mut want = present.to_vec();
    want.sort();
    let mut got = created;
    got.sort();
    if got != want {
        return Err(format!(
            "environment root holds {got:?}, expected exactly {want:?}"
        ));
    }
    if mask & !HARNESS_ALL_MASK == 0 && result.is_err() {
        return Err("an in-catalog mask must materialise".into());
    }
    Ok(())
}

fn fresh_store(files: &BTreeMap<String, Value>) -> Result<Sandbox, String> {
    Sandbox::new(files)
}

fn set_env(store: &ConfigStore, knob: &str, value: Value) -> Result<(), String> {
    let address = parse_knob_string(knob).map_err(|e| e.code().to_owned())?;
    let value = parse_knob_value(&address, value).map_err(|e| e.code().to_owned())?;
    store
        .apply_edit(ConfigOp::SetEnv(address, value), false)
        .map(|_| ())
        .map_err(|e| e.code().to_owned())
}

fn base_config(version: u16) -> Value {
    json!({"schema_version":version,"skills_root":"/tmp/example-skills","projects":{}})
}

fn expect_code<T: std::fmt::Debug, E: crate::outcome::Coded>(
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

/// `B17` / `B22`: lock + preimage digests + atomic rename, no stale reload.
pub fn rmw(scenario: &str) -> Result<(), String> {
    match scenario {
        "preimage_changed" => {
            let sb = fresh_store(&BTreeMap::from([(
                ".haligward/config.json".into(),
                base_config(12),
            )]))?;
            set_env(&sb.store, "overlays_allowed", json!(true))?;
            let loaded = sb.store.load_effective().map_err(|e| e.code().to_owned())?;
            // Positive control: an untouched file verifies.
            sb.store
                .verify_preimages(&loaded)
                .map_err(|e| format!("control: {}", e.code()))?;
            fs::write(
                sb.store.paths.write_path(),
                serde_json::to_vec(&base_config(12)).map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;
            expect_code(
                sb.store.verify_preimages(&loaded),
                "Close",
                "config_preimage_changed",
            )
        }
        "discovery_preimage" => {
            let sb = fresh_store(&BTreeMap::from([(
                ".curator/config.json".into(),
                base_config(7),
            )]))?;
            let loaded = sb.store.load_effective().map_err(|e| e.code().to_owned())?;
            sb.store
                .verify_preimages(&loaded)
                .map_err(|e| format!("control: {}", e.code()))?;
            crate::sandbox::write_file(
                sb.temp.path(),
                ".haligward/config.json",
                &serde_json::to_vec(&base_config(12)).map_err(|e| e.to_string())?,
            )?;
            expect_code(
                sb.store.verify_preimages(&loaded),
                "Close",
                "config_preimage_changed",
            )
        }
        "no_delete_before_rename" => {
            let temp = temp_dir()?;
            let path = temp.path().join("state");
            fs_safe::atomic_write_file(&path, b"old", 0o600).map_err(|e| e.code().to_owned())?;
            let mut open_old = fs::File::open(&path).map_err(|e| e.to_string())?;
            fs_safe::atomic_write_file(&path, b"new", 0o600).map_err(|e| e.code().to_owned())?;
            let mut old = String::new();
            open_old
                .read_to_string(&mut old)
                .map_err(|e| e.to_string())?;
            let mode = fs::metadata(&path)
                .map_err(|e| e.to_string())?
                .permissions()
                .mode()
                & 0o777;
            if old != "old"
                || fs::read(&path).map_err(|e| e.to_string())? != b"new"
                || mode != 0o600
            {
                return Err("atomic write did not replace the inode with mode 0600".into());
            }
            // A failing rename must leave the destination untouched.
            let dir = temp.path().join("directory");
            fs::create_dir(&dir).map_err(|e| e.to_string())?;
            fs::write(dir.join("keep"), b"unchanged").map_err(|e| e.to_string())?;
            if fs_safe::atomic_write_file(&dir, b"new", 0o600).is_ok() {
                return Err("rename over a directory succeeded".into());
            }
            if fs::read(dir.join("keep")).map_err(|e| e.to_string())? != b"unchanged" {
                return Err("failed rename damaged the destination".into());
            }
            Ok(())
        }
        "reload_failure_unavailable" => {
            let sb = fresh_store(&BTreeMap::from([(
                ".haligward/config.json".into(),
                base_config(12),
            )]))?;
            let api = sb.api();
            api.query("status() { exists }", options(false, true))
                .map_err(|e| format!("control: {}", e.code()))?;
            let path = sb.store.paths.write_path();
            fs::write(&path, b"{broken").map_err(|e| e.to_string())?;
            if api
                .query("status() { exists }", options(false, true))
                .is_ok()
            {
                return Err("corrupt config answered from stale state".into());
            }
            fs::remove_file(&path).map_err(|e| e.to_string())?;
            fs::create_dir(&path).map_err(|e| e.to_string())?;
            expect_code(
                api.query("status() { exists }", options(false, true)),
                "Close",
                "config_unavailable",
            )?;
            let runner = ProviderRunner::new(sb.store.clone());
            expect_code(
                runner.resolve(haligward_core::ProviderRole::RuntimeProvider, None),
                "Close",
                "config_unavailable",
            )
        }
        "threads_no_lost_update" => {
            let sb = fresh_store(&BTreeMap::from([(
                ".haligward/config.json".into(),
                base_config(12),
            )]))?;
            let edits: [(&str, Value); 5] = [
                ("overlays_allowed", json!(true)),
                ("passable_env_names", json!(["EXAMPLE_SETTING"])),
                ("mcp_package_allowlist", json!(["example-package"])),
                ("current_profile", json!("team.prod")),
                ("native_home.codex", json!("/tmp/example-native")),
            ];
            let results: Vec<Result<(), String>> = std::thread::scope(|scope| {
                let handles: Vec<_> = edits
                    .iter()
                    .map(|(knob, value)| {
                        let store = sb.store.clone();
                        scope.spawn(move || set_env(&store, knob, value.clone()))
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|h| {
                        h.join()
                            .unwrap_or_else(|_| Err("writer thread panicked".into()))
                    })
                    .collect()
            });
            if let Some(Err(e)) = results.iter().find(|r| r.is_err()) {
                return Err(format!("a concurrent writer failed: {e}"));
            }
            let loaded = sb.store.load_effective().map_err(|e| e.code().to_owned())?;
            for (ptr, want) in [
                ("/environments/overlays_allowed", json!(true)),
                (
                    "/environments/passable_env_names",
                    json!(["EXAMPLE_SETTING"]),
                ),
                (
                    "/environments/mcp_package_allowlist",
                    json!(["example-package"]),
                ),
                ("/environments/current_profile", json!("team.prod")),
                (
                    "/environments/native_home/codex_cli",
                    json!("/tmp/example-native"),
                ),
            ] {
                if loaded.user_raw.pointer(ptr) != Some(&want) {
                    return Err(format!("lost update at {ptr}"));
                }
            }
            Ok(())
        }
        other => Err(format!("unknown rmw scenario {other:?}")),
    }
}

/// Builds a store rooted at `root` with the system policy path inside it.
pub fn store_at(root: &Path) -> ConfigStore {
    let mut paths = ConfigPaths::new(root, None);
    paths.system_config_path = root.join("system.json");
    ConfigStore::new(paths)
}

/// `B10`: any system-policy observation other than proven absence closes.
pub fn system_file(scenario: &str) -> Result<(), String> {
    let sb = Sandbox::new(&BTreeMap::new())?;
    let system = sb.store.paths.system_config_path.clone();
    match scenario {
        // Positive control: a proven ENOENT is "no system policy", not an error.
        "absent_is_not_an_error" => sb
            .store
            .load_effective()
            .map(|_| ())
            .map_err(|e| format!("absent system policy: {}", e.code())),
        "world_writable" => {
            fs::write(&system, b"{}").map_err(|e| e.to_string())?;
            fs::set_permissions(&system, fs::Permissions::from_mode(0o666))
                .map_err(|e| e.to_string())?;
            expect_code(sb.store.load_effective(), "Close", "policy_path_untrusted")
        }
        "not_root_owned" => {
            fs::write(&system, b"{}").map_err(|e| e.to_string())?;
            fs::set_permissions(&system, fs::Permissions::from_mode(0o644))
                .map_err(|e| e.to_string())?;
            if nix_is_root() {
                return Ok(());
            }
            expect_code(sb.store.load_effective(), "Close", "policy_path_untrusted")
        }
        "dangling_symlink" => {
            std::os::unix::fs::symlink(sb.temp.path().join("missing"), &system)
                .map_err(|e| e.to_string())?;
            expect_code(sb.store.load_effective(), "Close", "policy_path_untrusted")
        }
        "parent_not_directory" => {
            fs::write(sb.temp.path().join("not-directory"), b"x").map_err(|e| e.to_string())?;
            let mut paths = sb.store.paths.clone();
            paths.system_config_path = sb.temp.path().join("not-directory/config.json");
            expect_code(
                ConfigStore::new(paths).load_effective(),
                "Close",
                "policy_path_untrusted",
            )
        }
        other => Err(format!("unknown system_file scenario {other:?}")),
    }
}

fn nix_is_root() -> bool {
    std::fs::metadata("/")
        .map(|m| std::os::unix::fs::MetadataExt::uid(&m) == 0)
        .unwrap_or(false)
        && std::env::var_os("USER").is_some_and(|u| u == "root")
}
