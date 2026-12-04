//! Replay of the pure wire-level cases: CCJ-1, closure order, locks, manifests,
//! skill guards and `.agent-environment` markers.
use crate::{
    loc,
    outcome::{Expect, check_outcome, outcome},
    vectors::{GuardFile, OrderMember, PrecedenceSpec, SourceParse},
};
use haligward_core as hc;
use haligward_wire::{
    WireError,
    context::{
        ContextLock, ContextManifest, EnvMarker, LockMember, Precedence, QuickValidateExit,
        SkillFile, SkillFilter, SkillManifest, emitted_order, quick_validate,
        render_root_context_v2,
    },
    ident::SourceId,
    json_ccj,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

fn bytes_of(value: &Value) -> Result<Vec<u8>, String> {
    serde_json::to_vec(value).map_err(|e| format!("vector is not serialisable: {e}"))
}

pub fn ccj1(
    input: &str,
    require_canonical: bool,
    canonical: Option<&str>,
    expect: &Expect,
) -> Result<(), String> {
    let parsed = if require_canonical {
        json_ccj::require_canonical(input.as_bytes())
    } else {
        json_ccj::parse(input.as_bytes())
    };
    let result = parsed.and_then(|v| json_ccj::canonical(&v));
    check_outcome(&outcome(&result), expect)?;
    match (&result, canonical) {
        (Ok(bytes), Some(want)) if bytes.as_slice() != want.as_bytes() => Err(format!(
            "canonical bytes {:?} != pinned {:?}",
            String::from_utf8_lossy(bytes),
            want
        )),
        _ => Ok(()),
    }
}

fn lock_member(m: &OrderMember, weight: i64) -> LockMember {
    LockMember {
        kind: "context".into(),
        name: m.name.clone(),
        source: String::new(),
        directory: String::new(),
        version: "1.0.0".into(),
        commit: String::new(),
        state_sha256: String::new(),
        weight,
        required_by: m.required_by.clone(),
        overlay: false,
    }
}

fn names(order: &[LockMember]) -> Vec<String> {
    order.iter().map(|m| m.name.clone()).collect()
}

pub fn emitted(
    members: &[OrderMember],
    winner: &str,
    placement: &str,
    order: &[String],
    expect: &Expect,
) -> Result<(), String> {
    let rules = Precedence {
        winner: winner.into(),
        placement: placement.into(),
    }
    .rules();
    let (w, p) = match rules {
        Ok(pair) => pair,
        // An unknown precedence word is a legitimate refusal, not a malformed vector.
        Err(e) => {
            let refused: Result<(), WireError> = Err(e);
            return check_outcome(&outcome(&refused), expect);
        }
    };
    let real: Vec<LockMember> = members.iter().map(|m| lock_member(m, m.weight)).collect();
    let result = emitted_order(&real, w, p);
    check_outcome(&outcome(&result), expect)?;
    let Ok(out) = result else { return Ok(()) };
    if names(&out) != order {
        return Err(format!("order {:?} != pinned {:?}", names(&out), order));
    }
    // Independent oracle: with every weight equal the order is the pure Kahn order,
    // so each adjacent pair must satisfy the core comparator built on it.
    let flat: Vec<LockMember> = members.iter().map(|m| lock_member(m, 0)).collect();
    let topo =
        names(&emitted_order(&flat, w, p).map_err(|e| format!("topological probe: {}", e.code()))?);
    let weight_of: BTreeMap<&str, i64> = members
        .iter()
        .map(|m| (m.name.as_str(), m.weight))
        .collect();
    let index_of = |n: &str| {
        topo.iter()
            .position(|t| t == n)
            .and_then(|i| u32::try_from(i).ok())
    };
    for pair in out.windows(2) {
        let [a, b] = pair else { continue };
        let (Some(ta), Some(tb)) = (index_of(&a.name), index_of(&b.name)) else {
            return Err("member missing from topological probe".into());
        };
        let cmp = hc::compare_emitted_members(
            weight_of.get(a.name.as_str()).copied().unwrap_or_default(),
            ta,
            weight_of.get(b.name.as_str()).copied().unwrap_or_default(),
            tb,
            w,
            p,
        );
        if !matches!(cmp, hc::OrderCmp::Less) {
            return Err(format!(
                "core comparator disagrees on {} before {}",
                a.name, b.name
            ));
        }
    }
    Ok(())
}

pub fn lock_validate(lock: &Value, expect: &Expect) -> Result<(), String> {
    let result = ContextLock::parse(&bytes_of(lock)?);
    check_outcome(&outcome(&result), expect)
}

#[allow(clippy::too_many_arguments)]
pub fn lock_read(
    lock: &Value,
    schema: u16,
    canonical: &str,
    sha256: &str,
    emitted_names: &[String],
    header: Option<&str>,
    precedence: Option<&PrecedenceSpec>,
    upgrade: &Expect,
) -> Result<(), String> {
    check_outcome(
        &outcome(&hc::lock_schema_readable(schema)),
        &Expect::default(),
    )?;
    let parsed =
        ContextLock::parse(&bytes_of(lock)?).map_err(|e| format!("lock refused: {}", e.code()))?;
    if parsed.schema_version != schema {
        return Err(format!("schema {} != {}", parsed.schema_version, schema));
    }
    let bytes = parsed
        .canonical()
        .map_err(|e| format!("canonical: {}", e.code()))?;
    if bytes.as_slice() != canonical.as_bytes() {
        return Err(format!(
            "canonical bytes differ from pinned form: {}",
            String::from_utf8_lossy(&bytes)
        ));
    }
    let digest = hex::encode(Sha256::digest(canonical.as_bytes()));
    if digest != sha256 {
        return Err(format!(
            "pinned digest {sha256} != independent digest {digest}"
        ));
    }
    let lock_hash = parsed.hash().map_err(|e| format!("hash: {}", e.code()))?;
    if lock_hash != format!("sha256:{sha256}") {
        return Err(format!(
            "lock integrity digest {lock_hash} != sha256:{sha256}"
        ));
    }
    let prec = parsed.precedence.clone().unwrap_or_default();
    let (w, p) = prec.rules().map_err(|e| e.code().to_owned())?;
    let order = emitted_order(&parsed.members, w, p).map_err(|e| e.code().to_owned())?;
    if names(&order) != emitted_names {
        return Err(format!(
            "emitted order {:?} != pinned {:?}",
            names(&order),
            emitted_names
        ));
    }
    if let Some(want) = header {
        let precedence = precedence
            .map(|s| Precedence {
                winner: s.winner.clone(),
                placement: s.placement.clone(),
            })
            .unwrap_or(prec);
        let rendered = render_root_context_v2(&parsed, &lock_hash, &precedence)
            .map_err(|e| e.code().to_owned())?;
        if rendered != want {
            return Err(format!("root context header differs:\n{rendered}"));
        }
    }
    let upgraded = parsed.canonical_v6(Vec::new());
    check_outcome(&outcome(&upgraded), upgrade)?;
    if let Ok(bytes) = upgraded {
        let again = ContextLock::parse(&bytes).map_err(|e| e.code().to_owned())?;
        if again.schema_version != 6 || again.hash_version != Some(2) {
            return Err("writer did not emit the current schema".into());
        }
    }
    Ok(())
}

pub fn context_manifest(manifest: &Value, is_root: bool, expect: &Expect) -> Result<(), String> {
    let parsed = ContextManifest::parse(&bytes_of(manifest)?);
    let result = parsed.and_then(|m| {
        m.validate_root(is_root)?;
        Ok(m)
    });
    check_outcome(&outcome(&result), expect)?;
    // The core scalar rule must agree with the wire decision whenever the wire
    // layer got far enough to evaluate the rule at all.
    let declares = manifest.get("weights").is_some();
    let core_refuses = hc::check_non_root_weights(is_root, declares).is_err();
    let wire_refuses = matches!(&result, Err(WireError::NonRootWeightsForbidden));
    if (result.is_ok() || wire_refuses) && core_refuses != wire_refuses {
        return Err("core and wire disagree on non-root weights".into());
    }
    Ok(())
}

pub fn skill_manifest(manifest: &Value, expect: &Expect) -> Result<(), String> {
    let result = SkillManifest::parse(&bytes_of(manifest)?);
    check_outcome(&outcome(&result), expect)
}

fn guard_bytes(file: &GuardFile) -> Vec<u8> {
    let mut text = file.parts.concat();
    if let Some(r) = &file.repeat {
        text.push_str(&r.unit.repeat(r.count));
    }
    text.into_bytes()
}

pub fn skill_guard(files: &[GuardFile], issues: &[String], expect: &Expect) -> Result<(), String> {
    let map: BTreeMap<String, SkillFile> = files
        .iter()
        .map(|f| {
            (
                f.path.clone(),
                SkillFile {
                    bytes: guard_bytes(f),
                    executable: f.executable,
                    symlink: false,
                },
            )
        })
        .collect();
    let result = SkillFilter::default().check(&map);
    check_outcome(&outcome(&result), expect)?;
    if let Ok(found) = result {
        let mut got: Vec<String> = found.iter().map(|i| i.code.to_owned()).collect();
        let mut want = issues.to_vec();
        got.sort();
        want.sort();
        if got != want {
            return Err(format!("guard issues {got:?} != pinned {want:?}"));
        }
    }
    Ok(())
}

pub fn quick_validate_case(parts: &[String], valid: bool) -> Result<(), String> {
    let exit = quick_validate(parts.concat().as_bytes());
    let want = if valid {
        QuickValidateExit::Valid
    } else {
        QuickValidateExit::Invalid
    };
    if exit == want {
        Ok(())
    } else {
        Err(format!("quick-validate exit {exit:?}, wanted {want:?}"))
    }
}

pub fn marker_read(
    marker: &Value,
    version: u16,
    readable: &Expect,
    upgrade: &Expect,
    parse: &Expect,
) -> Result<(), String> {
    check_outcome(&outcome(&hc::marker_schema_readable(version)), readable)?;
    let parsed = EnvMarker::parse(&bytes_of(marker)?);
    check_outcome(&outcome(&parsed), parse)?;
    let Ok(parsed) = parsed else { return Ok(()) };
    let written = parsed.write_v4();
    check_outcome(&outcome(&written), upgrade)?;
    if let Ok(bytes) = written {
        let again = EnvMarker::parse(&bytes).map_err(|e| e.code().to_owned())?;
        let keys: BTreeSet<_> = again
            .raw()
            .as_object()
            .map(|o| o.keys().cloned().collect())
            .unwrap_or_default();
        let current = again.raw().get("version").and_then(Value::as_u64) == Some(4)
            && again.raw().get("hash_version").and_then(Value::as_u64) == Some(2);
        if !current || !keys.contains("surfaces") {
            return Err("writer did not emit the current marker schema".into());
        }
    }
    Ok(())
}

/// `B15`: `SourceId` parsing is pure. The crates that own it name no forbidden build
/// subsystem in their manifests or sources, and the parse itself behaves as pinned.
pub fn import_boundary(
    root: &std::path::Path,
    crates: &[String],
    forbidden: &[String],
    sources: &[SourceParse],
    refused: &[String],
) -> Result<(), String> {
    if crates.is_empty() || forbidden.is_empty() {
        return Err("import boundary vector needs crates and forbidden families".into());
    }
    let stems: Vec<&str> = forbidden.iter().map(String::as_str).collect();
    // Detector control: a planted family member must be reported for every stem, and an
    // unrelated identifier must not be.
    for stem in &stems {
        for planted in [
            format!("{stem}_adapter"),
            format!("My{}", stem.to_ascii_uppercase()),
        ] {
            if !loc::family_hit(&planted, &stems) {
                return Err(format!("import detector missed planted {planted:?}"));
            }
        }
    }
    if loc::family_hit("source_id_parse", &stems) {
        return Err("import detector flags an unrelated identifier".into());
    }
    for krate in crates {
        loc::import_boundary(root, krate, &stems)?;
    }
    for case in sources {
        let id =
            SourceId::parse(&case.input).map_err(|e| format!("{:?}: {}", case.input, e.code()))?;
        if id.as_str() != case.canonical {
            return Err(format!(
                "{:?} parsed to {:?}, pinned {:?}",
                case.input,
                id.as_str(),
                case.canonical
            ));
        }
    }
    for input in refused {
        if SourceId::parse(input).is_ok() {
            return Err(format!("{input:?} must be refused"));
        }
    }
    Ok(())
}
