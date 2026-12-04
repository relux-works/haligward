//! Gate 4: owned-LOC ceiling ratchet and strip boundary (`HW-CORE-001`, `HW-CORE-002`).
//!
//! LOC is the number of physical lines (`wc -l`) of owned production sources. The
//! Aeneas-generated `HaligwardCore.lean` and every test crate are excluded.
use std::{
    fs,
    path::{Path, PathBuf},
};

/// Owned Rust source roots, relative to the workspace root.
pub const OWNED_CRATES: [&str; 5] = [
    "crates/haligward-core",
    "crates/haligward-wire",
    "crates/haligward-shell",
    "crates/haligward-cli",
    "crates/haligward-configurator",
];

/// Owned Lean files (the generated extraction output is deliberately absent).
pub const OWNED_LEAN: [&str; 2] = [
    "lean/HaligwardCore/Proofs.lean",
    "lean/HaligwardCore/CheckAxioms.lean",
];

/// Names of `DELETE_FOREVER` subsystems that must not reappear in owned sources.
///
/// `pi` is not scanned: `haligward-wire` keeps the legacy `system_prompt_files.<profile>.pi`
/// config key for reader compatibility, and a two-letter word cannot be matched reliably.
pub const STRIPPED_NAMES: [&str; 25] = [
    "godriver",
    "rustsource",
    "swiftpm",
    "swiftpmsource",
    "npm",
    "npmsource",
    "pnpm",
    "yarn",
    "nodesource",
    "artifactpolicy",
    "closuregraph",
    "closureexec",
    "buildrepo",
    "buildcache",
    "scriptworker",
    "runtimestore",
    "envsnapshot",
    "hookapproval",
    "muse",
    "opencode",
    "cursor",
    "gemini",
    "windsurf",
    "projectadapter",
    "projectcontext",
];

#[derive(Debug, Clone, Copy)]
pub struct Ceilings {
    pub total: usize,
    pub core: usize,
    /// `wire` + `shell` + `cli` + `configurator` (the `std` side).
    pub std_side: usize,
    pub lean: usize,
}

impl Ceilings {
    /// Ceilings fixed by `HW-CORE-002`.
    pub const SPEC: Self = Self {
        total: 20_930,
        core: 7_490,
        std_side: 9_640,
        lean: 3_800,
    };
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Measurement {
    pub core: usize,
    pub std_side: usize,
    pub lean: usize,
}

impl Measurement {
    pub const fn total(&self) -> usize {
        self.core + self.std_side + self.lean
    }
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok()).map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            rust_files(&path, out)?;
        } else if path.extension().is_some_and(|x| x == "rs") {
            out.push(path);
        }
    }
    Ok(())
}

pub fn count_lines(path: &Path) -> Result<usize, String> {
    let bytes = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(String::from_utf8_lossy(&bytes).lines().count())
}

fn crate_sources(root: &Path, krate: &str) -> Result<Vec<PathBuf>, String> {
    let mut files = Vec::new();
    rust_files(&root.join(krate).join("src"), &mut files)?;
    Ok(files)
}

pub fn measure(root: &Path) -> Result<Measurement, String> {
    let mut m = Measurement::default();
    for krate in OWNED_CRATES {
        let lines = crate_sources(root, krate)?
            .iter()
            .map(|f| count_lines(f))
            .sum::<Result<usize, String>>()?;
        if krate.ends_with("haligward-core") {
            m.core += lines;
        } else {
            m.std_side += lines;
        }
    }
    for lean in OWNED_LEAN {
        m.lean += count_lines(&root.join(lean))?;
    }
    Ok(m)
}

fn ceiling(label: &str, actual: usize, limit: usize) -> Result<(), String> {
    if actual <= limit {
        Ok(())
    } else {
        Err(format!("{label}: {actual} LOC exceeds ceiling {limit}"))
    }
}

/// Each `(id, result)` is one gate check.
pub fn gate(root: &Path, ceilings: Ceilings) -> Vec<(String, Result<(), String>)> {
    let mut checks = Vec::new();
    match measure(root) {
        Ok(m) => {
            checks.push((
                "loc-core".to_owned(),
                ceiling("haligward-core", m.core, ceilings.core),
            ));
            checks.push((
                "loc-std-side".to_owned(),
                ceiling("wire+shell+cli+configurator", m.std_side, ceilings.std_side),
            ));
            checks.push((
                "loc-lean".to_owned(),
                ceiling("Proofs+CheckAxioms", m.lean, ceilings.lean),
            ));
            checks.push((
                "loc-total".to_owned(),
                ceiling("owned production", m.total(), ceilings.total),
            ));
        }
        Err(e) => {
            for id in ["loc-core", "loc-std-side", "loc-lean", "loc-total"] {
                checks.push((id.to_owned(), Err(format!("cannot measure: {e}"))));
            }
        }
    }
    checks.push(("strip-boundary".to_owned(), strip_boundary(root)));
    checks.push(("core-purity".to_owned(), core_purity(root)));
    checks
}

fn words(line: &str) -> impl Iterator<Item = String> + '_ {
    line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|w| !w.is_empty())
        .map(str::to_ascii_lowercase)
}

/// No owned source names a stripped subsystem.
pub fn strip_boundary(root: &Path) -> Result<(), String> {
    let mut hits = Vec::new();
    for krate in OWNED_CRATES {
        for file in crate_sources(root, krate)? {
            let text = fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
            for (n, line) in text.lines().enumerate() {
                let lower = line.to_ascii_lowercase();
                let named = words(line).find(|w| STRIPPED_NAMES.contains(&w.as_str()));
                if lower.contains("cmd/curator") || named.is_some() {
                    hits.push(format!(
                        "{}:{}",
                        file.strip_prefix(root).unwrap_or(&file).display(),
                        n + 1
                    ));
                }
            }
        }
    }
    if hits.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "stripped subsystem referenced at {}",
            hits.join(", ")
        ))
    }
}

/// `haligward-core` stays `#![no_std]`, `#![forbid(unsafe_code)]` and free of `std` imports.
pub fn core_purity(root: &Path) -> Result<(), String> {
    let lib = root.join("crates/haligward-core/src/lib.rs");
    let text = fs::read_to_string(&lib).map_err(|e| format!("{}: {e}", lib.display()))?;
    for attr in ["#![no_std]", "#![forbid(unsafe_code)]"] {
        if !text.lines().any(|l| l.trim() == attr) {
            return Err(format!("core lib.rs lacks {attr}"));
        }
    }
    for file in crate_sources(root, "crates/haligward-core")? {
        let body = fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
        if body.lines().any(|l| {
            let t = l.trim_start();
            t.starts_with("use std::")
                || t.starts_with("extern crate std")
                || t.contains("std::fs")
                || t.contains("std::process")
        }) {
            return Err(format!("{} imports std", file.display()));
        }
    }
    Ok(())
}
