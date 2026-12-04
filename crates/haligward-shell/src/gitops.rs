//! Bounded Git object reads. Trust decisions belong to the core and SSHSIG codec.
#![forbid(unsafe_code)]
use crate::profiles::ProfileError;
use haligward_core::{Posture, SigAlg, evaluate_source_trust, path_confinement_step};
use haligward_wire::{
    ident::{RepoRelPath, SourceId, repo_cache_key},
    sshsig::{self, PublicKey, SignerAlg, SshSig},
};
use std::{
    collections::BTreeMap,
    io::Read,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const OUTPUT_LIMIT: u64 = 64 * 1024 * 1024;

/// A subprocess has no user Git configuration, prompts, hooks, or shell expansion.
fn git(repo: Option<&Path>, args: &[&str]) -> Result<Vec<u8>, ProfileError> {
    let mut command = Command::new("git");
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    command.env_clear();
    if let Some(path) = std::env::var_os("PATH") {
        command.env("PATH", path);
    }
    if let Some(socket) = std::env::var_os("SSH_AUTH_SOCK") {
        command.env("SSH_AUTH_SOCK", socket);
    }
    command.envs([
        ("GIT_TERMINAL_PROMPT", "0"),
        ("GIT_CONFIG_NOSYSTEM", "1"),
        ("GIT_CONFIG_GLOBAL", "/dev/null"),
        ("GIT_NO_REPLACE_OBJECTS", "1"),
        ("GIT_OPTIONAL_LOCKS", "0"),
        ("LC_ALL", "C"),
    ]);
    command.args(["-c", "core.hooksPath=/dev/null", "-c", "protocol.ext.allow=never"]);
    if let Some(repo) = repo {
        command.arg("-C").arg(repo);
    }
    let mut child = command.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    let stdout = child.stdout.take().ok_or(ProfileError::Invalid("git stdout"))?;
    let stderr = child.stderr.take().ok_or(ProfileError::Invalid("git stderr"))?;
    let output = thread::spawn(move || bounded_pipe(stdout));
    let errors = thread::spawn(move || bounded_pipe(stderr));
    let start = Instant::now();
    let mut observed_status = None;
    let status = loop {
        if observed_status.is_none() {
            observed_status = child.try_wait()?;
        }
        if let Some(status) = observed_status.filter(|_| output.is_finished() && errors.is_finished()) {
            break status;
        }
        if start.elapsed() > Duration::from_secs(30) {
            #[cfg(unix)]
            if let Ok(pid) = i32::try_from(child.id()) {
                let _ = nix::sys::signal::killpg(nix::unistd::Pid::from_raw(pid), nix::sys::signal::Signal::SIGKILL);
            }
            let _ = child.kill();
            let _ = child.wait();
            // Do not wait on pipe handles inherited by detached descendants.
            // The process group is killed and each reader remains byte-bounded.
            return Err(ProfileError::Invalid("git timeout"));
        }
        thread::sleep(Duration::from_millis(5));
    };
    let stdout = output.join().map_err(|_| ProfileError::Invalid("git reader"))??;
    let _ = errors.join().map_err(|_| ProfileError::Invalid("git reader"))??;
    if !status.success() {
        return Err(ProfileError::Invalid("git command failed"));
    }
    Ok(stdout)
}
fn bounded_pipe(reader: impl Read) -> Result<Vec<u8>, ProfileError> {
    let mut bytes = Vec::new();
    reader.take(OUTPUT_LIMIT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > OUTPUT_LIMIT {
        return Err(ProfileError::Invalid("git output limit"));
    }
    Ok(bytes)
}
fn text(bytes: Vec<u8>) -> Result<String, ProfileError> {
    String::from_utf8(bytes)
        .map(|s| s.trim_end_matches('\n').to_owned())
        .map_err(|_| ProfileError::Invalid("git UTF-8"))
}
fn oid(value: &str) -> Result<(), ProfileError> {
    if [40, 64].contains(&value.len()) && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        Ok(())
    } else {
        Err(ProfileError::Invalid("git object id"))
    }
}
pub fn repo_cache_dir(home: &Path, source: &SourceId) -> PathBuf {
    home.join("repos").join(repo_cache_key(source))
}
pub fn verify_cached_origin(repo_dir: &Path, expected_canonical: &SourceId) -> Result<(), ProfileError> {
    let origin = text(git(Some(repo_dir), &["config", "--get", "remote.origin.url"])?)?;
    if SourceId::parse(&origin)? != *expected_canonical {
        return Err(ProfileError::Invalid("cached origin mismatch"));
    }
    Ok(())
}
fn verify_origin(repo: &Path) -> Result<(), ProfileError> {
    let source = text(git(Some(repo), &["config", "--get", "haligward.sourceId"])?)?;
    verify_cached_origin(repo, &SourceId::parse(&source)?)
}
/// The caller must admit network sources through core source trust before fetching.
/// Local paths use the supplied logical SourceId and never become lock identities.
pub fn fetch_or_open_repo(cache_dir: &Path, raw_url: &str, canonical_id: &SourceId) -> Result<PathBuf, ProfileError> {
    let local = Path::new(raw_url).is_absolute() || raw_url.starts_with("./") || raw_url.starts_with("../");
    let fetch_url = if local {
        std::fs::canonicalize(raw_url)?.to_str().ok_or(ProfileError::Invalid("local git path"))?.to_owned()
    } else {
        if SourceId::parse(raw_url)? != *canonical_id {
            return Err(ProfileError::Invalid("source identity mismatch"));
        }
        raw_url.to_owned()
    };
    crate::profiles::reject_symlinks(cache_dir)?;
    if cache_dir.exists() {
        verify_cached_origin(cache_dir, canonical_id)?;
        git(
            Some(cache_dir),
            &[
                "fetch",
                "--quiet",
                "--force",
                "--no-recurse-submodules",
                "--",
                &fetch_url,
                "+refs/heads/*:refs/heads/*",
                "+refs/tags/*:refs/tags/*",
            ],
        )?;
    } else {
        let parent = cache_dir.parent().ok_or(ProfileError::Invalid("cache parent"))?;
        std::fs::create_dir_all(parent)?;
        let stage = tempfile::tempdir_in(parent)?;
        let repo = stage.path().join("repo");
        let destination = repo.to_str().ok_or(ProfileError::Invalid("cache path"))?;
        git(None, &["clone", "--quiet", "--mirror", "--no-hardlinks", "--", &fetch_url, destination])?;
        git(Some(&repo), &["config", "remote.origin.url", canonical_id.as_str()])?;
        git(Some(&repo), &["config", "haligward.sourceId", canonical_id.as_str()])?;
        std::fs::rename(repo, cache_dir)?;
    }
    verify_cached_origin(cache_dir, canonical_id)?;
    Ok(cache_dir.to_owned())
}
#[derive(Debug, Clone)]
pub struct ResolvedGitRef {
    pub commit: String,
    pub object: String,
    pub is_tag: bool,
    pub raw_object: Vec<u8>,
}
pub fn resolve_commit(repo_dir: &Path, ref_spec: &str) -> Result<ResolvedGitRef, ProfileError> {
    verify_origin(repo_dir)?;
    if ref_spec.is_empty() || ref_spec.starts_with('-') || ref_spec.chars().any(char::is_control) {
        return Err(ProfileError::Invalid("git ref"));
    }
    let object = text(git(Some(repo_dir), &["rev-parse", "--verify", "--end-of-options", ref_spec])?)?;
    oid(&object)?;
    let kind = text(git(Some(repo_dir), &["cat-file", "-t", &object])?)?;
    if !["commit", "tag"].contains(&kind.as_str()) {
        return Err(ProfileError::Invalid("ref is not a commit or tag"));
    }
    let commit =
        text(git(Some(repo_dir), &["rev-parse", "--verify", "--end-of-options", &format!("{object}^{{commit}}")])?)?;
    oid(&commit)?;
    let raw_object = git(Some(repo_dir), &["cat-file", &kind, &object])?;
    Ok(ResolvedGitRef { commit, object, is_tag: kind == "tag", raw_object })
}
pub fn verify_git_object_trust(
    repo_dir: &Path,
    resolved: &ResolvedGitRef,
    posture: Posture,
    source_allowed: bool,
    require_signers: bool,
    trusted_signers: &[PublicKey],
) -> Result<(), ProfileError> {
    verify_origin(repo_dir)?;
    oid(&resolved.object)?;
    oid(&resolved.commit)?;
    let kind = text(git(Some(repo_dir), &["cat-file", "-t", &resolved.object])?)?;
    if resolved.is_tag != (kind == "tag") || !["commit", "tag"].contains(&kind.as_str()) {
        return Err(ProfileError::Invalid("object type mismatch"));
    }
    let raw = git(Some(repo_dir), &["cat-file", &kind, &resolved.object])?;
    if raw != resolved.raw_object || !resolved.is_tag && resolved.object != resolved.commit {
        return Err(ProfileError::Invalid("object changed"));
    }
    let mut binding = !resolved.is_tag;
    let signed = if resolved.is_tag {
        // Verify the signature over its actual immutable target, then pass the
        // independently selected commit equality to the core trust decision.
        let target = raw
            .split(|b| *b == b'\n')
            .next()
            .and_then(|line| line.strip_prefix(b"object "))
            .and_then(|target| std::str::from_utf8(target).ok())
            .unwrap_or("");
        sshsig::extract_git_tag_signed_payload_and_target(&raw, target).map(|(payload, target)| {
            binding = target == resolved.commit;
            payload
        })
    } else {
        sshsig::extract_git_commit_signed_payload(&raw)
    };
    let mut algorithm = SigAlg::Unknown;
    let mut authorized = false;
    let mut verified = false;
    if let Ok(signed) = &signed {
        let signature = SshSig::parse_armor(&signed.signature)?;
        algorithm = match signature.public_key.algorithm() {
            SignerAlg::SshEd25519 => SigAlg::SshEd25519,
            SignerAlg::SkSshEd25519 => SigAlg::SkSshEd25519,
            SignerAlg::ReservedPq(_) => SigAlg::ReservedPq,
            SignerAlg::Unsupported(_) => SigAlg::Unknown,
        };
        authorized = trusted_signers.iter().any(|key| key.blob() == signature.public_key.blob());
        verified = signature.verify(&signed.payload, "git", trusted_signers).is_ok();
    }
    evaluate_source_trust(
        posture,
        source_allowed,
        require_signers,
        !trusted_signers.is_empty(),
        authorized,
        algorithm,
        verified,
        resolved.is_tag,
        binding,
    )?;
    // A present malformed signature is never silently downgraded to unsigned.
    if (resolved.is_tag || raw.windows(7).any(|w| w == b"gpgsig ")) && signed.is_err() {
        return Err(signed.err().ok_or(ProfileError::Invalid("signature"))?.into());
    }
    Ok(())
}
/// Immutable files, with executable bits retained for the skill guards.
pub(crate) fn tree_files(
    repo: &Path,
    commit: &str,
    subdir: &str,
) -> Result<BTreeMap<RepoRelPath, (Vec<u8>, bool)>, ProfileError> {
    verify_origin(repo)?;
    oid(commit)?;
    if !subdir.is_empty() {
        RepoRelPath::parse(subdir)?;
    }
    let listing = git(Some(repo), &["ls-tree", "-r", "-z", "--full-tree", commit])?;
    let mut files = BTreeMap::new();
    let mut total = 0usize;
    for record in listing.split(|b| *b == 0).filter(|r| !r.is_empty()) {
        let record = std::str::from_utf8(record).map_err(|_| ProfileError::Invalid("tree UTF-8"))?;
        let (header, path) = record.split_once('\t').ok_or(ProfileError::Invalid("tree entry"))?;
        let path = if subdir.is_empty() {
            path
        } else if let Some(path) = path.strip_prefix(&format!("{subdir}/")) {
            path
        } else {
            continue;
        };
        let mut depth = 0;
        for part in path.split('/') {
            depth = path_confinement_step(
                depth,
                part.starts_with('/'),
                part == "..",
                part == ".",
                part.contains(['\\', '\0']),
            )?;
        }
        let path = RepoRelPath::parse(path)?;
        let mut fields = header.split_whitespace();
        let mode = fields.next().ok_or(ProfileError::Invalid("tree mode"))?;
        let kind = fields.next().ok_or(ProfileError::Invalid("tree kind"))?;
        let object = fields.next().ok_or(ProfileError::Invalid("tree object"))?;
        if !["100644", "100755"].contains(&mode) || kind != "blob" || fields.next().is_some() {
            return Err(ProfileError::Invalid("symlink or submodule refused"));
        }
        oid(object)?;
        let bytes = git(Some(repo), &["cat-file", "blob", object])?;
        total = total.checked_add(bytes.len()).ok_or(ProfileError::Invalid("tree budget"))?;
        if total > OUTPUT_LIMIT as usize || files.len() >= 16384 {
            return Err(ProfileError::Invalid("tree budget"));
        }
        files.insert(path, (bytes, mode == "100755"));
    }
    Ok(files)
}
pub fn extract_tree_files(
    repo_dir: &Path,
    commit: &str,
    subdir: &str,
) -> Result<BTreeMap<RepoRelPath, Vec<u8>>, ProfileError> {
    Ok(tree_files(repo_dir, commit, subdir)?.into_iter().map(|(path, (bytes, _))| (path, bytes)).collect())
}
