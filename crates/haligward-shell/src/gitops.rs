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
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const OUTPUT_LIMIT: u64 = 64 * 1024 * 1024;

/// Own the process group until the child is reaped. Never signal a reused pgid.
struct GitChild {
    child: Child,
    live: bool,
    readers: Vec<thread::JoinHandle<Result<Vec<u8>, ProfileError>>>,
}
impl GitChild {
    fn stop(&mut self) {
        if self.live {
            #[cfg(unix)]
            if let Ok(pid) = i32::try_from(self.child.id()) {
                let _ = nix::sys::signal::killpg(
                    nix::unistd::Pid::from_raw(pid),
                    nix::sys::signal::Signal::SIGKILL,
                );
            }
            let _ = self.child.kill();
            let _ = self.child.wait();
            self.live = false;
        }
    }
}
impl Drop for GitChild {
    fn drop(&mut self) {
        self.stop();
        for reader in self.readers.drain(..) {
            let _ = reader.join();
        }
    }
}
/// No user configuration, prompts, hooks, redirects or shell expansion.
/// HALIGWARD_GIT_TIMEOUT_SECS overrides the default 60 second budget.
fn git(repo: Option<&Path>, args: &[&str]) -> Result<Vec<u8>, ProfileError> {
    git_exec(repo, args, false, &[])
}
/// Read-only extraction of credential helpers and HTTP version from operator gitconfig
/// for authenticated private HTTPS fetches. Never forwards URL rewrites, hooks, or ambient GIT_*.
fn https_transport_config() -> Vec<String> {
    let mut command = Command::new("git");
    command.env_clear();
    for key in ["PATH", "HOME", "XDG_CONFIG_HOME"] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    command.envs([("GIT_TERMINAL_PROMPT", "0"), ("LC_ALL", "C")]);
    command.args(["config", "--list", "--null"]);
    let Ok(output) = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
    else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    let mut extra = Vec::new();
    for entry in output.stdout.split(|b| *b == 0).filter(|e| !e.is_empty()) {
        let Ok(text) = std::str::from_utf8(entry) else {
            continue;
        };
        let Some((key, value)) = text.split_once('\n') else {
            continue;
        };
        if value.contains(['\0', '\n', '\r']) {
            continue;
        }
        let allowed = key == "credential.helper"
            || (key.starts_with("credential.") && key.ends_with(".helper"))
            || (key == "http.version" && matches!(value, "HTTP/1.1" | "HTTP/2"));
        if allowed {
            extra.push("-c".into());
            extra.push(format!("{key}={value}"));
        }
    }
    extra
}
/// Network clone/fetch lane: keeps GIT_CONFIG_GLOBAL=/dev/null so insteadOf/hooks/remote
/// rewrites never execute, while passing safe transport env and HTTPS credential helpers.
fn git_network(
    repo: Option<&Path>,
    fetch_url: &str,
    args: &[&str],
) -> Result<Vec<u8>, ProfileError> {
    let extra = if fetch_url.starts_with("https://") {
        https_transport_config()
    } else {
        Vec::new()
    };
    git_exec(repo, args, true, &extra)
}
fn git_exec(
    repo: Option<&Path>,
    args: &[&str],
    network: bool,
    extra_config: &[String],
) -> Result<Vec<u8>, ProfileError> {
    let mut command = Command::new("git");
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    command.env_clear();
    let allow_env: &[&str] = if network {
        &[
            "PATH",
            "HOME",
            "USER",
            "LOGNAME",
            "TMPDIR",
            "SSH_AUTH_SOCK",
            "GIT_ASKPASS",
            "XDG_CONFIG_HOME",
            "SSL_CERT_FILE",
            "SSL_CERT_DIR",
        ]
    } else {
        &["PATH", "SSH_AUTH_SOCK"]
    };
    for key in allow_env {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    command.envs([
        ("GIT_TERMINAL_PROMPT", "0"),
        ("GIT_CONFIG_NOSYSTEM", "1"),
        ("GIT_CONFIG_GLOBAL", "/dev/null"),
        ("GIT_NO_REPLACE_OBJECTS", "1"),
        ("GIT_OPTIONAL_LOCKS", "0"),
        ("LC_ALL", "C"),
    ]);
    command.args([
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "protocol.allow=never",
        "-c",
        "protocol.https.allow=always",
        "-c",
        "protocol.ssh.allow=always",
        "-c",
        if network {
            "protocol.file.allow=never"
        } else {
            "protocol.file.allow=user"
        },
        "-c",
        "http.followRedirects=false",
        "-c",
        "http.sslVerify=true",
        "-c",
        "core.fsmonitor=false",
    ]);
    command.args(extra_config);
    if let Some(repo) = repo {
        command.arg("-C").arg(repo);
    }
    let timeout = match std::env::var("HALIGWARD_GIT_TIMEOUT_SECS") {
        Ok(value) => Duration::from_secs(
            value
                .parse::<u64>()
                .ok()
                .filter(|n| *n > 0)
                .ok_or(ProfileError::Invalid("git timeout configuration"))?,
        ),
        Err(std::env::VarError::NotPresent) => Duration::from_secs(60),
        Err(_) => return Err(ProfileError::Invalid("git timeout configuration")),
    };
    let child = command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut guard = GitChild {
        child,
        live: true,
        readers: Vec::new(),
    };
    let stdout = guard
        .child
        .stdout
        .take()
        .ok_or(ProfileError::Invalid("git stdout"))?;
    let stderr = guard
        .child
        .stderr
        .take()
        .ok_or(ProfileError::Invalid("git stderr"))?;
    guard
        .readers
        .push(thread::spawn(move || bounded_pipe(stdout)));
    guard
        .readers
        .push(thread::spawn(move || bounded_pipe(stderr)));
    let start = Instant::now();
    let status = loop {
        // Keep the child unreaped while descendants may still hold its pipes.
        if guard.readers.iter().all(thread::JoinHandle::is_finished)
            && let Some(status) = guard.child.try_wait()?
        {
            guard.live = false;
            break status;
        }
        if start.elapsed() > timeout {
            guard.stop();
            return Err(ProfileError::Invalid("git timeout"));
        }
        thread::sleep(Duration::from_millis(5));
    };
    let mut results = Vec::new();
    for reader in guard.readers.drain(..) {
        results.push(
            reader
                .join()
                .map_err(|_| ProfileError::Invalid("git reader"))
                .and_then(|result| result),
        );
    }
    if !status.success() {
        return Err(ProfileError::Invalid("git command failed"));
    }
    let mut results = results.into_iter();
    let stdout = results
        .next()
        .ok_or(ProfileError::Invalid("git stdout"))??;
    results
        .next()
        .ok_or(ProfileError::Invalid("git stderr"))??;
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
    if [40, 64].contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(())
    } else {
        Err(ProfileError::Invalid("git object id"))
    }
}
pub fn repo_cache_dir(home: &Path, source: &SourceId) -> PathBuf {
    home.join("repos").join(repo_cache_key(source))
}
pub fn is_local_source(raw: &str) -> bool {
    Path::new(raw).is_absolute() || raw.starts_with("./") || raw.starts_with("../")
}
pub fn local_cache_dir(home: &Path, raw: &str) -> Result<PathBuf, ProfileError> {
    let canonical = std::fs::canonicalize(raw)?;
    let path = canonical
        .to_str()
        .ok_or(ProfileError::Invalid("local git path"))?;
    Ok(home
        .join("local-repos")
        .join(haligward_wire::json_ccj::sha256_hex(
            format!("local:{path}").as_bytes(),
        )))
}
pub fn verify_cached_origin(
    repo_dir: &Path,
    expected_canonical: &SourceId,
) -> Result<(), ProfileError> {
    let source = text(git(
        Some(repo_dir),
        &["config", "--get", "haligward.sourceId"],
    )?)?;
    if SourceId::parse(&source)? != *expected_canonical {
        return Err(ProfileError::Invalid("cached source mismatch"));
    }
    let origin = text(git(
        Some(repo_dir),
        &["config", "--get", "remote.origin.url"],
    )?)?;
    if is_local_source(&origin) {
        let canonical = std::fs::canonicalize(&origin)?;
        let local = text(git(
            Some(repo_dir),
            &["config", "--get", "haligward.localPath"],
        )?)?;
        if canonical != Path::new(&local) {
            return Err(ProfileError::Invalid("cached local origin mismatch"));
        }
        let home = repo_dir
            .parent()
            .and_then(Path::parent)
            .ok_or(ProfileError::Invalid("cache parent"))?;
        if local_cache_dir(home, &local)? != repo_dir {
            return Err(ProfileError::Invalid("local cache namespace mismatch"));
        }
    } else if SourceId::parse(&origin)? != *expected_canonical {
        return Err(ProfileError::Invalid("cached origin mismatch"));
    }
    Ok(())
}
fn verify_origin(repo: &Path) -> Result<(), ProfileError> {
    let source = text(git(Some(repo), &["config", "--get", "haligward.sourceId"])?)?;
    verify_cached_origin(repo, &SourceId::parse(&source)?)
}
/// Network admission and local signer requirements are checked by the caller.
/// Explicit local paths always use a separate canonical-path cache.
pub fn fetch_or_open_repo(
    cache_dir: &Path,
    raw_url: &str,
    canonical_id: &SourceId,
) -> Result<PathBuf, ProfileError> {
    let local = is_local_source(raw_url);
    let home = cache_dir
        .parent()
        .and_then(Path::parent)
        .ok_or(ProfileError::Invalid("cache parent"))?;
    let destination = if local {
        local_cache_dir(home, raw_url)?
    } else {
        cache_dir.to_owned()
    };
    let cache_dir = destination.as_path();
    let fetch_url = if local {
        std::fs::canonicalize(raw_url)?
            .to_str()
            .ok_or(ProfileError::Invalid("local git path"))?
            .to_owned()
    } else {
        if SourceId::parse(raw_url)? != *canonical_id {
            return Err(ProfileError::Invalid("source identity mismatch"));
        }
        if raw_url.contains("://")
            || raw_url
                .split_once(':')
                .is_some_and(|(host, _)| !host.contains('/'))
        {
            raw_url.to_owned()
        } else {
            format!("https://{canonical_id}")
        }
    };
    crate::profiles::reject_symlinks(cache_dir)?;
    if cache_dir.try_exists()? {
        verify_cached_origin(cache_dir, canonical_id)?;
        let origin = text(git(
            Some(cache_dir),
            &["config", "--get", "remote.origin.url"],
        )?)?;
        if local && origin != fetch_url {
            return Err(ProfileError::Invalid("cached local origin mismatch"));
        }
        let fetch_args = [
            "fetch",
            "--quiet",
            "--force",
            "--prune",
            "--prune-tags",
            "--no-recurse-submodules",
            "--",
            &fetch_url,
            "+refs/heads/*:refs/heads/*",
            "+refs/tags/*:refs/tags/*",
        ];
        if local {
            git(Some(cache_dir), &fetch_args)?;
        } else {
            git_network(Some(cache_dir), &fetch_url, &fetch_args)?;
        }
    } else {
        let parent = cache_dir
            .parent()
            .ok_or(ProfileError::Invalid("cache parent"))?;
        crate::profiles::private_dir(parent)?;
        let stage = tempfile::tempdir_in(parent)?;
        let repo = stage.path().join("repo");
        let destination = repo.to_str().ok_or(ProfileError::Invalid("cache path"))?;
        let mut args = Vec::new();
        if local {
            args.extend(["-c", "protocol.file.allow=always"]);
        }
        args.extend([
            "clone",
            "--quiet",
            "--mirror",
            "--no-local",
            "--no-hardlinks",
            "--",
            &fetch_url,
            destination,
        ]);
        if local {
            git(None, &args)?;
        } else {
            git_network(None, &fetch_url, &args)?;
        }
        git(
            Some(&repo),
            &["config", "haligward.sourceId", canonical_id.as_str()],
        )?;
        if local {
            git(Some(&repo), &["config", "haligward.localPath", &fetch_url])?;
        }
        crate::profiles::durable_rename(&repo, cache_dir)?;
    }
    verify_cached_origin(cache_dir, canonical_id)?;
    Ok(cache_dir.to_owned())
}
#[derive(Debug, Clone)]
pub struct ResolvedGitRef {
    pub commit: String,
    pub object: String,
    pub is_tag: bool,
    pub expected_tag: Option<String>,
    pub raw_object: Vec<u8>,
}
fn object_headers(raw: &[u8]) -> Result<&[u8], ProfileError> {
    let end = raw
        .windows(2)
        .position(|w| w == b"\n\n")
        .ok_or(ProfileError::Invalid("git object headers"))?;
    Ok(raw
        .split_at_checked(end)
        .ok_or(ProfileError::Invalid("git object headers"))?
        .0)
}
fn tag_target<'a>(raw: &'a [u8], expected_tag: Option<&str>) -> Result<&'a str, ProfileError> {
    let mut headers = BTreeMap::new();
    for line in object_headers(raw)?.split(|b| *b == b'\n') {
        let (name, value) = line
            .split_at_checked(
                line.iter()
                    .position(|b| *b == b' ')
                    .ok_or(ProfileError::Invalid("tag headers"))?,
            )
            .ok_or(ProfileError::Invalid("tag headers"))?;
        let value = value
            .strip_prefix(b" ")
            .ok_or(ProfileError::Invalid("tag headers"))?;
        if ![b"object".as_slice(), b"type", b"tag", b"tagger"].contains(&name)
            || value.is_empty()
            || headers.insert(name, value).is_some()
        {
            return Err(ProfileError::Invalid("tag headers"));
        }
    }
    let name = headers
        .get(b"tag".as_slice())
        .ok_or(ProfileError::Invalid("tag headers"))?;
    if let Some(expected) = expected_tag
        && *name != expected.as_bytes()
    {
        return Err(ProfileError::Invalid("tag name binding mismatch"));
    }
    if headers.get(b"type".as_slice()).copied() != Some(b"commit".as_slice()) {
        return Err(ProfileError::Invalid("tag target type"));
    }
    let target = std::str::from_utf8(
        headers
            .get(b"object".as_slice())
            .ok_or(ProfileError::Invalid("tag headers"))?,
    )
    .map_err(|_| ProfileError::Invalid("tag target"))?;
    oid(target)?;
    Ok(target)
}
pub fn resolve_commit(repo_dir: &Path, ref_spec: &str) -> Result<ResolvedGitRef, ProfileError> {
    verify_origin(repo_dir)?;
    let expected_tag = if let Some(name) = ref_spec.strip_prefix("refs/tags/") {
        git(None, &["check-ref-format", ref_spec])?;
        Some(name.to_owned())
    } else if ref_spec.starts_with("refs/heads/") {
        git(None, &["check-ref-format", ref_spec])?;
        None
    } else {
        oid(ref_spec)?;
        None
    };
    let object = text(git(
        Some(repo_dir),
        &["rev-parse", "--verify", "--end-of-options", ref_spec],
    )?)?;
    oid(&object)?;
    if !ref_spec.starts_with("refs/") && object != ref_spec {
        return Err(ProfileError::Invalid("abbreviated git object id refused"));
    }
    let kind = text(git(Some(repo_dir), &["cat-file", "-t", &object])?)?;
    if ref_spec.starts_with("refs/heads/") && kind != "commit" {
        return Err(ProfileError::Invalid("branch ref is not a commit"));
    }
    if !["commit", "tag"].contains(&kind.as_str()) {
        return Err(ProfileError::Invalid("ref is not a commit or tag"));
    }
    let commit = text(git(
        Some(repo_dir),
        &[
            "rev-parse",
            "--verify",
            "--end-of-options",
            &format!("{object}^{{commit}}"),
        ],
    )?)?;
    oid(&commit)?;
    let raw_object = git(Some(repo_dir), &["cat-file", &kind, &object])?;
    if kind == "tag" {
        tag_target(&raw_object, expected_tag.as_deref())?;
    }
    Ok(ResolvedGitRef {
        commit,
        object,
        is_tag: kind == "tag",
        expected_tag,
        raw_object,
    })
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
    let headers = object_headers(&raw)?;
    let lines: Vec<_> = headers.split(|b| *b == b'\n').collect();
    let mut binding = !resolved.is_tag;
    let signed = if resolved.is_tag {
        let target = tag_target(&raw, resolved.expected_tag.as_deref())?;
        binding = target == resolved.commit;
        let has_signature = raw
            .windows(b"-----BEGIN ".len())
            .any(|w| w == b"-----BEGIN ");
        if has_signature {
            Some(sshsig::extract_git_tag_signed_payload_and_target(&raw, target)?.0)
        } else {
            None
        }
    } else {
        let signatures: Vec<_> = lines
            .iter()
            .filter_map(|line| line.split(|b| *b == b' ').next())
            .filter(|name| *name == b"gpgsig" || *name == b"gpgsig-sha256")
            .collect();
        let expected = if resolved.object.len() == 40 {
            b"gpgsig".as_slice()
        } else {
            b"gpgsig-sha256".as_slice()
        };
        if !signatures.is_empty()
            && (signatures.len() != 1 || signatures.first().copied() != Some(expected))
        {
            return Err(ProfileError::Invalid(
                "git signature header does not match object format",
            ));
        }
        if signatures.is_empty() {
            None
        } else {
            Some(sshsig::extract_git_commit_signed_payload(&raw)?)
        }
    };
    let mut algorithm = SigAlg::Unsigned;
    let mut authorized = false;
    let mut verified = false;
    if let Some(signed) = &signed {
        let signature = SshSig::parse_armor(&signed.signature)?;
        algorithm = match signature.public_key.algorithm() {
            SignerAlg::SshEd25519 => SigAlg::SshEd25519,
            SignerAlg::SkSshEd25519 => SigAlg::SkSshEd25519,
            SignerAlg::ReservedPq(_) => SigAlg::ReservedPq,
            SignerAlg::Unsupported(_) => SigAlg::Unknown,
        };
        authorized = trusted_signers
            .iter()
            .any(|key| key.blob() == signature.public_key.blob());
        verified = signature
            .verify(&signed.payload, "git", trusted_signers)
            .is_ok();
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
    let mut folded = BTreeMap::new();
    let prefix = format!("{subdir}/");
    for record in listing.split(|b| *b == 0).filter(|r| !r.is_empty()) {
        let (header, path) = record
            .split_at_checked(
                record
                    .iter()
                    .position(|b| *b == b'\t')
                    .ok_or(ProfileError::Invalid("tree entry"))?,
            )
            .ok_or(ProfileError::Invalid("tree entry"))?;
        let path = path
            .strip_prefix(b"\t")
            .ok_or(ProfileError::Invalid("tree entry"))?;
        let path = if subdir.is_empty() {
            path
        } else if let Some(path) = path.strip_prefix(prefix.as_bytes()) {
            path
        } else {
            continue;
        };
        let path = std::str::from_utf8(path).map_err(|_| ProfileError::Invalid("tree UTF-8"))?;
        let header =
            std::str::from_utf8(header).map_err(|_| ProfileError::Invalid("tree header"))?;
        // Directory prefixes also collide: A/x and a/y cannot share a safe tree.
        let mut prefix = String::new();
        for part in path.split('/') {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(part);
            let lower = prefix.to_lowercase();
            if folded
                .get(&lower)
                .is_some_and(|original| original != &prefix)
            {
                return Err(ProfileError::Invalid(
                    "git tree case-fold collision refused",
                ));
            }
            folded.insert(lower, prefix.clone());
        }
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
        total = total
            .checked_add(bytes.len())
            .ok_or(ProfileError::Invalid("tree budget"))?;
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
    Ok(tree_files(repo_dir, commit, subdir)?
        .into_iter()
        .map(|(path, (bytes, _))| (path, bytes))
        .collect())
}
