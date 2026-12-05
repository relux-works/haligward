//! Validated atomic identifiers shared by every wire boundary.
use crate::{Result, WireError, json_ccj::sha256_hex};
use haligward_core::types::{Harness, ProviderRole};
use serde::{Deserialize, Serialize};
use std::{fmt, str::FromStr};

macro_rules! identifier {
    ($name:ident) => {
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);
        impl $name {
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }
        impl TryFrom<String> for $name {
            type Error = WireError;
            fn try_from(s: String) -> Result<Self> {
                Self::parse(&s)
            }
        }
        impl From<$name> for String {
            fn from(s: $name) -> Self {
                s.0
            }
        }
        impl FromStr for $name {
            type Err = WireError;
            fn from_str(s: &str) -> Result<Self> {
                Self::parse(s)
            }
        }
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}
identifier!(SourceId);
identifier!(RepoRelPath);
identifier!(ProfileId);
fn portable_component(s: &str) -> bool {
    let base = s.split('.').next().unwrap_or_default().to_ascii_uppercase();
    !s.is_empty()
        && !matches!(s, "." | "..")
        && !s.ends_with(['.', ' '])
        && !s.chars().any(|c| c.is_control() || ":/\\".contains(c))
        && !matches!(base.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        && !(base.len() == 4
            && (base.starts_with("COM") || base.starts_with("LPT"))
            && base.ends_with(['1', '2', '3', '4', '5', '6', '7', '8', '9']))
}
impl RepoRelPath {
    pub fn parse(s: &str) -> Result<Self> {
        if s.chars().count() > 4096 || !s.split('/').all(portable_component) {
            return Err(WireError::PathInvalidComponent);
        }
        Ok(Self(s.to_owned()))
    }
}
impl ProfileId {
    pub fn parse(s: &str) -> Result<Self> {
        if s.len() > 128
            || !s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
            || !s.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
            || !portable_component(s)
        {
            return Err(WireError::InvalidKnobValue);
        }
        Ok(Self(s.to_owned()))
    }
}
fn valid_host(s: &str) -> bool {
    s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
}
impl SourceId {
    /// Accepts a canonical ID in addition to Go's network URL/SCP inputs.
    /// Local paths have no SourceId and are refused by this non-optional type.
    pub fn parse(raw: &str) -> Result<Self> {
        let fail = WireError::InvalidSourceIdentity;
        let value = raw.trim();
        if value.is_empty()
            || value.chars().any(|c| c.is_whitespace() || c.is_control())
            || value.contains(['%', '?', '#', '\\'])
        {
            return Err(fail);
        }
        let (host, path) = if let Some((scheme, rest)) = value.split_once("://") {
            if !["ssh", "https", "http", "git"].contains(&scheme.to_ascii_lowercase().as_str()) {
                return Err(fail);
            }
            let (authority, path) = rest.split_once('/').ok_or(fail.clone())?;
            let host = match authority.split_once('@') {
                Some((user, h)) if !user.is_empty() && !user.contains(':') => h,
                Some(_) => return Err(fail),
                None => authority,
            };
            (host, path)
        } else if let Some((authority, path)) = value.split_once(':') {
            if authority.len() == 1 && path.starts_with('/') {
                return Err(fail);
            }
            let host = match authority.split_once('@') {
                Some((user, h)) if !user.is_empty() => h,
                Some(_) => return Err(fail),
                None => authority,
            };
            (host, path)
        } else {
            value.split_once('/').ok_or(fail.clone())?
        };
        let path = path.trim_matches('/');
        let path = path.strip_suffix(".git").unwrap_or(path).trim_end_matches('/');
        if !valid_host(host) || RepoRelPath::parse(path).is_err() {
            return Err(fail);
        }
        let canonical = format!("{}/{path}", host.to_ascii_lowercase());
        if canonical.chars().count() > 4096 {
            return Err(fail);
        }
        Ok(Self(canonical))
    }
    /// Manifest sources must explicitly use a network URL or SCP syntax.
    pub fn parse_network_uri(raw: &str) -> Result<Self> {
        if !raw.contains("://") && !raw.split_once(':').is_some_and(|(host, _)| !host.contains('/')) {
            return Err(WireError::InvalidSourceIdentity);
        }
        Self::parse(raw)
    }
    pub fn matches_prefix(&self, prefix: &str) -> bool {
        matches_prefix(self.as_str(), prefix)
    }
}
pub fn matches_prefix(identity: &str, prefix: &str) -> bool {
    let prefix = prefix.trim().trim_end_matches('/');
    !prefix.is_empty()
        && (identity == prefix || identity.strip_prefix(prefix).is_some_and(|tail| tail.starts_with('/')))
}
pub fn repo_cache_key(source: &SourceId) -> String {
    sha256_hex(format!("hw-repo-cache-v1:{source}").as_bytes())
}

pub trait HarnessExt: Sized {
    fn parse(s: &str) -> Result<Self>;
    fn canonical(self) -> &'static str;
}
impl HarnessExt for Harness {
    fn parse(s: &str) -> Result<Self> {
        match s {
            "antigravity" | "agy" => Ok(Self::Antigravity),
            "claude_code" | "claude" => Ok(Self::ClaudeCode),
            "codex_cli" | "codex" => Ok(Self::CodexCli),
            "kimi_code" | "kimi" => Ok(Self::KimiCode),
            _ => Err(WireError::UnsupportedHarness),
        }
    }
    fn canonical(self) -> &'static str {
        match self {
            Self::Antigravity => "antigravity",
            Self::ClaudeCode => "claude_code",
            Self::CodexCli => "codex_cli",
            Self::KimiCode => "kimi_code",
        }
    }
}
pub fn provider_role(s: &str) -> Result<ProviderRole> {
    match s {
        "runtime_provider" => Ok(ProviderRole::RuntimeProvider),
        "session_host" => Ok(ProviderRole::SessionHost),
        "seat_provider" => Ok(ProviderRole::SeatProvider),
        "capability_proxy" => Ok(ProviderRole::CapabilityProxy),
        "egress_firewall" => Ok(ProviderRole::EgressFirewall),
        "skill_runtime" => Ok(ProviderRole::SkillRuntime),
        _ => Err(WireError::UnknownProviderRole),
    }
}
pub fn provider_name(role: ProviderRole) -> &'static str {
    match role {
        ProviderRole::RuntimeProvider => "runtime_provider",
        ProviderRole::SessionHost => "session_host",
        ProviderRole::SeatProvider => "seat_provider",
        ProviderRole::CapabilityProxy => "capability_proxy",
        ProviderRole::EgressFirewall => "egress_firewall",
        ProviderRole::SkillRuntime => "skill_runtime",
    }
}
