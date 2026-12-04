//! Stable boundary diagnostics; never include config contents or child output.
use haligward_core::{CoreError, VerdictKind, core_error_code, core_error_verdict_kind};
use haligward_wire::WireError;
use std::io;
use thiserror::Error;

pub type Result<T> = std::result::Result<T, ShellError>;

#[derive(Debug, Error)]
pub enum ShellError {
    #[error("{0}")]
    Wire(#[from] WireError),
    #[error("{}", WireError::from(*.0).code())]
    Core(CoreError),
    #[error("evidence_unavailable")]
    Io(#[from] io::Error),
    #[error("confirmation_required")]
    ConfirmationRequired,
    #[error("provider_timeout")]
    ProviderTimeout,
    #[error("provider_exec_failed")]
    ProviderExecFailed,
    #[error("provider_not_found")]
    ProviderNotFound,
}

impl From<CoreError> for ShellError {
    fn from(value: CoreError) -> Self {
        Self::Core(value)
    }
}

impl From<serde_json::Error> for ShellError {
    fn from(value: serde_json::Error) -> Self {
        Self::Wire(value.into())
    }
}

impl ShellError {
    pub fn core_error(&self) -> CoreError {
        match self {
            Self::Wire(e) => e.core_error(),
            Self::Core(e) => *e,
            Self::ConfirmationRequired => CoreError::PublicationNotAdmitted,
            Self::Io(_)
            | Self::ProviderTimeout
            | Self::ProviderExecFailed
            | Self::ProviderNotFound => CoreError::EvidenceUnavailable,
        }
    }
    pub fn code(&self) -> &'static str {
        match self {
            Self::Wire(e) => e.code(),
            Self::Core(e) => WireError::from(*e).code(),
            Self::Io(_) => "evidence_unavailable",
            Self::ConfirmationRequired => "confirmation_required",
            Self::ProviderTimeout => "provider_timeout",
            Self::ProviderExecFailed => "provider_exec_failed",
            Self::ProviderNotFound => "provider_not_found",
        }
    }
    pub fn stable_code(&self) -> u16 {
        core_error_code(self.core_error())
    }
    pub fn verdict_kind(&self) -> VerdictKind {
        core_error_verdict_kind(self.core_error())
    }
}
