//! Stable boundary errors; details never contain input documents or credentials.
use haligward_core::types::{CoreError, VerdictKind};
use thiserror::Error;

macro_rules! errors {
    ($($name:ident => ($code:literal, $core:ident)),* $(,)?) => {
        #[derive(Debug, Clone, PartialEq, Eq, Error)]
        pub enum WireError { $(#[error($code)] $name,)* }
        impl WireError {
            pub const fn code(&self) -> &'static str { match self { $(Self::$name => $code,)* } }
            pub const fn core_error(&self) -> CoreError { match self { $(Self::$name => CoreError::$core,)* } }
        }
    };
}
errors! {
    LockedBySystem => ("locked_by_system", LockedBySystem),
    HardenedFloorViolation => ("hardened_floor_violation", HardenedFloorViolation),
    PolicyPathUntrusted => ("policy_path_untrusted", PolicyPathUntrusted),
    ConfigUnavailable => ("config_unavailable", ConfigUnavailable),
    ConfigPreimageChanged => ("config_preimage_changed", ConfigPreimageChanged),
    InvalidSourceIdentity => ("invalid_source_identity", InvalidSourceIdentity),
    AmbiguousKnobAddress => ("ambiguous_knob_address", AmbiguousKnobAddress),
    UnknownKnob => ("unknown_knob", UnknownKnob),
    InvalidKnobValue => ("invalid_knob_value", InvalidKnobValue),
    UnsupportedSchemaVersion => ("unsupported_schema_version", UnsupportedSchemaVersion),
    DuplicateArgument => ("duplicate_argument", DuplicateArgument),
    SourceNotAllowed => ("source_not_allowed", SourceNotAllowed),
    SourceSignersMissing => ("source_signers_missing", SourceSignersMissing),
    SignerNotAuthorized => ("signer_not_authorized", SignerNotAuthorized),
    SignerAlgUnsupported => ("signer_alg_unsupported", SignerAlgUnsupported),
    TagCommitBindingMismatch => ("tag_commit_binding_mismatch", TagCommitBindingMismatch),
    SshSigInvalidNamespace => ("ssh_sig_invalid_namespace", SshSigInvalidNamespace),
    SameRepoCommitMismatch => ("same_repo_commit_mismatch", SameRepoCommitMismatch),
    ClosureCycleDetected => ("closure_cycle_detected", ClosureCycleDetected),
    ClosureBudgetExceeded => ("closure_budget_exceeded", ClosureBudgetExceeded),
    NonRootWeightsForbidden => ("non_root_weights", NonRootWeightsForbidden),
    PathEscapeRefused => ("path_escape_refused", PathEscapeRefused),
    PathInvalidComponent => ("path_invalid_component", PathInvalidComponent),
    PathDepthExceeded => ("path_depth_exceeded", PathDepthExceeded),
    UnsupportedExecutableSkill => ("unsupported_executable_skill", UnsupportedExecutableSkill),
    HardExcludedSkillPath => ("hard_excluded_skill_path", HardExcludedSkillPath),
    RequiredSkillFileMissing => ("required_skill_file_missing", RequiredSkillFileMissing),
    SkillBoundsExceeded => ("skill_bounds_exceeded", SkillBoundsExceeded),
    CcjNumberOutOfBounds => ("ccj1_invalid_number", CcjNumberOutOfBounds),
    SkillCapabilityDenied => ("skill_capability_denied", SkillCapabilityDenied),
    SkillExecBoundsExceeded => ("skill_exec_bounds_exceeded", SkillExecBoundsExceeded),
    UnsupportedHarness => ("unsupported_harness", UnsupportedHarness),
    HarnessDisabled => ("harness_disabled", HarnessDisabled),
    ProviderDisabled => ("provider_disabled", ProviderDisabled),
    ProviderEnvOverrideRefused => ("provider_env_override_refused", ProviderEnvOverrideRefused),
    ProviderResponseOverflow => ("provider_response_overflow", ProviderResponseOverflow),
    ProviderTimeoutOutOfBounds => ("provider_timeout_out_of_bounds", ProviderTimeoutOutOfBounds),
    PublicationNotAdmitted => ("publication_not_admitted", PublicationNotAdmitted),
    PublicationPreimageMismatch => ("publication_preimage_mismatch", PublicationPreimageMismatch),
    UnsupportedLockSchema => ("unsupported_lock_schema", UnsupportedLockSchema),
    UnsupportedMarkerSchema => ("unsupported_marker_schema", UnsupportedMarkerSchema),
    EvidenceUnavailable => ("evidence_unavailable", EvidenceUnavailable),
    StartupVerificationFailed => ("startup_verification_failed", StartupVerificationFailed),
    CredentialAuthorityUnsupported => ("credential_authority_unsupported", CredentialAuthorityUnsupported),
    InvalidJson => ("invalid_json", InvalidKnobValue),
    DuplicateKey => ("duplicate_json_key", InvalidKnobValue),
    DepthExceeded => ("json_depth_exceeded", InvalidKnobValue),
    SignatureInvalid => ("source_signature_invalid", SignerNotAuthorized),
    InvalidSshSig => ("source_signature_invalid", SignerNotAuthorized),
    LockDigestMismatch => ("lock_digest_mismatch", InvalidKnobValue),
    QuerySyntax => ("invalid_query", InvalidKnobValue),
    QueryBudgetExceeded => ("query_budget_exceeded", InvalidKnobValue),
    UnknownProviderRole => ("unknown_provider_role", UnknownKnob),
    InvalidProviderExecutable => ("invalid_provider_executable", InvalidKnobValue),
    ProviderInvalidResponse => ("provider_invalid_response", EvidenceUnavailable),
    UnknownField => ("unknown_field", InvalidKnobValue),
    UnsupportedSignatureFormat => ("unsupported_signature_format", SignerAlgUnsupported),
    PackageRevoked => ("package_revoked", HardenedFloorViolation),
    UnsupportedSkillDependency => ("unsupported_skill_dependency", InvalidKnobValue),
    McpPolicyRefused => ("mcp_contribution_policy_refused", HardenedFloorViolation),
}
impl WireError {
    pub const fn verdict_kind(&self) -> VerdictKind {
        match self.core_error() {
            CoreError::PolicyPathUntrusted
            | CoreError::ConfigUnavailable
            | CoreError::ConfigPreimageChanged
            | CoreError::SignerAlgUnsupported
            | CoreError::ClosureBudgetExceeded
            | CoreError::ProviderResponseOverflow
            | CoreError::EvidenceUnavailable => VerdictKind::Close,
            _ => VerdictKind::Refuse,
        }
    }
}
impl From<WireError> for CoreError {
    fn from(value: WireError) -> Self {
        value.core_error()
    }
}
impl From<serde_json::Error> for WireError {
    fn from(_: serde_json::Error) -> Self {
        Self::InvalidJson
    }
}
pub type Result<T> = std::result::Result<T, WireError>;

impl From<CoreError> for WireError {
    fn from(error: CoreError) -> Self {
        match error {
            CoreError::LockedBySystem => Self::LockedBySystem,
            CoreError::HardenedFloorViolation => Self::HardenedFloorViolation,
            CoreError::PolicyPathUntrusted => Self::PolicyPathUntrusted,
            CoreError::ConfigUnavailable => Self::ConfigUnavailable,
            CoreError::ConfigPreimageChanged => Self::ConfigPreimageChanged,
            CoreError::InvalidSourceIdentity => Self::InvalidSourceIdentity,
            CoreError::AmbiguousKnobAddress => Self::AmbiguousKnobAddress,
            CoreError::UnknownKnob => Self::UnknownKnob,
            CoreError::InvalidKnobValue => Self::InvalidKnobValue,
            CoreError::UnsupportedSchemaVersion => Self::UnsupportedSchemaVersion,
            CoreError::DuplicateArgument => Self::DuplicateArgument,
            CoreError::SourceNotAllowed => Self::SourceNotAllowed,
            CoreError::SourceSignersMissing => Self::SourceSignersMissing,
            CoreError::SignerNotAuthorized => Self::SignerNotAuthorized,
            CoreError::SignerAlgUnsupported => Self::SignerAlgUnsupported,
            CoreError::TagCommitBindingMismatch => Self::TagCommitBindingMismatch,
            CoreError::SshSigInvalidNamespace => Self::SshSigInvalidNamespace,
            CoreError::SameRepoCommitMismatch => Self::SameRepoCommitMismatch,
            CoreError::ClosureCycleDetected => Self::ClosureCycleDetected,
            CoreError::ClosureBudgetExceeded => Self::ClosureBudgetExceeded,
            CoreError::NonRootWeightsForbidden => Self::NonRootWeightsForbidden,
            CoreError::PathEscapeRefused => Self::PathEscapeRefused,
            CoreError::PathInvalidComponent => Self::PathInvalidComponent,
            CoreError::PathDepthExceeded => Self::PathDepthExceeded,
            CoreError::UnsupportedExecutableSkill => Self::UnsupportedExecutableSkill,
            CoreError::HardExcludedSkillPath => Self::HardExcludedSkillPath,
            CoreError::RequiredSkillFileMissing => Self::RequiredSkillFileMissing,
            CoreError::SkillBoundsExceeded => Self::SkillBoundsExceeded,
            CoreError::CcjNumberOutOfBounds => Self::CcjNumberOutOfBounds,
            CoreError::SkillCapabilityDenied => Self::SkillCapabilityDenied,
            CoreError::SkillExecBoundsExceeded => Self::SkillExecBoundsExceeded,
            CoreError::UnsupportedHarness => Self::UnsupportedHarness,
            CoreError::HarnessDisabled => Self::HarnessDisabled,
            CoreError::ProviderDisabled => Self::ProviderDisabled,
            CoreError::ProviderEnvOverrideRefused => Self::ProviderEnvOverrideRefused,
            CoreError::ProviderResponseOverflow => Self::ProviderResponseOverflow,
            CoreError::ProviderTimeoutOutOfBounds => Self::ProviderTimeoutOutOfBounds,
            CoreError::PublicationNotAdmitted => Self::PublicationNotAdmitted,
            CoreError::PublicationPreimageMismatch => Self::PublicationPreimageMismatch,
            CoreError::UnsupportedLockSchema => Self::UnsupportedLockSchema,
            CoreError::UnsupportedMarkerSchema => Self::UnsupportedMarkerSchema,
            CoreError::EvidenceUnavailable => Self::EvidenceUnavailable,
            CoreError::StartupVerificationFailed => Self::StartupVerificationFailed,
            CoreError::CredentialAuthorityUnsupported => Self::CredentialAuthorityUnsupported,
        }
    }
}
