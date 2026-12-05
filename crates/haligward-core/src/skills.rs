//! Inert-skill admission and skill file selection (`SPEC-021` `HW-CORE-003`).

use crate::{
    homes_txn::validate_provider_timeout,
    types::{
        CoreError, INERT_MODE_FORBIDDEN_MASK, MAX_SKILL_DESC_LEN, MAX_SKILL_NAME_LEN,
        MAX_SKILL_OUTPUT_BYTES, ObservationKind, SKILL_SUPPORT_ALL_MASK, SkillCapabilitySet,
        SkillExecRequest, SkillRuntimeMode,
    },
};

/// A skill manifest declaring build commands or a build driver gains no
/// execution authority: it is refused as `unsupported_executable_skill`.
pub fn check_skill_inert(has_commands: bool, has_build_driver: bool) -> Result<(), CoreError> {
    if has_commands || has_build_driver {
        Err(CoreError::UnsupportedExecutableSkill)
    } else {
        Ok(())
    }
}

fn producer_selects(producer_included: bool, producer_excluded: bool) -> bool {
    producer_included && !producer_excluded
}

/// `consumer_included` must be `true` when the consumer declares no include
/// filter.
fn consumer_selects(consumer_included: bool, consumer_excluded: bool) -> bool {
    consumer_included && !consumer_excluded
}

fn decide_hard_excluded(is_required: bool) -> Result<bool, CoreError> {
    if is_required {
        Err(CoreError::HardExcludedSkillPath)
    } else {
        Ok(false)
    }
}

/// Decides whether one skill file is materialized.
///
/// A hard-excluded path is never admitted: it is skipped, or refused with
/// `hard_excluded_skill_path` when the skill requires it. A required file that
/// is not hard-excluded is always admitted, whatever the filters say. Any other
/// file needs both the producer and the consumer filter to select it.
pub fn decide_skill_file_admission(
    is_hard_excluded: bool,
    is_required: bool,
    producer_included: bool,
    producer_excluded: bool,
    consumer_included: bool,
    consumer_excluded: bool,
) -> Result<bool, CoreError> {
    if is_hard_excluded {
        decide_hard_excluded(is_required)
    } else if is_required {
        Ok(true)
    } else {
        Ok(producer_selects(producer_included, producer_excluded)
            && consumer_selects(consumer_included, consumer_excluded))
    }
}

/// Every required skill file must be present.
pub fn check_required_file_present(present: bool) -> Result<(), CoreError> {
    if present {
        Ok(())
    } else {
        Err(CoreError::RequiredSkillFileMissing)
    }
}

/// Codex skill front matter: a name of `1..=64` bytes, a description of
/// `1..=1024` bytes and no NUL byte.
pub fn check_codex_skill_bounds(
    name_len: u32,
    desc_len: u32,
    has_nul: bool,
) -> Result<(), CoreError> {
    if has_nul {
        Err(CoreError::SkillBoundsExceeded)
    } else {
        check_skill_name_len(name_len)?;
        check_skill_desc_len(desc_len)
    }
}

fn check_skill_name_len(name_len: u32) -> Result<(), CoreError> {
    match name_len {
        1..=MAX_SKILL_NAME_LEN => Ok(()),
        _ => Err(CoreError::SkillBoundsExceeded),
    }
}

fn check_skill_desc_len(desc_len: u32) -> Result<(), CoreError> {
    match desc_len {
        1..=MAX_SKILL_DESC_LEN => Ok(()),
        _ => Err(CoreError::SkillBoundsExceeded),
    }
}

fn support_bit(mode: SkillRuntimeMode) -> u32 {
    match mode {
        SkillRuntimeMode::Inert => 0x0000,
        SkillRuntimeMode::ScriptV1 => 0x0001,
        SkillRuntimeMode::BuildGoV1 => 0x0002,
        SkillRuntimeMode::BuildCargoV1 => 0x0004,
    }
}

fn check_handshake(obs: ObservationKind) -> Result<(), CoreError> {
    match obs {
        ObservationKind::Present => Ok(()),
        ObservationKind::Absent => Err(CoreError::UnsupportedExecutableSkill),
        ObservationKind::Unavailable => Err(CoreError::EvidenceUnavailable),
    }
}

fn check_support(mode: SkillRuntimeMode, advertised: u32) -> Result<(), CoreError> {
    if advertised > SKILL_SUPPORT_ALL_MASK {
        Err(CoreError::EvidenceUnavailable)
    } else if (advertised & support_bit(mode)) == 0 {
        Err(CoreError::UnsupportedExecutableSkill)
    } else {
        Ok(())
    }
}

fn check_exec_source(verified: bool) -> Result<(), CoreError> {
    if verified {
        Ok(())
    } else {
        Err(CoreError::SignerNotAuthorized)
    }
}

/// Evaluates whether a skill runtime mode is admitted (`SPEC-023` `HW-CORE-011`).
pub fn evaluate_skill_admission(
    mode: SkillRuntimeMode,
    handshake: ObservationKind,
    advertised: u32,
    source_verified: bool,
) -> Result<(), CoreError> {
    match mode {
        SkillRuntimeMode::Inert => Ok(()),
        _ => {
            check_handshake(handshake)?;
            check_support(mode, advertised)?;
            check_exec_source(source_verified)
        }
    }
}

fn check_cap(set: SkillCapabilitySet, bit: u32) -> Result<(), CoreError> {
    if (set.declared & bit) == 0 && (set.enforceable & bit) == 0 {
        Err(CoreError::SkillCapabilityDenied)
    } else {
        Ok(())
    }
}

fn check_caps(set: SkillCapabilitySet) -> Result<(), CoreError> {
    check_cap(set, 0x0001)?;
    check_cap(set, 0x0002)?;
    check_cap(set, 0x0004)?;
    check_cap(set, 0x0008)?;
    check_cap(set, 0x0010)
}

fn check_exec_bounds(req: SkillExecRequest) -> Result<(), CoreError> {
    validate_provider_timeout(req.timeout_seconds)?;
    if req.timeout_seconds >= req.provider_timeout_seconds
        || req.max_output_bytes == 0
        || req.max_output_bytes > MAX_SKILL_OUTPUT_BYTES
    {
        Err(CoreError::SkillExecBoundsExceeded)
    } else {
        Ok(())
    }
}

fn check_isolated(isolated: bool) -> Result<(), CoreError> {
    if isolated {
        Ok(())
    } else {
        Err(CoreError::SkillCapabilityDenied)
    }
}

/// Evaluates capability enforcement and execution bounds (`SPEC-023` `HW-CORE-012`).
pub fn evaluate_skill_capability(
    set: SkillCapabilitySet,
    req: SkillExecRequest,
) -> Result<(), CoreError> {
    check_exec_bounds(req)?;
    check_isolated(req.isolated)?;
    check_caps(set)
}

/// Refuses set-id, sticky, group/other-write, and execute bits (`0x0E5B`) on inert skill files.
pub fn check_inert_file_mode(mode: u32) -> Result<(), CoreError> {
    if (mode & INERT_MODE_FORBIDDEN_MASK) == 0 {
        Ok(())
    } else {
        Err(CoreError::UnsupportedExecutableSkill)
    }
}
