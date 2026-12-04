//! Inert-skill admission and skill file selection (`SPEC-021` `HW-CORE-003`).

use crate::types::{CoreError, MAX_SKILL_DESC_LEN, MAX_SKILL_NAME_LEN};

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
