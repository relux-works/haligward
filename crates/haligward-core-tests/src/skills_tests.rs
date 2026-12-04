use crate::common::*;
use haligward_core::*;

// Claim (HW-CORE-003): a skill is inert only without build commands and
// without a build driver (exhaustive 2x2).
#[test]
fn skill_inert_table() {
    assert_eq!(check_skill_inert(false, false), Ok(()));
    for (c, d) in [(true, false), (false, true), (true, true)] {
        assert_eq!(
            check_skill_inert(c, d),
            Err(CoreError::UnsupportedExecutableSkill)
        );
    }
    assert_eq!(
        core_error_verdict_kind(CoreError::UnsupportedExecutableSkill),
        VerdictKind::Refuse
    );
}

// Claim: skill file admission, exhaustive over all 64 inputs against the rule
// statement: hard-excluded files are never admitted (refused when required,
// skipped otherwise); required files are always admitted; other files need
// both producer and consumer selection.
#[test]
fn skill_file_admission_exhaustive() {
    for hard in BOOLS {
        for req in BOOLS {
            for pi in BOOLS {
                for pe in BOOLS {
                    for ci in BOOLS {
                        for ce in BOOLS {
                            let got = decide_skill_file_admission(hard, req, pi, pe, ci, ce);
                            let expected = if hard && req {
                                Err(CoreError::HardExcludedSkillPath)
                            } else if hard {
                                Ok(false)
                            } else if req {
                                Ok(true)
                            } else {
                                Ok(pi && !pe && ci && !ce)
                            };
                            assert_eq!(got, expected, "{hard} {req} {pi} {pe} {ci} {ce}");
                            if hard {
                                assert_ne!(got, Ok(true));
                            }
                        }
                    }
                }
            }
        }
    }
}

// Claim: a missing required file is refused; a present one passes.
#[test]
fn required_file_presence() {
    assert_eq!(check_required_file_present(true), Ok(()));
    assert_eq!(
        check_required_file_present(false),
        Err(CoreError::RequiredSkillFileMissing)
    );
}

// Claim: Codex skill bounds: name 1..=64, description 1..=1024, no NUL; each
// boundary is checked on both sides.
#[test]
fn codex_skill_bounds() {
    assert_eq!(check_codex_skill_bounds(1, 1, false), Ok(()));
    assert_eq!(check_codex_skill_bounds(64, 1024, false), Ok(()));
    for (n, d, nul) in [
        (0, 10, false),
        (65, 10, false),
        (10, 0, false),
        (10, 1025, false),
        (10, 10, true),
        (u32::MAX, u32::MAX, false),
    ] {
        assert_eq!(
            check_codex_skill_bounds(n, d, nul),
            Err(CoreError::SkillBoundsExceeded),
            "{n} {d} {nul}"
        );
    }
}

mod props {
    use haligward_core::*;
    use proptest::prelude::*;

    proptest! {
        // Claim: Codex bounds agree with the range oracle on all u32 lengths.
        #[test]
        fn codex_bounds_oracle(n in any::<u32>(), d in 0u32..2048, nul in any::<bool>()) {
            let ok = (1..=64).contains(&n) && (1..=1024).contains(&d) && !nul;
            prop_assert_eq!(check_codex_skill_bounds(n, d, nul).is_ok(), ok);
        }
    }
}
