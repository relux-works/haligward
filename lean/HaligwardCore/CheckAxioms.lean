import Lean
import HaligwardCore.Proofs

/-!
Kernel hygiene gate for `HaligwardCore.Proofs`.
Fails the build unless every required safety theorem depends only on Lean 4's standard
foundations `{propext, Classical.choice, Quot.sound}`: no unfinished proofs, no opaque
extraction constants and no compiler-trusted evaluation.
-/

namespace HaligwardCore.CheckAxioms

open Lean

def allowedAxioms : List Name :=
  [``propext, ``Classical.choice, ``Quot.sound]

def requiredTheorems : List Name :=
  [ ``HaligwardCore.Proofs.verdict_combine_assoc
  , ``HaligwardCore.Proofs.verdict_combine_idem
  , ``HaligwardCore.Proofs.verdict_admit_identity
  , ``HaligwardCore.Proofs.verdict_refuse_absorbing
  , ``HaligwardCore.Proofs.verdict_close_never_admits
  , ``HaligwardCore.Proofs.admit_requires_complete_evidence
  , ``HaligwardCore.Proofs.locked_policy_dominates
  , ``HaligwardCore.Proofs.hardened_floor_no_weakening
  , ``HaligwardCore.Proofs.no_env_downgrade
  , ``HaligwardCore.Proofs.system_policy_gate_soundness
  , ``HaligwardCore.Proofs.provider_overflow_closes
  , ``HaligwardCore.Proofs.startup_verification_hardened_complete
  , ``HaligwardCore.Proofs.config_schema_monotone
  , ``HaligwardCore.Proofs.system_schema_v12_admitted
  , ``HaligwardCore.Proofs.waiver_hash_version_v11_v12_admitted
  , ``HaligwardCore.Proofs.isolation_default_star_unlocked
  , ``HaligwardCore.Proofs.dry_run_matches_apply
  , ``HaligwardCore.Proofs.source_admit_authorized
  , ``HaligwardCore.Proofs.tag_signature_binds_selected_commit
  , ``HaligwardCore.Proofs.signature_algorithm_no_fallback
  , ``HaligwardCore.Proofs.resolve_same_repo_pin
  , ``HaligwardCore.Proofs.resolve_cycle_and_weights_refused
  , ``HaligwardCore.Proofs.emitted_order_weight_correct
  , ``HaligwardCore.Proofs.emitted_order_equal_weight_topo_stable
  , ``HaligwardCore.Proofs.ccj_bounds_sound
  , ``HaligwardCore.Proofs.path_confinement_step_safe
  , ``HaligwardCore.Proofs.skill_guards_and_inert_sound
  , ``HaligwardCore.Proofs.disabled_harness_no_effect
  , ``HaligwardCore.Proofs.publication_requires_admission_and_recovery_idempotent
  ]

#eval show MetaM Unit from do
  for thm in requiredTheorems do
    let axs ← collectAxioms thm
    for ax in axs do
      if !allowedAxioms.contains ax then
        throwError "FORBIDDEN AXIOM {ax} used by theorem {thm}"
  logInfo m!"CheckAxioms: {requiredTheorems.length} theorems use only standard axioms"

end HaligwardCore.CheckAxioms
