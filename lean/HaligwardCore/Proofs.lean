import HaligwardCore.HaligwardCore

/-!
Kernel-checked safety theorems over the Aeneas extraction of `haligward-core`
(`HaligwardCore.HaligwardCore`). Every theorem is stated directly over the extracted
definitions. Safety clauses conditioned on an `ok` result are paired with an unconditional
progress clause (`∃ r, f .. = ok r`) and concrete execution witnesses, so no safety clause
holds vacuously. Proofs use only `unfold`, `simp`, `decide`, `rfl`, `split_ifs`, `omega` and
`cases`; `HaligwardCore.CheckAxioms` audits every declaration of the library.
-/

open Aeneas Aeneas.Std Result haligward_core

namespace HaligwardCore.Proofs

attribute [local simp] Aeneas.Std.Result.ok.injEq

/-! ## Core combinator lemmas for Aeneas `Result` and Rust `?` -/

private theorem result_bind_eq_ok {α β : Type} {r : Result α} {k : α → Result β} {y : β}
    (h : (do let x ← r; k x) = ok y) : ∃ x, r = ok x ∧ k x = ok y := by
  cases r with
  | ret x => exact ⟨x, rfl, by simpa using h⟩
  | vis e cont => simp at h
  | div => simp at h

private theorem try_branch_ok {α β : Type} (a : α) :
    core.result.Result.Insts.CoreOpsTry.branch (E := β) (core.result.Result.Ok a) =
      ok (core.ops.control_flow.ControlFlow.Continue a) := by
  rfl

private theorem try_branch_err {α β : Type} (e : β) :
    core.result.Result.Insts.CoreOpsTry.branch (T := α) (core.result.Result.Err e) =
      ok (core.ops.control_flow.ControlFlow.Break (core.result.Result.Err e)) := by
  rfl

private theorem from_residual_err {α β : Type} (e : β) :
    core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual
      α (core.convert.FromSame β) (core.result.Result.Err e) =
      ok (core.result.Result.Err e) := by
  simp [core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual]

/-! ## Constant value lemmas (Aeneas constants are `irreducible`) -/

private theorem schema_v1_eq : types.SCHEMA_V1 = 1#u16 := by unfold types.SCHEMA_V1; rfl
private theorem schema_v2_eq : types.SCHEMA_V2 = 2#u16 := by unfold types.SCHEMA_V2; rfl
private theorem schema_v5_eq : types.SCHEMA_V5 = 5#u16 := by unfold types.SCHEMA_V5; rfl
private theorem schema_v11_eq : types.SCHEMA_V11 = 11#u16 := by unfold types.SCHEMA_V11; rfl
private theorem schema_v12_eq : types.SCHEMA_V12 = 12#u16 := by unfold types.SCHEMA_V12; rfl

private theorem schema_v1_val : types.SCHEMA_V1.val = 1 := by unfold types.SCHEMA_V1; decide
private theorem schema_v2_val : types.SCHEMA_V2.val = 2 := by unfold types.SCHEMA_V2; decide
private theorem schema_v3_val : types.SCHEMA_V3.val = 3 := by unfold types.SCHEMA_V3; decide
private theorem schema_v5_val : types.SCHEMA_V5.val = 5 := by unfold types.SCHEMA_V5; decide
private theorem schema_v7_val : types.SCHEMA_V7.val = 7 := by unfold types.SCHEMA_V7; decide
private theorem schema_v11_val : types.SCHEMA_V11.val = 11 := by unfold types.SCHEMA_V11; decide
private theorem schema_v12_val : types.SCHEMA_V12.val = 12 := by unfold types.SCHEMA_V12; decide

private theorem max_path_depth_val : types.MAX_PATH_DEPTH.val = 64 := by
  unfold types.MAX_PATH_DEPTH; decide
private theorem max_nodes_val : types.MAX_CLOSURE_NODES.val = 256 := by
  unfold types.MAX_CLOSURE_NODES; decide
private theorem max_edges_val : types.MAX_CLOSURE_EDGES.val = 1024 := by
  unfold types.MAX_CLOSURE_EDGES; decide
private theorem max_resp_val : types.MAX_PROVIDER_RESPONSE_BYTES.val = 1048576 := by
  unfold types.MAX_PROVIDER_RESPONSE_BYTES; decide
private theorem harness_all_val : types.HARNESS_ALL_MASK.val = 15 := by
  unfold types.HARNESS_ALL_MASK; decide
private theorem max_ccj_val : types.MAX_CCJ_SAFE_INT.val = 9007199254740991 := by
  unfold types.MAX_CCJ_SAFE_INT; decide
private theorem min_ccj_val : types.MIN_CCJ_SAFE_INT.val = -9007199254740991 := by
  unfold types.MIN_CCJ_SAFE_INT; decide

private theorem u16_eq_iff {s c : Std.U16} : s = c ↔ s.val = c.val :=
  ⟨fun h => h ▸ rfl, UScalar.eq_of_val_eq⟩

private theorem u8_eq_iff {s c : Std.U8} : s = c ↔ s.val = c.val :=
  ⟨fun h => h ▸ rfl, UScalar.eq_of_val_eq⟩

/-! ## Verdict lattice helpers (`verdict.rs`) -/

/-- Severity rank of a verdict, mirroring `verdict_rank ∘ verdict_kind`. -/
private def rk : types.Verdict → Nat
  | .Admit => 0
  | .Close _ => 1
  | .Refuse _ => 2

private theorem combine_eq (a b : types.Verdict) :
    verdict.combine_verdict a b = ok (if rk a < rk b then b else a) := by
  cases a <;> cases b <;>
    simp +decide [verdict.combine_verdict, verdict.verdict_kind, verdict.verdict_rank, rk]

/-! ## 1. `verdict_combine_assoc` -/

/-- `combine_verdict` is associative, idempotent, and `Refuse`-absorbing (as a `Result`
    computation) for every three verdicts, including `Refuse`/`Close` operands carrying
    different codes. -/
theorem verdict_combine_assoc (a b c : types.Verdict) :
    (do let ab ← verdict.combine_verdict a b; verdict.combine_verdict ab c) =
      (do let bc ← verdict.combine_verdict b c; verdict.combine_verdict a bc) ∧
    verdict.combine_verdict a a = ok a ∧
    (∀ rc : Std.U16,
      (∃ w, verdict.combine_verdict (.Refuse rc) a = ok w ∧
        verdict.verdict_kind w = ok types.VerdictKind.Refuse) ∧
      (∃ w, verdict.combine_verdict a (.Refuse rc) = ok w ∧
        verdict.verdict_kind w = ok types.VerdictKind.Refuse)) := by
  refine ⟨?_, ?_, ?_⟩
  · simp only [combine_eq, bind_ok]
    cases a <;> cases b <;> cases c <;> simp [rk]
  · rw [combine_eq]; simp
  · intro rc
    cases a <;> simp [combine_eq, rk, verdict.verdict_kind]

/-! ## 2. `verdict_combine_idem` -/

/-- `combine_verdict v v = ok v` for every verdict. -/
theorem verdict_combine_idem (v : types.Verdict) : verdict.combine_verdict v v = ok v := by
  rw [combine_eq]
  simp

/-! ## 3. `verdict_admit_identity` -/

/-- `verdict_admit` is the canonical `Admit` and an unconditional two-sided identity of
    `combine_verdict`: no verdict value is excluded (`HW-CORE-004`; `Admit` carries no code, so
    no non-canonical admit exists). -/
theorem verdict_admit_identity (v : types.Verdict) :
    verdict.verdict_admit = ok types.Verdict.Admit ∧
    (do let a ← verdict.verdict_admit; verdict.combine_verdict v a) = ok v ∧
    (do let a ← verdict.verdict_admit; verdict.combine_verdict a v) = ok v := by
  refine ⟨rfl, ?_, ?_⟩ <;> cases v <;> simp [verdict.verdict_admit, combine_eq, rk]

/-! ## 4. `verdict_refuse_absorbing` -/

/-- A `Refuse c` verdict absorbs `Admit` and every `Close d` on both sides, and every
    combination with a `Refuse` operand is a `Refuse`. -/
theorem verdict_refuse_absorbing (c d : Std.U16) (v : types.Verdict) :
    verdict.combine_verdict (.Refuse c) .Admit = ok (.Refuse c) ∧
    verdict.combine_verdict .Admit (.Refuse c) = ok (.Refuse c) ∧
    verdict.combine_verdict (.Refuse c) (.Close d) = ok (.Refuse c) ∧
    verdict.combine_verdict (.Close d) (.Refuse c) = ok (.Refuse c) ∧
    (∃ w, verdict.combine_verdict (.Refuse c) v = ok w ∧
      verdict.verdict_kind w = ok types.VerdictKind.Refuse) ∧
    (∃ w, verdict.combine_verdict v (.Refuse c) = ok w ∧
      verdict.verdict_kind w = ok types.VerdictKind.Refuse) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩ <;> cases v <;> simp [combine_eq, rk, verdict.verdict_kind]

/-! ## 5. `verdict_close_never_admits` -/

/-- Combining a `Close` verdict with any verdict, on either side, never permits the effect;
    the last clause is the positive control that `Admit` does permit it. -/
theorem verdict_close_never_admits (c : Std.U16) (v : types.Verdict) :
    (do let w ← verdict.combine_verdict (.Close c) v; verdict.verdict_permits_effect w) =
      ok false ∧
    (do let w ← verdict.combine_verdict v (.Close c); verdict.verdict_permits_effect w) =
      ok false ∧
    (verdict.verdict_permits_effect v = ok true ↔ verdict.verdict_kind v = ok types.VerdictKind.Admit) ∧
    (do let a ← verdict.verdict_admit; verdict.verdict_permits_effect a) = ok true := by
  refine ⟨?_, ?_, ?_, ?_⟩ <;> cases v <;>
    simp [combine_eq, rk, verdict.verdict_permits_effect, verdict.verdict_kind, verdict.verdict_admit]

/-! ## 6. `admit_requires_complete_evidence` -/

/-- `require_two_observations a b` always terminates, and it permits the effect iff both
    observations are `Present`; concrete witnesses pin the admitted and the closed verdict. -/
theorem admit_requires_complete_evidence (a b : types.ObservationKind) :
    (∃ v, verdict.require_two_observations a b = ok v) ∧
    ((do let v ← verdict.require_two_observations a b; verdict.verdict_permits_effect v) =
        ok true ↔
      a = types.ObservationKind.Present ∧ b = types.ObservationKind.Present) ∧
    verdict.require_two_observations .Present .Present =
      ok types.Verdict.Admit ∧
    verdict.require_two_observations .Present .Absent = ok (types.Verdict.Close 1547#u16) ∧
    verdict.require_two_observations .Unavailable .Present =
      ok (types.Verdict.Close 1547#u16) := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩ <;>
    cases a <;> cases b <;>
    simp [verdict.require_two_observations, verdict.require_observation, verdict.verdict_admit,
      verdict.verdict_from_error, verdict.core_error_verdict_kind, verdict.core_error_code,
      combine_eq, rk, verdict.verdict_permits_effect]

/-! ## 6b. `core_error_verdict_kind_sound` -/

private def expectedVerdictKind : types.CoreError → types.VerdictKind
  | .PolicyPathUntrusted | .ConfigUnavailable | .ConfigPreimageChanged
  | .SignerAlgUnsupported | .ClosureBudgetExceeded | .ProviderResponseOverflow
  | .EvidenceUnavailable => .Close
  | _ => .Refuse

/-- Closed classification of all 44 `CoreError` variants into `Close` vs `Refuse` (never `Admit`). -/
theorem core_error_verdict_kind_sound (e : types.CoreError) :
    verdict.core_error_verdict_kind e = ok (expectedVerdictKind e) ∧
    verdict.core_error_verdict_kind e ≠ ok types.VerdictKind.Admit ∧
    (verdict.core_error_verdict_kind e = ok types.VerdictKind.Close ↔
      e = .PolicyPathUntrusted ∨ e = .ConfigUnavailable ∨ e = .ConfigPreimageChanged ∨
      e = .SignerAlgUnsupported ∨ e = .ClosureBudgetExceeded ∨ e = .ProviderResponseOverflow ∨
      e = .EvidenceUnavailable) ∧
    verdict.core_error_verdict_kind .PolicyPathUntrusted = ok types.VerdictKind.Close ∧
    verdict.core_error_verdict_kind .LockedBySystem = ok types.VerdictKind.Refuse := by
  refine ⟨?_, ?_, ?_, rfl, rfl⟩ <;> cases e <;> simp [verdict.core_error_verdict_kind, expectedVerdictKind]

/-! ## 6c. `core_error_code_pinned_and_injective` -/

private def expectedErrorCode : types.CoreError → Std.U16
  | .LockedBySystem => 0x0101#u16
  | .HardenedFloorViolation => 0x0102#u16
  | .PolicyPathUntrusted => 0x0103#u16
  | .ConfigUnavailable => 0x0104#u16
  | .ConfigPreimageChanged => 0x0105#u16
  | .InvalidSourceIdentity => 0x0201#u16
  | .AmbiguousKnobAddress => 0x0202#u16
  | .UnknownKnob => 0x0203#u16
  | .InvalidKnobValue => 0x0204#u16
  | .UnsupportedSchemaVersion => 0x0205#u16
  | .DuplicateArgument => 0x0206#u16
  | .SourceNotAllowed => 0x0301#u16
  | .SourceSignersMissing => 0x0302#u16
  | .SignerNotAuthorized => 0x0303#u16
  | .SignerAlgUnsupported => 0x0304#u16
  | .TagCommitBindingMismatch => 0x0305#u16
  | .SshSigInvalidNamespace => 0x0306#u16
  | .SameRepoCommitMismatch => 0x0401#u16
  | .ClosureCycleDetected => 0x0402#u16
  | .ClosureBudgetExceeded => 0x0403#u16
  | .NonRootWeightsForbidden => 0x0404#u16
  | .PathEscapeRefused => 0x0501#u16
  | .PathInvalidComponent => 0x0502#u16
  | .PathDepthExceeded => 0x0503#u16
  | .UnsupportedExecutableSkill => 0x0504#u16
  | .HardExcludedSkillPath => 0x0505#u16
  | .RequiredSkillFileMissing => 0x0506#u16
  | .SkillBoundsExceeded => 0x0507#u16
  | .CcjNumberOutOfBounds => 0x0508#u16
  | .SkillCapabilityDenied => 0x0509#u16
  | .SkillExecBoundsExceeded => 0x050A#u16
  | .UnsupportedHarness => 0x0601#u16
  | .HarnessDisabled => 0x0602#u16
  | .ProviderDisabled => 0x0603#u16
  | .ProviderEnvOverrideRefused => 0x0604#u16
  | .ProviderResponseOverflow => 0x0605#u16
  | .ProviderTimeoutOutOfBounds => 0x0606#u16
  | .PublicationNotAdmitted => 0x0607#u16
  | .PublicationPreimageMismatch => 0x0608#u16
  | .UnsupportedLockSchema => 0x0609#u16
  | .UnsupportedMarkerSchema => 0x060A#u16
  | .EvidenceUnavailable => 0x060B#u16
  | .StartupVerificationFailed => 0x060C#u16
  | .CredentialAuthorityUnsupported => 0x060D#u16

private def errorCodeInverse (c : Std.U16) : Option types.CoreError :=
  match c.val with
  | 0x0101 => some .LockedBySystem
  | 0x0102 => some .HardenedFloorViolation
  | 0x0103 => some .PolicyPathUntrusted
  | 0x0104 => some .ConfigUnavailable
  | 0x0105 => some .ConfigPreimageChanged
  | 0x0201 => some .InvalidSourceIdentity
  | 0x0202 => some .AmbiguousKnobAddress
  | 0x0203 => some .UnknownKnob
  | 0x0204 => some .InvalidKnobValue
  | 0x0205 => some .UnsupportedSchemaVersion
  | 0x0206 => some .DuplicateArgument
  | 0x0301 => some .SourceNotAllowed
  | 0x0302 => some .SourceSignersMissing
  | 0x0303 => some .SignerNotAuthorized
  | 0x0304 => some .SignerAlgUnsupported
  | 0x0305 => some .TagCommitBindingMismatch
  | 0x0306 => some .SshSigInvalidNamespace
  | 0x0401 => some .SameRepoCommitMismatch
  | 0x0402 => some .ClosureCycleDetected
  | 0x0403 => some .ClosureBudgetExceeded
  | 0x0404 => some .NonRootWeightsForbidden
  | 0x0501 => some .PathEscapeRefused
  | 0x0502 => some .PathInvalidComponent
  | 0x0503 => some .PathDepthExceeded
  | 0x0504 => some .UnsupportedExecutableSkill
  | 0x0505 => some .HardExcludedSkillPath
  | 0x0506 => some .RequiredSkillFileMissing
  | 0x0507 => some .SkillBoundsExceeded
  | 0x0508 => some .CcjNumberOutOfBounds
  | 0x0509 => some .SkillCapabilityDenied
  | 0x050A => some .SkillExecBoundsExceeded
  | 0x0601 => some .UnsupportedHarness
  | 0x0602 => some .HarnessDisabled
  | 0x0603 => some .ProviderDisabled
  | 0x0604 => some .ProviderEnvOverrideRefused
  | 0x0605 => some .ProviderResponseOverflow
  | 0x0606 => some .ProviderTimeoutOutOfBounds
  | 0x0607 => some .PublicationNotAdmitted
  | 0x0608 => some .PublicationPreimageMismatch
  | 0x0609 => some .UnsupportedLockSchema
  | 0x060A => some .UnsupportedMarkerSchema
  | 0x060B => some .EvidenceUnavailable
  | 0x060C => some .StartupVerificationFailed
  | 0x060D => some .CredentialAuthorityUnsupported
  | _ => none

private theorem errorCodeInverse_left (e : types.CoreError) :
    errorCodeInverse (expectedErrorCode e) = some e := by
  cases e <;> simp [expectedErrorCode, errorCodeInverse]

private theorem core_error_code_eq (e : types.CoreError) :
    verdict.core_error_code e = ok (expectedErrorCode e) := by
  cases e <;> rfl

/-- Every `CoreError` maps to its exact pinned stable wire code, every code is strictly non-zero
    (disjoint from `VERDICT_ADMIT_CODE = 0`), and the 44-variant code map is injective. -/
theorem core_error_code_pinned_and_injective (e1 e2 : types.CoreError) (c : Std.U16) :
    verdict.core_error_code e1 = ok (expectedErrorCode e1) ∧
    (verdict.core_error_code e1 = ok c → c ≠ types.VERDICT_ADMIT_CODE) ∧
    (verdict.core_error_code e1 = ok c → verdict.core_error_code e2 = ok c → e1 = e2) ∧
    verdict.core_error_code .LockedBySystem = ok 0x0101#u16 ∧
    verdict.core_error_code .CredentialAuthorityUnsupported = ok 0x060D#u16 := by
  refine ⟨core_error_code_eq e1, ?_, ?_, rfl, rfl⟩
  · intro h
    rw [core_error_code_eq] at h
    simp only [Result.ok.injEq] at h
    subst h
    unfold types.VERDICT_ADMIT_CODE
    cases e1 <;> decide
  · intro h1 h2
    rw [core_error_code_eq] at h1 h2
    simp only [Result.ok.injEq] at h1 h2
    have heq : expectedErrorCode e1 = expectedErrorCode e2 := h1.trans h2.symm
    have hinv := congrArg errorCodeInverse heq
    rw [errorCodeInverse_left, errorCodeInverse_left] at hinv
    exact Option.some.inj hinv

/-! ## 7. `locked_policy_dominates` -/

/-- A present, locked, `Hardened` system policy always yields `Hardened`, for every user posture
    and every user schema (including `SCHEMA_V1`, `B11`); the hardened system posture wins even
    unlocked. Controls: a locked `Permissive` system yields `Permissive` for every user posture,
    an unlocked one defers to the user, and an absent system policy yields the user posture. -/
theorem locked_policy_dominates (user : types.Posture) (s : Std.U16) (locked : Bool)
    (sp : types.Posture) :
    policy.effective_posture user s true .Hardened true = ok .Hardened ∧
    policy.effective_posture user types.SCHEMA_V1 true .Hardened true = ok .Hardened ∧
    policy.effective_posture user s true .Hardened locked = ok .Hardened ∧
    policy.effective_posture user s true .Permissive true = ok .Permissive ∧
    policy.effective_posture user s true .Permissive false = ok user ∧
    policy.effective_posture user s false sp locked = ok user := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩ <;> cases locked <;> simp [policy.effective_posture]

/-! ## 8. `hardened_floor_no_weakening` -/

/-- Full-domain characterization of `evaluate_require_signers` across both `Hardened` and
    `Permissive`: under `Hardened`, explicit `false` fails with `HardenedFloorViolation` and
    all other inputs return `Ok true`; under `Permissive`, returns `Ok (ep && ev)`. -/
theorem hardened_floor_no_weakening (p : types.Posture) (ep ev b : Bool) :
    (policy.evaluate_require_signers p ep ev = ok (core.result.Result.Ok b) ↔
      (p = .Hardened ∧ ¬ (ep = true ∧ ev = false) ∧ b = true) ∨
      (p = .Permissive ∧ b = (ep && ev))) ∧
    (policy.evaluate_require_signers p ep ev =
        ok (core.result.Result.Err types.CoreError.HardenedFloorViolation) ↔
      p = .Hardened ∧ ep = true ∧ ev = false) ∧
    (∃ r, policy.evaluate_require_signers p ep ev = ok r) ∧
    policy.evaluate_require_signers .Hardened true false =
      ok (core.result.Result.Err types.CoreError.HardenedFloorViolation) ∧
    policy.evaluate_require_signers .Hardened true true = ok (core.result.Result.Ok true) ∧
    policy.evaluate_require_signers .Hardened false ev = ok (core.result.Result.Ok true) ∧
    policy.evaluate_require_signers .Permissive true false = ok (core.result.Result.Ok false) ∧
    policy.evaluate_require_signers .Permissive true true = ok (core.result.Result.Ok true) := by
  refine ⟨?_, ?_, ?_, rfl, rfl, ?_, rfl, rfl⟩ <;>
    cases p <;> cases ep <;> cases ev <;> cases b <;> simp [policy.evaluate_require_signers]

/-! ## 9. `no_env_downgrade` -/

/-- Under `Hardened`, an environment override of the system policy path fails with
    `PolicyPathUntrusted` and a provider environment override fails with
    `ProviderEnvOverrideRefused`. Controls: no override, or `Permissive`, is accepted. -/
theorem no_env_downgrade (p : types.Posture) :
    policy.evaluate_system_path_override .Hardened true =
      ok (core.result.Result.Err types.CoreError.PolicyPathUntrusted) ∧
    policy.evaluate_provider_env_override .Hardened true =
      ok (core.result.Result.Err types.CoreError.ProviderEnvOverrideRefused) ∧
    policy.evaluate_system_path_override p false = ok (core.result.Result.Ok ()) ∧
    policy.evaluate_provider_env_override p false = ok (core.result.Result.Ok ()) ∧
    policy.evaluate_system_path_override .Permissive true = ok (core.result.Result.Ok ()) ∧
    policy.evaluate_provider_env_override .Permissive true = ok (core.result.Result.Ok ()) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩ <;>
    simp [policy.evaluate_system_path_override, policy.evaluate_provider_env_override]

/-! ## 10. `system_policy_gate_soundness` -/

/-- Full-domain `Ok`/`Err` `iff` for `system_policy_gate`: returns `Ok Trusted` iff `Present`
    and root-owned and non-writable, `Ok Absent` iff `Absent`, and `Err PolicyPathUntrusted`
    on `Unavailable` or any untrusted `Present` file (`B10`). -/
theorem system_policy_gate_soundness (obs : types.ObservationKind) (ro w : Bool) :
    (policy.system_policy_gate obs ro w =
        ok (core.result.Result.Ok types.SystemPolicyDecision.Trusted) ↔
      obs = types.ObservationKind.Present ∧ ro = true ∧ w = false) ∧
    (policy.system_policy_gate obs ro w =
        ok (core.result.Result.Ok types.SystemPolicyDecision.Absent) ↔
      obs = types.ObservationKind.Absent) ∧
    (policy.system_policy_gate obs ro w =
        ok (core.result.Result.Err types.CoreError.PolicyPathUntrusted) ↔
      obs = types.ObservationKind.Unavailable ∨
        (obs = types.ObservationKind.Present ∧ (ro = false ∨ w = true))) ∧
    (∃ r, policy.system_policy_gate obs ro w = ok r) ∧
    policy.system_policy_gate .Absent ro w =
      ok (core.result.Result.Ok types.SystemPolicyDecision.Absent) ∧
    policy.system_policy_gate .Present true false =
      ok (core.result.Result.Ok types.SystemPolicyDecision.Trusted) ∧
    policy.system_policy_gate .Present false false =
      ok (core.result.Result.Err types.CoreError.PolicyPathUntrusted) ∧
    policy.system_policy_gate .Present true true =
      ok (core.result.Result.Err types.CoreError.PolicyPathUntrusted) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;> cases obs <;> cases ro <;> cases w <;>
    simp [policy.system_policy_gate, policy.check_policy_file_ownership, try_branch_ok,
      try_branch_err, from_residual_err]

/-! ## 11. `provider_overflow_closes` -/

private theorem cap_eq (bytes : Std.U64) (tr : Bool) :
    policy.evaluate_provider_response_cap bytes tr =
      ok (if tr = false ∧ bytes.val ≤ types.MAX_PROVIDER_RESPONSE_BYTES.val
        then core.result.Result.Ok ()
        else core.result.Result.Err types.CoreError.ProviderResponseOverflow) := by
  unfold policy.evaluate_provider_response_cap
  cases tr
  · simp only [Bool.false_eq_true, ↓reduceIte, gt_iff_lt, UScalar.lt_equiv, true_and]
    split_ifs <;> first | rfl | omega
  · simp

/-- `evaluate_provider_response_cap bytes truncated` succeeds iff the response is not truncated
    and fits `MAX_PROVIDER_RESPONSE_BYTES` (`B12`); every other outcome is exactly
    `ProviderResponseOverflow`. Witnesses pin the boundary `1 MiB` and `1 MiB + 1`. -/
theorem provider_overflow_closes (bytes : Std.U64) (tr : Bool) :
    (policy.evaluate_provider_response_cap bytes tr = ok (core.result.Result.Ok ()) ↔
      tr = false ∧ bytes.val ≤ types.MAX_PROVIDER_RESPONSE_BYTES.val) ∧
    (policy.evaluate_provider_response_cap bytes tr = ok (core.result.Result.Ok ()) ∨
      policy.evaluate_provider_response_cap bytes tr =
        ok (core.result.Result.Err types.CoreError.ProviderResponseOverflow)) ∧
    types.MAX_PROVIDER_RESPONSE_BYTES.val = 1048576 ∧
    policy.evaluate_provider_response_cap 1048576#u64 false = ok (core.result.Result.Ok ()) ∧
    policy.evaluate_provider_response_cap 1048577#u64 false =
      ok (core.result.Result.Err types.CoreError.ProviderResponseOverflow) ∧
    policy.evaluate_provider_response_cap 0#u64 true =
      ok (core.result.Result.Err types.CoreError.ProviderResponseOverflow) := by
  refine ⟨?_, ?_, max_resp_val, ?_, ?_, ?_⟩
  · rw [cap_eq]
    split <;> rename_i hc <;> simpa using hc
  · rw [cap_eq]
    split
    · exact Or.inl rfl
    · exact Or.inr rfl
  · rw [cap_eq, max_resp_val]; simp +decide
  · rw [cap_eq, max_resp_val]; simp +decide
  · rw [cap_eq]; simp

/-! ## 12. `startup_verification_hardened_complete` -/

/-- Full-domain `Ok`/`Err` `iff` for `evaluate_startup_verification` across every
    `Posture × Bool × ObservationKind`: `Unavailable` always closes, `Absent` closes under
    `Hardened` and admits under `Permissive`, `Present` requires `verified = true`. -/
theorem startup_verification_hardened_complete (p : types.Posture) (v : Bool)
    (obs : types.ObservationKind) :
    (policy.evaluate_startup_verification p v obs = ok (core.result.Result.Ok ()) ↔
      (obs = types.ObservationKind.Present ∧ v = true) ∨
      (obs = types.ObservationKind.Absent ∧ p = types.Posture.Permissive)) ∧
    (policy.evaluate_startup_verification p v obs =
        ok (core.result.Result.Err types.CoreError.EvidenceUnavailable) ↔
      obs = types.ObservationKind.Unavailable ∨
      (obs = types.ObservationKind.Absent ∧ p = types.Posture.Hardened)) ∧
    (policy.evaluate_startup_verification p v obs =
        ok (core.result.Result.Err types.CoreError.StartupVerificationFailed) ↔
      obs = types.ObservationKind.Present ∧ v = false) ∧
    (∃ r, policy.evaluate_startup_verification p v obs = ok r) ∧
    policy.evaluate_startup_verification .Hardened true .Present = ok (core.result.Result.Ok ()) ∧
    policy.evaluate_startup_verification .Hardened v .Unavailable =
      ok (core.result.Result.Err types.CoreError.EvidenceUnavailable) ∧
    policy.evaluate_startup_verification .Permissive false .Present =
      ok (core.result.Result.Err types.CoreError.StartupVerificationFailed) ∧
    policy.evaluate_startup_verification .Permissive v .Absent = ok (core.result.Result.Ok ()) := by
  refine ⟨?_, ?_, ?_, ?_, rfl, ?_, rfl, ?_⟩ <;> cases p <;> cases obs <;> cases v <;>
    simp [policy.evaluate_startup_verification, policy.check_startup_verified,
      policy.check_startup_evidence_optional]

/-! ## Knob schema helpers (`knob.rs`) -/

private def isSupportedSchemaVal (v : Nat) : Prop :=
  v = 1 ∨ v = 2 ∨ v = 3 ∨ v = 5 ∨ v = 7 ∨ v = 11 ∨ v = 12

private theorem is_supported_val (s : Std.U16) :
    knob.is_supported_read_schema s =
      ok (decide (s.val = 1 ∨ s.val = 2 ∨ s.val = 3 ∨ s.val = 5 ∨ s.val = 7 ∨ s.val = 11 ∨
        s.val = 12)) := by
  unfold knob.is_supported_read_schema
  simp only [u16_eq_iff, schema_v1_val, schema_v2_val, schema_v3_val, schema_v5_val,
    schema_v7_val, schema_v11_val, schema_v12_val]
  split_ifs <;> simp_all

private theorem parse_supported_eq (s : Std.U16) :
    knob.parse_supported_config_schema s =
      ok (if s.val = 1 ∨ s.val = 2 ∨ s.val = 3 ∨ s.val = 5 ∨ s.val = 7 ∨ s.val = 11 ∨ s.val = 12
        then core.result.Result.Ok { raw := s }
        else core.result.Result.Err types.CoreError.UnsupportedSchemaVersion) := by
  unfold knob.parse_supported_config_schema
  rw [is_supported_val, bind_ok]
  by_cases hs : s.val = 1 ∨ s.val = 2 ∨ s.val = 3 ∨ s.val = 5 ∨ s.val = 7 ∨ s.val = 11 ∨ s.val = 12 <;>
    simp [hs]

private theorem check_supported_eq (s : Std.U16) :
    knob.check_supported_schema s =
      ok (if s.val = 1 ∨ s.val = 2 ∨ s.val = 3 ∨ s.val = 5 ∨ s.val = 7 ∨ s.val = 11 ∨
          s.val = 12
        then core.result.Result.Ok ()
        else core.result.Result.Err types.CoreError.UnsupportedSchemaVersion) := by
  unfold knob.check_supported_schema
  rw [parse_supported_eq]
  by_cases hs : s.val = 1 ∨ s.val = 2 ∨ s.val = 3 ∨ s.val = 5 ∨ s.val = 7 ∨ s.val = 11 ∨ s.val = 12
  · simp only [hs, ↓reduceIte, bind_ok, try_branch_ok]
  · simp only [hs, ↓reduceIte, bind_ok, try_branch_err, from_residual_err]

/-! ## 12a. `supported_config_schema_parse_iff` -/

/-- Boundary `parse_iff` for `SupportedConfigSchema`: succeeds iff `raw ∈ {1,2,3,5,7,11,12}`,
    preserves `raw` through `supported_config_schema_raw`, and fails `UnsupportedSchemaVersion`
    on every other `u16`. -/
theorem supported_config_schema_parse_iff (s : Std.U16) (parsed : knob.SupportedConfigSchema) :
    (knob.parse_supported_config_schema s = ok (core.result.Result.Ok parsed) ↔
      isSupportedSchemaVal s.val ∧ parsed.raw = s) ∧
    (knob.parse_supported_config_schema s =
        ok (core.result.Result.Err types.CoreError.UnsupportedSchemaVersion) ↔
      ¬ isSupportedSchemaVal s.val) ∧
    knob.supported_config_schema_raw parsed = ok parsed.raw ∧
    (∃ r, knob.parse_supported_config_schema s = ok r) ∧
    knob.parse_supported_config_schema 12#u16 = ok (core.result.Result.Ok { raw := 12#u16 }) ∧
    knob.parse_supported_config_schema 4#u16 =
      ok (core.result.Result.Err types.CoreError.UnsupportedSchemaVersion) := by
  refine ⟨?_, ?_, rfl, ⟨_, parse_supported_eq s⟩, ?_, ?_⟩
  · rw [parse_supported_eq]
    by_cases hs : isSupportedSchemaVal s.val
    · simp only [isSupportedSchemaVal] at hs
      simp only [hs, ↓reduceIte, Result.ok.injEq, core.result.Result.Ok.injEq]
      cases parsed
      simp only [knob.SupportedConfigSchema.mk.injEq, isSupportedSchemaVal, hs, true_and]
      exact eq_comm
    · simp only [isSupportedSchemaVal] at hs
      simp [isSupportedSchemaVal, hs]
  · rw [parse_supported_eq]
    by_cases hs : isSupportedSchemaVal s.val
    · simp only [isSupportedSchemaVal] at hs; simp [isSupportedSchemaVal, hs]
    · simp only [isSupportedSchemaVal] at hs; simp [isSupportedSchemaVal, hs]
  · rw [parse_supported_eq]; simp +decide
  · rw [parse_supported_eq]; simp +decide

private theorem min_schema_exists (k : types.KnobKind) : ∃ m, knob.knob_min_schema k = ok m := by
  cases k <;> simp [knob.knob_min_schema]

private theorem schema_max_eq (a b : Std.U16) :
    knob.schema_max a b = ok (if b.val ≤ a.val then a else b) := by
  unfold knob.schema_max
  simp only [ge_iff_le, UScalar.le_equiv]
  split_ifs <;> rfl

private theorem promote_eq (cur : Std.U16) (k : types.KnobKind) (m : Std.U16)
    (hm : knob.knob_min_schema k = ok m) :
    knob.promote_schema_monotone cur k =
      ok (if cur.val = 1 ∨ cur.val = 2 ∨ cur.val = 3 ∨ cur.val = 5 ∨ cur.val = 7 ∨
            cur.val = 11 ∨ cur.val = 12
        then core.result.Result.Ok (if m.val ≤ cur.val then cur else m)
        else core.result.Result.Err types.CoreError.UnsupportedSchemaVersion) := by
  unfold knob.promote_schema_monotone
  rw [check_supported_eq]
  by_cases hs : cur.val = 1 ∨ cur.val = 2 ∨ cur.val = 3 ∨ cur.val = 5 ∨ cur.val = 7 ∨ cur.val = 11 ∨
        cur.val = 12
  · simp only [hs, ↓reduceIte, bind_ok, try_branch_ok, hm, schema_max_eq]
  · simp only [hs, ↓reduceIte, bind_ok, try_branch_err, from_residual_err]

/-! ## 12b. `knob_min_schema_pinned` -/

/-- Every knob minimum is pinned to an explicit literal, independently of the `SCHEMA_V*`
    constants (`HW-KNOB-002`, `SPEC-011`): `AllowedSources = 1`, `CurrentProfile = 2`,
    `SecurityPosture = 2`, both credential-store knobs `= 5`, `RuntimeEntry = 5`,
    `StartupVerification = 11`, `ProviderRoleEntry = 12`; every other knob is `2`. -/
theorem knob_min_schema_pinned :
    knob.knob_min_schema .AllowedSources = ok 1#u16 ∧
    knob.knob_min_schema .CurrentProfile = ok 2#u16 ∧
    knob.knob_min_schema .SecurityPosture = ok 2#u16 ∧
    knob.knob_min_schema .CredentialStoreDefault = ok 5#u16 ∧
    knob.knob_min_schema .CredentialStoreProfile = ok 5#u16 ∧
    knob.knob_min_schema .RuntimeEntry = ok 5#u16 ∧
    knob.knob_min_schema .StartupVerification = ok 11#u16 ∧
    knob.knob_min_schema .ProviderRoleEntry = ok 12#u16 ∧
    knob.knob_min_schema .SourceSignersAll = ok 2#u16 ∧
    knob.knob_min_schema .SourceSignersFor = ok 2#u16 ∧
    knob.knob_min_schema .RequireSourceSigners = ok 2#u16 ∧
    knob.knob_min_schema .McpPackageAllowlist = ok 2#u16 ∧
    knob.knob_min_schema .PassableEnvNames = ok 2#u16 ∧
    knob.knob_min_schema .OverlaysAllowed = ok 2#u16 ∧
    knob.knob_min_schema .OverlaysFor = ok 2#u16 ∧
    knob.knob_min_schema .PermissionsFor = ok 2#u16 ∧
    knob.knob_min_schema .IsolationFor = ok 2#u16 ∧
    knob.knob_min_schema .NativeHomeFor = ok 2#u16 := by
  simp only [knob.knob_min_schema, schema_v1_eq, schema_v2_eq, schema_v5_eq, schema_v11_eq,
    schema_v12_eq, and_self]

/-! ## 13. `config_schema_monotone` -/

/-- Full-domain `Ok`/`Err` `iff` for `promote_schema_monotone`: succeeds iff `cur` is a supported
    read schema, returning exact `max(cur, knob_min_schema k)` (so `cur ≤ nxt` and `m ≤ nxt`),
    and fails `UnsupportedSchemaVersion` on every unsupported `cur`. -/
theorem config_schema_monotone (cur nxt : Std.U16) (k : types.KnobKind) :
    (knob.promote_schema_monotone cur k = ok (core.result.Result.Ok nxt) ↔
      isSupportedSchemaVal cur.val ∧
        ∃ m, knob.knob_min_schema k = ok m ∧ nxt.val = Nat.max cur.val m.val) ∧
    (knob.promote_schema_monotone cur k =
        ok (core.result.Result.Err types.CoreError.UnsupportedSchemaVersion) ↔
      ¬ isSupportedSchemaVal cur.val) ∧
    (∃ r, knob.promote_schema_monotone cur k = ok r) ∧
    knob.promote_schema_monotone types.SCHEMA_V12 types.KnobKind.CredentialStoreDefault =
      ok (core.result.Result.Ok types.SCHEMA_V12) ∧
    knob.promote_schema_monotone types.SCHEMA_V1 types.KnobKind.StartupVerification =
      ok (core.result.Result.Ok types.SCHEMA_V11) ∧
    knob.promote_schema_monotone 4#u16 k =
      ok (core.result.Result.Err types.CoreError.UnsupportedSchemaVersion) := by
  obtain ⟨m, hm⟩ := min_schema_exists k
  refine ⟨?_, ?_, ⟨_, promote_eq cur k m hm⟩, ?_, ?_, ?_⟩
  · rw [promote_eq cur k m hm]
    by_cases hs : isSupportedSchemaVal cur.val
    · simp only [isSupportedSchemaVal] at hs
      simp only [hs, ↓reduceIte, Result.ok.injEq, core.result.Result.Ok.injEq]
      constructor
      · intro h; subst h
        refine ⟨hs, m, hm, ?_⟩; simp only [Nat.max_def]; split_ifs <;> omega
      · rintro ⟨_, m', hm', hmax⟩
        have hmm : m' = m := by
          rw [hm] at hm'; simp only [Result.ok.injEq] at hm'; exact hm'.symm
        subst hmm
        apply UScalar.eq_of_val_eq
        simp only [Nat.max_def] at hmax
        split_ifs at hmax ⊢ <;> omega
    · simp only [isSupportedSchemaVal] at hs
      simp [isSupportedSchemaVal, hs]
  · rw [promote_eq cur k m hm]
    by_cases hs : isSupportedSchemaVal cur.val
    · simp only [isSupportedSchemaVal] at hs; simp [isSupportedSchemaVal, hs]
    · simp only [isSupportedSchemaVal] at hs; simp [isSupportedSchemaVal, hs]
  · rw [promote_eq _ _ types.SCHEMA_V5 (by simp [knob.knob_min_schema]), schema_v12_val,
      schema_v5_val]
    simp
  · rw [promote_eq _ _ types.SCHEMA_V11 (by simp [knob.knob_min_schema]), schema_v1_val,
      schema_v11_val]
    simp
  · rw [promote_eq _ _ m hm]
    simp +decide

/-! ## 14. `system_schema_v12_admitted` -/

/-- Full-domain `Ok`/`Err` `iff` for `validate_system_schema`: accepts iff `s ∈ {1,2,3,5,7,11,12}`
    (including `v12` and `v11`, `B3`) and fails `UnsupportedSchemaVersion` for every other `u16`. -/
theorem system_schema_v12_admitted (s : Std.U16) :
    (knob.validate_system_schema s = ok (core.result.Result.Ok ()) ↔
      isSupportedSchemaVal s.val) ∧
    (knob.validate_system_schema s =
        ok (core.result.Result.Err types.CoreError.UnsupportedSchemaVersion) ↔
      ¬ isSupportedSchemaVal s.val) ∧
    (∃ r, knob.validate_system_schema s = ok r) ∧
    knob.validate_system_schema types.SCHEMA_V12 = ok (core.result.Result.Ok ()) ∧
    knob.validate_system_schema types.SCHEMA_V11 = ok (core.result.Result.Ok ()) ∧
    knob.validate_system_schema 4#u16 =
      ok (core.result.Result.Err types.CoreError.UnsupportedSchemaVersion) ∧
    knob.validate_system_schema 13#u16 =
      ok (core.result.Result.Err types.CoreError.UnsupportedSchemaVersion) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · rw [knob.validate_system_schema, check_supported_eq]
    by_cases hs : isSupportedSchemaVal s.val
    · simp only [isSupportedSchemaVal] at hs; simp [isSupportedSchemaVal, hs]
    · simp only [isSupportedSchemaVal] at hs; simp [isSupportedSchemaVal, hs]
  · rw [knob.validate_system_schema, check_supported_eq]
    by_cases hs : isSupportedSchemaVal s.val
    · simp only [isSupportedSchemaVal] at hs; simp [isSupportedSchemaVal, hs]
    · simp only [isSupportedSchemaVal] at hs; simp [isSupportedSchemaVal, hs]
  · rw [knob.validate_system_schema, check_supported_eq]; exact ⟨_, rfl⟩
  · rw [knob.validate_system_schema, check_supported_eq, schema_v12_val]; simp
  · rw [knob.validate_system_schema, check_supported_eq, schema_v11_val]; simp
  · rw [knob.validate_system_schema, check_supported_eq]; simp +decide
  · rw [knob.validate_system_schema, check_supported_eq]; simp +decide

/-! ## 15. `waiver_hash_version_v11_v12_admitted` -/

private theorem waiver_eq (s : Std.U16) (hv : Bool) :
    knob.validate_waiver_hash_version s hv =
      ok (if s.val = 1 ∨ s.val = 2 ∨ s.val = 3 ∨ s.val = 5 ∨ s.val = 7 ∨ s.val = 11 ∨
            s.val = 12
        then (if hv = true ∧ s.val < 3
          then core.result.Result.Err types.CoreError.InvalidKnobValue
          else core.result.Result.Ok ())
        else core.result.Result.Err types.CoreError.UnsupportedSchemaVersion) := by
  unfold knob.validate_waiver_hash_version
  rw [check_supported_eq]
  by_cases hs : s.val = 1 ∨ s.val = 2 ∨ s.val = 3 ∨ s.val = 5 ∨ s.val = 7 ∨ s.val = 11 ∨ s.val = 12
  · simp only [hs, ↓reduceIte, bind_ok, try_branch_ok, UScalar.lt_equiv, schema_v3_val]
    cases hv <;> by_cases hl : s.val < 3 <;> simp [hl]
  · simp only [hs, ↓reduceIte, bind_ok, try_branch_err, from_residual_err]

/-- Full-domain `Ok`/`Err` `iff` for `validate_waiver_hash_version` across all `s : U16` and
    `hv : Bool` (`B9`): requires a supported schema and (when `hv = true`) `s ≥ 3`. -/
theorem waiver_hash_version_v11_v12_admitted (s : Std.U16) (hv : Bool) :
    (knob.validate_waiver_hash_version s hv = ok (core.result.Result.Ok ()) ↔
      isSupportedSchemaVal s.val ∧ (hv = true → 3 ≤ s.val)) ∧
    (knob.validate_waiver_hash_version s hv =
        ok (core.result.Result.Err types.CoreError.InvalidKnobValue) ↔
      isSupportedSchemaVal s.val ∧ hv = true ∧ s.val < 3) ∧
    (knob.validate_waiver_hash_version s hv =
        ok (core.result.Result.Err types.CoreError.UnsupportedSchemaVersion) ↔
      ¬ isSupportedSchemaVal s.val) ∧
    (∃ r, knob.validate_waiver_hash_version s hv = ok r) ∧
    knob.validate_waiver_hash_version types.SCHEMA_V11 true = ok (core.result.Result.Ok ()) ∧
    knob.validate_waiver_hash_version types.SCHEMA_V12 true = ok (core.result.Result.Ok ()) ∧
    knob.validate_waiver_hash_version types.SCHEMA_V1 true =
      ok (core.result.Result.Err types.CoreError.InvalidKnobValue) ∧
    knob.validate_waiver_hash_version types.SCHEMA_V2 true =
      ok (core.result.Result.Err types.CoreError.InvalidKnobValue) ∧
    knob.validate_waiver_hash_version types.SCHEMA_V1 false = ok (core.result.Result.Ok ()) := by
  refine ⟨?_, ?_, ?_, ⟨_, waiver_eq s hv⟩, ?_, ?_, ?_, ?_, ?_⟩
  · rw [waiver_eq]
    by_cases hs : isSupportedSchemaVal s.val
    · simp only [isSupportedSchemaVal] at hs
      cases hv <;> by_cases hl : s.val < 3
      all_goals simp [isSupportedSchemaVal, hs, hl]
      omega
    · simp only [isSupportedSchemaVal] at hs; simp [isSupportedSchemaVal, hs]
  · rw [waiver_eq]
    by_cases hs : isSupportedSchemaVal s.val
    · simp only [isSupportedSchemaVal] at hs
      cases hv <;> by_cases hl : s.val < 3 <;> simp [isSupportedSchemaVal, hs, hl]
    · simp only [isSupportedSchemaVal] at hs; simp [isSupportedSchemaVal, hs]
  · rw [waiver_eq]
    by_cases hs : isSupportedSchemaVal s.val
    · simp only [isSupportedSchemaVal] at hs
      cases hv <;> by_cases hl : s.val < 3 <;> simp [isSupportedSchemaVal, hs, hl]
    · simp only [isSupportedSchemaVal] at hs; simp [isSupportedSchemaVal, hs]
  · rw [waiver_eq, schema_v11_val]; simp
  · rw [waiver_eq, schema_v12_val]; simp
  · rw [waiver_eq, schema_v1_val]; simp
  · rw [waiver_eq, schema_v2_val]; simp
  · rw [waiver_eq, schema_v1_val]; simp

/-! ## 16. `isolation_default_star_unlocked` -/

/-- An unlocked `default/*` isolation selector is accepted (`B5`) and a locked one fails with
    `LockedBySystem`; a named selector is accepted either way. -/
theorem isolation_default_star_unlocked (locked : Bool) :
    knob.validate_isolation_profile_sel .DefaultStar false = ok (core.result.Result.Ok ()) ∧
    knob.validate_isolation_profile_sel .DefaultStar true =
      ok (core.result.Result.Err types.CoreError.LockedBySystem) ∧
    knob.validate_isolation_profile_sel .Named locked = ok (core.result.Result.Ok ()) := by
  refine ⟨?_, ?_, ?_⟩ <;> simp [knob.validate_isolation_profile_sel, knob.check_not_locked]

private theorem edit_eq (k : types.KnobKind) (cur : Std.U16) (locked dry : Bool) (m : Std.U16)
    (hm : knob.knob_min_schema k = ok m) :
    knob.validate_knob_edit k cur locked dry =
      ok (if locked = true
        then core.result.Result.Err types.CoreError.LockedBySystem
        else if cur.val = 1 ∨ cur.val = 2 ∨ cur.val = 3 ∨ cur.val = 5 ∨ cur.val = 7 ∨
            cur.val = 11 ∨ cur.val = 12
          then core.result.Result.Ok { raw := if m.val ≤ cur.val then cur else m }
          else core.result.Result.Err types.CoreError.UnsupportedSchemaVersion) := by
  unfold knob.validate_knob_edit
  cases locked
  · simp only [knob.check_not_locked, Bool.false_eq_true, ↓reduceIte, bind_ok, try_branch_ok]
    rw [promote_eq cur k m hm]
    by_cases hs : cur.val = 1 ∨ cur.val = 2 ∨ cur.val = 3 ∨ cur.val = 5 ∨ cur.val = 7 ∨
        cur.val = 11 ∨ cur.val = 12
    · simp only [hs, ↓reduceIte, bind_ok, try_branch_ok]
    · simp only [hs, ↓reduceIte, bind_ok, try_branch_err, from_residual_err]
  · simp [knob.check_not_locked, try_branch_err, from_residual_err]

/-! ## 17. `dry_run_matches_apply` -/

/-- A dry-run knob edit returns exactly the apply result for every input (`B7`). Witnesses show
    the shared result is non-trivial: a locked edit fails `LockedBySystem` and an unlocked
    `v1` profile edit succeeds at `v2`. -/
theorem dry_run_matches_apply (k : types.KnobKind) (cur : Std.U16) (locked dry : Bool) :
    knob.validate_knob_edit k cur locked true = knob.validate_knob_edit k cur locked false ∧
    knob.validate_knob_edit k cur true dry =
      ok (core.result.Result.Err types.CoreError.LockedBySystem) ∧
    knob.validate_knob_edit .CurrentProfile types.SCHEMA_V1 false dry =
      ok (core.result.Result.Ok { raw := types.SCHEMA_V2 }) := by
  refine ⟨rfl, ?_, ?_⟩
  · simp [knob.validate_knob_edit, knob.check_not_locked, try_branch_err, from_residual_err]
  · rw [edit_eq _ _ _ _ types.SCHEMA_V2 (by simp [knob.knob_min_schema]),
      schema_v1_val, schema_v2_val]
    simp

/-! ## 17b. `knob_edit_progress` -/

/-- Full-domain `Ok`/`Err` `iff` for `validate_knob_edit`: succeeds iff unlocked and `cur` is a
    supported read schema, returning validated `SupportedConfigSchema` with exact
    `raw = max(cur, knob_min_schema k)`. -/
theorem knob_edit_progress (k : types.KnobKind) (cur : Std.U16) (n : knob.SupportedConfigSchema)
    (locked dry : Bool) :
    (knob.validate_knob_edit k cur locked dry = ok (core.result.Result.Ok n) ↔
      locked = false ∧ isSupportedSchemaVal cur.val ∧
        ∃ m, knob.knob_min_schema k = ok m ∧ n.raw.val = Nat.max cur.val m.val) ∧
    (knob.validate_knob_edit k cur locked dry =
        ok (core.result.Result.Err types.CoreError.LockedBySystem) ↔
      locked = true) ∧
    (knob.validate_knob_edit k cur locked dry =
        ok (core.result.Result.Err types.CoreError.UnsupportedSchemaVersion) ↔
      locked = false ∧ ¬ isSupportedSchemaVal cur.val) ∧
    (∃ r, knob.validate_knob_edit k cur locked dry = ok r) ∧
    knob.validate_knob_edit .CurrentProfile 7#u16 false dry =
      ok (core.result.Result.Ok { raw := 7#u16 }) ∧
    knob.validate_knob_edit .ProviderRoleEntry 1#u16 false dry =
      ok (core.result.Result.Ok { raw := 12#u16 }) ∧
    knob.validate_knob_edit k 4#u16 false dry =
      ok (core.result.Result.Err types.CoreError.UnsupportedSchemaVersion) := by
  obtain ⟨m, hm⟩ := min_schema_exists k
  refine ⟨?_, ?_, ?_, ⟨_, edit_eq k cur locked dry m hm⟩, ?_, ?_, ?_⟩
  · rw [edit_eq k cur locked dry m hm]
    cases locked
    · by_cases hs : isSupportedSchemaVal cur.val
      · simp only [isSupportedSchemaVal] at hs
        simp only [Bool.false_eq_true, ↓reduceIte, hs, Result.ok.injEq, core.result.Result.Ok.injEq]
        cases n with
        | mk raw =>
          simp only [knob.SupportedConfigSchema.mk.injEq]
          constructor
          · intro h; subst h
            refine ⟨by simp, hs, m, hm, ?_⟩
            simp only [Nat.max_def]; split_ifs <;> omega
          · rintro ⟨_, _, m', hm', hmax⟩
            have hmm : m' = m := by
              rw [hm] at hm'; simp only [Result.ok.injEq] at hm'; exact hm'.symm
            subst hmm
            apply UScalar.eq_of_val_eq
            simp only [Nat.max_def] at hmax
            split_ifs at hmax ⊢ <;> omega
      · simp only [isSupportedSchemaVal] at hs; simp [isSupportedSchemaVal, hs]
    · simp
  · rw [edit_eq k cur locked dry m hm]
    cases locked
    · by_cases hs : isSupportedSchemaVal cur.val
      · simp only [isSupportedSchemaVal] at hs; simp [hs]
      · simp only [isSupportedSchemaVal] at hs; simp [hs]
    · simp
  · rw [edit_eq k cur locked dry m hm]
    cases locked
    · by_cases hs : isSupportedSchemaVal cur.val
      · simp only [isSupportedSchemaVal] at hs; simp [isSupportedSchemaVal, hs]
      · simp only [isSupportedSchemaVal] at hs; simp [isSupportedSchemaVal, hs]
    · simp
  · rw [edit_eq _ _ _ _ types.SCHEMA_V2 (by simp [knob.knob_min_schema]), schema_v2_val]
    simp +decide
  · rw [edit_eq _ _ _ _ types.SCHEMA_V12 (by simp [knob.knob_min_schema]), schema_v12_val]
    simp +decide [schema_v12_eq]
  · rw [edit_eq _ _ _ _ m hm]; simp +decide

/-! ## Source trust helpers (`sig.rs`) -/

private def sigAlgAdmitted (p : types.Posture) : types.SigAlg → Prop
  | .SshEd25519 | .SkSshEd25519 => True
  | .ClassicalWeak => p = .Permissive
  | .ReservedPq | .Unknown | .Unsigned => False

private theorem admit_alg_eq (p : types.Posture) (alg : types.SigAlg) :
    sig.admit_sig_algorithm p alg = ok (match alg with
      | .SshEd25519 | .SkSshEd25519 => .Ok ()
      | .ReservedPq | .Unknown => .Err .SignerAlgUnsupported
      | .Unsigned => .Err .SignerNotAuthorized
      | .ClassicalWeak => match p with
        | .Hardened => .Err .SignerAlgUnsupported
        | .Permissive => .Ok ()) := by
  cases alg <;> cases p <;> rfl

/-- Complete constructor-indexed result table for `evaluate_source_trust`. -/
def expectedSourceTrust (inp : types.SourceTrustInput) :
    core.result.Result Unit types.CoreError :=
  if !inp.source_allowed then .Err .SourceNotAllowed
  else if (match inp.posture with | .Hardened => true | .Permissive => inp.require_signers) then
    if !inp.signer_configured then .Err .SourceSignersMissing
    else match inp.alg with
      | .ReservedPq | .Unknown => .Err .SignerAlgUnsupported
      | .Unsigned => .Err .SignerNotAuthorized
      | .ClassicalWeak => match inp.posture with
        | .Hardened => .Err .SignerAlgUnsupported
        | .Permissive =>
          if !inp.signer_in_allowlist then .Err .SignerNotAuthorized
          else if !inp.sig_verified then .Err .SignerNotAuthorized
          else if inp.is_tag && !inp.tag_target_matches then .Err .TagCommitBindingMismatch
          else .Ok ()
      | .SshEd25519 | .SkSshEd25519 =>
        if !inp.signer_in_allowlist then .Err .SignerNotAuthorized
        else if !inp.sig_verified then .Err .SignerNotAuthorized
        else if inp.is_tag && !inp.tag_target_matches then .Err .TagCommitBindingMismatch
        else .Ok ()
  else
    match inp.alg with
    | .ReservedPq | .Unknown => .Err .SignerAlgUnsupported
    | .Unsigned | .SshEd25519 | .SkSshEd25519 | .ClassicalWeak =>
      if inp.is_tag && !inp.tag_target_matches then .Err .TagCommitBindingMismatch
      else .Ok ()

private theorem source_trust_eq (inp : types.SourceTrustInput) :
    sig.evaluate_source_trust inp = ok (expectedSourceTrust inp) := by
  rcases inp with ⟨p, sa, rs, sc, sia, alg, sv, it, ttm⟩
  unfold expectedSourceTrust
  cases sa
  · simp [sig.evaluate_source_trust, sig.check_source_allowed, try_branch_err, from_residual_err]
  · cases p <;> cases rs
    · cases alg <;> cases it <;> cases ttm <;>
        simp [sig.evaluate_source_trust, sig.check_source_allowed, sig.signers_required,
          sig.check_optional_sig_alg, sig.admit_sig_algorithm, sig.check_unsigned_tag_target,
          try_branch_ok, try_branch_err, from_residual_err]
    · cases sc
      · simp [sig.evaluate_source_trust, sig.check_source_allowed, sig.signers_required,
          sig.check_signed_source, sig.check_signer_configured, try_branch_ok,
          try_branch_err, from_residual_err]
      · cases alg
        · cases sia
          · simp [sig.evaluate_source_trust, sig.check_source_allowed, sig.signers_required,
              sig.check_signed_source, sig.check_signer_configured, sig.admit_sig_algorithm,
              sig.check_signer_in_allowlist, try_branch_ok, try_branch_err, from_residual_err]
          · cases sv <;> cases it <;> cases ttm <;>
              simp [sig.evaluate_source_trust, sig.check_source_allowed, sig.signers_required,
                sig.check_signed_source, sig.check_signer_configured, sig.admit_sig_algorithm,
                sig.check_signer_in_allowlist, sig.check_signature_verified,
                sig.check_tag_commit_binding, try_branch_ok, try_branch_err, from_residual_err]
        · cases sia
          · simp [sig.evaluate_source_trust, sig.check_source_allowed, sig.signers_required,
              sig.check_signed_source, sig.check_signer_configured, sig.admit_sig_algorithm,
              sig.check_signer_in_allowlist, try_branch_ok, try_branch_err, from_residual_err]
          · cases sv <;> cases it <;> cases ttm <;>
              simp [sig.evaluate_source_trust, sig.check_source_allowed, sig.signers_required,
                sig.check_signed_source, sig.check_signer_configured, sig.admit_sig_algorithm,
                sig.check_signer_in_allowlist, sig.check_signature_verified,
                sig.check_tag_commit_binding, try_branch_ok, try_branch_err, from_residual_err]
        · simp [sig.evaluate_source_trust, sig.check_source_allowed, sig.signers_required,
            sig.check_signed_source, sig.check_signer_configured, sig.admit_sig_algorithm,
            try_branch_ok, try_branch_err, from_residual_err]
        · cases sia
          · simp [sig.evaluate_source_trust, sig.check_source_allowed, sig.signers_required,
              sig.check_signed_source, sig.check_signer_configured, sig.admit_sig_algorithm,
              sig.check_signer_in_allowlist, try_branch_ok, try_branch_err, from_residual_err]
          · cases sv <;> cases it <;> cases ttm <;>
              simp [sig.evaluate_source_trust, sig.check_source_allowed, sig.signers_required,
                sig.check_signed_source, sig.check_signer_configured, sig.admit_sig_algorithm,
                sig.check_signer_in_allowlist, sig.check_signature_verified,
                sig.check_tag_commit_binding, try_branch_ok, try_branch_err, from_residual_err]
        · simp [sig.evaluate_source_trust, sig.check_source_allowed, sig.signers_required,
            sig.check_signed_source, sig.check_signer_configured, sig.admit_sig_algorithm,
            try_branch_ok, try_branch_err, from_residual_err]
        · simp [sig.evaluate_source_trust, sig.check_source_allowed, sig.signers_required,
            sig.check_signed_source, sig.check_signer_configured, sig.admit_sig_algorithm,
            try_branch_ok, try_branch_err, from_residual_err]
    · cases sc
      · simp [sig.evaluate_source_trust, sig.check_source_allowed, sig.signers_required,
          sig.check_signed_source, sig.check_signer_configured, try_branch_ok,
          try_branch_err, from_residual_err]
      · cases alg
        · cases sia
          · simp [sig.evaluate_source_trust, sig.check_source_allowed, sig.signers_required,
              sig.check_signed_source, sig.check_signer_configured, sig.admit_sig_algorithm,
              sig.check_signer_in_allowlist, try_branch_ok, try_branch_err, from_residual_err]
          · cases sv <;> cases it <;> cases ttm <;>
              simp [sig.evaluate_source_trust, sig.check_source_allowed, sig.signers_required,
                sig.check_signed_source, sig.check_signer_configured, sig.admit_sig_algorithm,
                sig.check_signer_in_allowlist, sig.check_signature_verified,
                sig.check_tag_commit_binding, try_branch_ok, try_branch_err, from_residual_err]
        · cases sia
          · simp [sig.evaluate_source_trust, sig.check_source_allowed, sig.signers_required,
              sig.check_signed_source, sig.check_signer_configured, sig.admit_sig_algorithm,
              sig.check_signer_in_allowlist, try_branch_ok, try_branch_err, from_residual_err]
          · cases sv <;> cases it <;> cases ttm <;>
              simp [sig.evaluate_source_trust, sig.check_source_allowed, sig.signers_required,
                sig.check_signed_source, sig.check_signer_configured, sig.admit_sig_algorithm,
                sig.check_signer_in_allowlist, sig.check_signature_verified,
                sig.check_tag_commit_binding, try_branch_ok, try_branch_err, from_residual_err]
        · simp [sig.evaluate_source_trust, sig.check_source_allowed, sig.signers_required,
            sig.check_signed_source, sig.check_signer_configured, sig.admit_sig_algorithm,
            try_branch_ok, try_branch_err, from_residual_err]
        · simp [sig.evaluate_source_trust, sig.check_source_allowed, sig.signers_required,
            sig.check_signed_source, sig.check_signer_configured, sig.admit_sig_algorithm,
            try_branch_ok, try_branch_err, from_residual_err]
        · simp [sig.evaluate_source_trust, sig.check_source_allowed, sig.signers_required,
            sig.check_signed_source, sig.check_signer_configured, sig.admit_sig_algorithm,
            try_branch_ok, try_branch_err, from_residual_err]
        · simp [sig.evaluate_source_trust, sig.check_source_allowed, sig.signers_required,
            sig.check_signed_source, sig.check_signer_configured, sig.admit_sig_algorithm,
            try_branch_ok, try_branch_err, from_residual_err]
    · cases sc
      · simp [sig.evaluate_source_trust, sig.check_source_allowed, sig.signers_required,
          sig.check_signed_source, sig.check_signer_configured, try_branch_ok,
          try_branch_err, from_residual_err]
      · cases alg
        · cases sia
          · simp [sig.evaluate_source_trust, sig.check_source_allowed, sig.signers_required,
              sig.check_signed_source, sig.check_signer_configured, sig.admit_sig_algorithm,
              sig.check_signer_in_allowlist, try_branch_ok, try_branch_err, from_residual_err]
          · cases sv <;> cases it <;> cases ttm <;>
              simp [sig.evaluate_source_trust, sig.check_source_allowed, sig.signers_required,
                sig.check_signed_source, sig.check_signer_configured, sig.admit_sig_algorithm,
                sig.check_signer_in_allowlist, sig.check_signature_verified,
                sig.check_tag_commit_binding, try_branch_ok, try_branch_err, from_residual_err]
        · cases sia
          · simp [sig.evaluate_source_trust, sig.check_source_allowed, sig.signers_required,
              sig.check_signed_source, sig.check_signer_configured, sig.admit_sig_algorithm,
              sig.check_signer_in_allowlist, try_branch_ok, try_branch_err, from_residual_err]
          · cases sv <;> cases it <;> cases ttm <;>
              simp [sig.evaluate_source_trust, sig.check_source_allowed, sig.signers_required,
                sig.check_signed_source, sig.check_signer_configured, sig.admit_sig_algorithm,
                sig.check_signer_in_allowlist, sig.check_signature_verified,
                sig.check_tag_commit_binding, try_branch_ok, try_branch_err, from_residual_err]
        · simp [sig.evaluate_source_trust, sig.check_source_allowed, sig.signers_required,
            sig.check_signed_source, sig.check_signer_configured, sig.admit_sig_algorithm,
            try_branch_ok, try_branch_err, from_residual_err]
        · simp [sig.evaluate_source_trust, sig.check_source_allowed, sig.signers_required,
            sig.check_signed_source, sig.check_signer_configured, sig.admit_sig_algorithm,
            try_branch_ok, try_branch_err, from_residual_err]
        · simp [sig.evaluate_source_trust, sig.check_source_allowed, sig.signers_required,
            sig.check_signed_source, sig.check_signer_configured, sig.admit_sig_algorithm,
            try_branch_ok, try_branch_err, from_residual_err]
        · simp [sig.evaluate_source_trust, sig.check_source_allowed, sig.signers_required,
            sig.check_signed_source, sig.check_signer_configured, sig.admit_sig_algorithm,
            try_branch_ok, try_branch_err, from_residual_err]

/-! ## 17c. `tag_commit_binding_iff` -/

/-- Full-domain `Ok`/`Err` `iff` for `check_tag_commit_binding` across `Bool³`. -/
theorem tag_commit_binding_iff (it tv ttm : Bool) :
    (sig.check_tag_commit_binding it tv ttm = ok (core.result.Result.Ok ()) ↔
      it = false ∨ (tv = true ∧ ttm = true)) ∧
    (sig.check_tag_commit_binding it tv ttm =
        ok (core.result.Result.Err types.CoreError.SignerNotAuthorized) ↔
      it = true ∧ tv = false) ∧
    (sig.check_tag_commit_binding it tv ttm =
        ok (core.result.Result.Err types.CoreError.TagCommitBindingMismatch) ↔
      it = true ∧ tv = true ∧ ttm = false) ∧
    (∃ r, sig.check_tag_commit_binding it tv ttm = ok r) := by
  refine ⟨?_, ?_, ?_, ?_⟩ <;> cases it <;> cases tv <;> cases ttm <;>
    simp [sig.check_tag_commit_binding]

/-! ## 18. `source_admit_authorized` -/

/-- Full-domain `Ok` `iff` and totality for `evaluate_source_trust` across BOTH `Hardened` and
    `Permissive` postures over `SourceTrustInput`. -/
theorem source_admit_authorized (inp : types.SourceTrustInput) :
    (sig.evaluate_source_trust inp = ok (core.result.Result.Ok ()) ↔
      inp.source_allowed = true ∧
      (inp.is_tag = true → inp.tag_target_matches = true) ∧
      ((inp.posture = .Hardened ∨ inp.require_signers = true →
        inp.signer_configured = true ∧ sigAlgAdmitted inp.posture inp.alg ∧
          inp.signer_in_allowlist = true ∧ inp.sig_verified = true) ∧
       (inp.posture = .Permissive → inp.require_signers = false →
        inp.alg = .Unsigned ∨ sigAlgAdmitted inp.posture inp.alg))) ∧
    sig.evaluate_source_trust inp = ok (expectedSourceTrust inp) ∧
    (∃ r, sig.evaluate_source_trust inp = ok r) ∧
    sig.evaluate_source_trust
      { posture := .Hardened, source_allowed := true, require_signers := false,
        signer_configured := true, signer_in_allowlist := true, alg := .SshEd25519,
        sig_verified := true, is_tag := false, tag_target_matches := false } =
      ok (core.result.Result.Ok ()) ∧
    sig.evaluate_source_trust
      { posture := .Hardened, source_allowed := true, require_signers := false,
        signer_configured := true, signer_in_allowlist := true, alg := .Unknown,
        sig_verified := true, is_tag := false, tag_target_matches := false } =
      ok (core.result.Result.Err types.CoreError.SignerAlgUnsupported) := by
  refine ⟨?_, source_trust_eq inp, ⟨_, source_trust_eq inp⟩, ?_, ?_⟩
  · rcases inp with ⟨p, sa, rs, sc, sia, alg, sv, it, ttm⟩
    rw [source_trust_eq]
    unfold expectedSourceTrust
    cases sa
    · simp
    · cases p <;> cases rs
      · cases alg <;> cases it <;> cases ttm <;> simp [sigAlgAdmitted]
      · cases sc
        · simp
        · cases alg
          · cases sia <;> [simp; (cases sv <;> [simp; (cases it <;> cases ttm <;> simp [sigAlgAdmitted])])]
          · cases sia <;> [simp; (cases sv <;> [simp; (cases it <;> cases ttm <;> simp [sigAlgAdmitted])])]
          · simp [sigAlgAdmitted]
          · cases sia <;> [simp; (cases sv <;> [simp; (cases it <;> cases ttm <;> simp [sigAlgAdmitted])])]
          · simp [sigAlgAdmitted]
          · simp [sigAlgAdmitted]
      · cases sc
        · simp
        · cases alg
          · cases sia <;> [simp; (cases sv <;> [simp; (cases it <;> cases ttm <;> simp [sigAlgAdmitted])])]
          · cases sia <;> [simp; (cases sv <;> [simp; (cases it <;> cases ttm <;> simp [sigAlgAdmitted])])]
          · simp [sigAlgAdmitted]
          · simp [sigAlgAdmitted]
          · simp [sigAlgAdmitted]
          · simp [sigAlgAdmitted]
      · cases sc
        · simp
        · cases alg
          · cases sia <;> [simp; (cases sv <;> [simp; (cases it <;> cases ttm <;> simp [sigAlgAdmitted])])]
          · cases sia <;> [simp; (cases sv <;> [simp; (cases it <;> cases ttm <;> simp [sigAlgAdmitted])])]
          · simp [sigAlgAdmitted]
          · simp [sigAlgAdmitted]
          · simp [sigAlgAdmitted]
          · simp [sigAlgAdmitted]
  all_goals rw [source_trust_eq]; rfl

/-! ## 19. `tag_signature_binds_selected_commit` -/

/-- A tag whose target does not match the selected commit is never admitted, under every
    posture and regardless of signature validity (`B14`), and fails with
    `TagCommitBindingMismatch` whenever all prior checks pass. -/
theorem tag_signature_binds_selected_commit (inp : types.SourceTrustInput) :
    (inp.is_tag = true → inp.tag_target_matches = false →
      sig.evaluate_source_trust inp ≠ ok (core.result.Result.Ok ())) ∧
    (∃ r, sig.evaluate_source_trust inp = ok r) ∧
    sig.evaluate_source_trust
      { posture := .Hardened, source_allowed := true, require_signers := false,
        signer_configured := true, signer_in_allowlist := true, alg := .SshEd25519,
        sig_verified := true, is_tag := true, tag_target_matches := true } =
      ok (core.result.Result.Ok ()) ∧
    sig.evaluate_source_trust
      { posture := .Hardened, source_allowed := true, require_signers := false,
        signer_configured := true, signer_in_allowlist := true, alg := .SshEd25519,
        sig_verified := true, is_tag := true, tag_target_matches := false } =
      ok (core.result.Result.Err types.CoreError.TagCommitBindingMismatch) ∧
    sig.evaluate_source_trust
      { posture := .Permissive, source_allowed := true, require_signers := false,
        signer_configured := false, signer_in_allowlist := false, alg := .Unsigned,
        sig_verified := false, is_tag := true, tag_target_matches := false } =
      ok (core.result.Result.Err types.CoreError.TagCommitBindingMismatch) := by
  refine ⟨?_, ⟨_, source_trust_eq inp⟩, ?_, ?_, ?_⟩
  · intro hit htm hok
    have := ((source_admit_authorized inp).1.mp hok).2.1 hit
    rw [htm] at this
    exact Bool.false_ne_true this
  all_goals rw [source_trust_eq]; rfl

/-! ## 20. `signature_algorithm_no_fallback` -/

/-- Full-domain `Ok`/`Err` `iff` for `admit_sig_algorithm` across every `Posture × SigAlg`:
    `ReservedPq` and `Unknown` always fail `SignerAlgUnsupported`, `Unsigned` always fails
    `SignerNotAuthorized`, `ClassicalWeak` fails under `Hardened` and admits under `Permissive`,
    and Ed25519/SK-Ed25519 always admit. -/
theorem signature_algorithm_no_fallback (p : types.Posture) (alg : types.SigAlg)
    (inp : types.SourceTrustInput) :
    (sig.admit_sig_algorithm p alg = ok (core.result.Result.Ok ()) ↔
      sigAlgAdmitted p alg) ∧
    (sig.admit_sig_algorithm p alg =
        ok (core.result.Result.Err types.CoreError.SignerAlgUnsupported) ↔
      alg = .ReservedPq ∨ alg = .Unknown ∨ (alg = .ClassicalWeak ∧ p = .Hardened)) ∧
    (sig.admit_sig_algorithm p alg =
        ok (core.result.Result.Err types.CoreError.SignerNotAuthorized) ↔
      alg = .Unsigned) ∧
    (∃ r, sig.admit_sig_algorithm p alg = ok r) ∧
    ((inp.alg = .ReservedPq ∨ inp.alg = .Unknown) →
      sig.evaluate_source_trust inp ≠ ok (core.result.Result.Ok ())) ∧
    sig.admit_sig_algorithm p .SshEd25519 = ok (core.result.Result.Ok ()) ∧
    sig.admit_sig_algorithm p .SkSshEd25519 = ok (core.result.Result.Ok ()) ∧
    sig.admit_sig_algorithm .Permissive .ClassicalWeak = ok (core.result.Result.Ok ()) ∧
    sig.admit_sig_algorithm .Hardened .ClassicalWeak =
      ok (core.result.Result.Err types.CoreError.SignerAlgUnsupported) ∧
    sig.admit_sig_algorithm p .Unsigned =
      ok (core.result.Result.Err types.CoreError.SignerNotAuthorized) := by
  refine ⟨?_, ?_, ?_, ⟨_, admit_alg_eq p alg⟩, ?_, ?_, ?_, rfl, rfl, ?_⟩
  · cases p <;> cases alg <;> simp [admit_alg_eq, sigAlgAdmitted]
  · cases p <;> cases alg <;> simp [admit_alg_eq]
  · cases p <;> cases alg <;> simp [admit_alg_eq]
  · intro halg hok
    have h := ((source_admit_authorized inp).1.mp hok).2.2
    rcases halg with h1 | h1 <;> rw [h1] at h <;>
      cases hp : inp.posture <;> cases hrs : inp.require_signers <;>
      simp [hp, hrs, sigAlgAdmitted] at h
  all_goals cases p <;> rfl

/-! ## Closure helpers (`resolve.rs`) -/

private theorem budget_eq (n e : Std.U32) :
    resolve.check_closure_budget n e =
      ok (if n.val ≤ types.MAX_CLOSURE_NODES.val ∧ e.val ≤ types.MAX_CLOSURE_EDGES.val
        then core.result.Result.Ok ()
        else core.result.Result.Err types.CoreError.ClosureBudgetExceeded) := by
  unfold resolve.check_closure_budget
  simp only [gt_iff_lt, UScalar.lt_equiv]
  split_ifs <;> first | rfl | omega

private theorem same_repo_eq (rs rc ms mc : Std.U64) :
    resolve.admit_same_repo_edge rs rc ms mc =
      ok (if rs = ms ∧ rc = mc
        then core.result.Result.Ok ()
        else core.result.Result.Err types.CoreError.SameRepoCommitMismatch) := by
  unfold resolve.admit_same_repo_edge
  by_cases h1 : rs = ms <;> by_cases h2 : rc = mc <;> simp [h1, h2]

private theorem member_pin_eq (same : Bool) (rs rc ms mc : Std.U64) (n e : Std.U32) :
    resolve.admit_member_pin same rs rc ms mc n e =
      ok (if n.val ≤ types.MAX_CLOSURE_NODES.val ∧ e.val ≤ types.MAX_CLOSURE_EDGES.val
        then (if same = true ∧ ¬ (rs = ms ∧ rc = mc)
          then core.result.Result.Err types.CoreError.SameRepoCommitMismatch
          else core.result.Result.Ok ())
        else core.result.Result.Err types.CoreError.ClosureBudgetExceeded) := by
  unfold resolve.admit_member_pin
  rw [budget_eq]
  by_cases hb : n.val ≤ types.MAX_CLOSURE_NODES.val ∧ e.val ≤ types.MAX_CLOSURE_EDGES.val
  · simp only [hb, and_self, ↓reduceIte, bind_ok, try_branch_ok]
    cases same
    · simp
    · rw [same_repo_eq]
      by_cases hp : rs = ms ∧ rc = mc <;> simp [hp]
  · simp only [hb, ↓reduceIte, bind_ok, try_branch_err, from_residual_err]

/-! ## 20b. `same_repo_edge_iff` and `closure_budget_iff` -/

/-- Full-domain `Ok`/`Err` `iff` for `admit_same_repo_edge`. -/
theorem same_repo_edge_iff (rs rc ms mc : Std.U64) :
    (resolve.admit_same_repo_edge rs rc ms mc = ok (core.result.Result.Ok ()) ↔
      rs = ms ∧ rc = mc) ∧
    (resolve.admit_same_repo_edge rs rc ms mc =
        ok (core.result.Result.Err types.CoreError.SameRepoCommitMismatch) ↔
      ¬ (rs = ms ∧ rc = mc)) ∧
    (∃ r, resolve.admit_same_repo_edge rs rc ms mc = ok r) ∧
    resolve.admit_same_repo_edge 7#u64 9#u64 7#u64 9#u64 = ok (core.result.Result.Ok ()) ∧
    resolve.admit_same_repo_edge 7#u64 9#u64 7#u64 8#u64 =
      ok (core.result.Result.Err types.CoreError.SameRepoCommitMismatch) := by
  refine ⟨?_, ?_, ⟨_, same_repo_eq rs rc ms mc⟩, ?_, ?_⟩
  · rw [same_repo_eq]; by_cases h : rs = ms ∧ rc = mc <;> simp [h]
  · rw [same_repo_eq]; by_cases h : rs = ms ∧ rc = mc <;> simp [h]
  · rw [same_repo_eq]; simp
  · rw [same_repo_eq]; simp +decide

/-- Full-domain `Ok`/`Err` `iff` for `check_closure_budget`. -/
theorem closure_budget_iff (n e : Std.U32) :
    (resolve.check_closure_budget n e = ok (core.result.Result.Ok ()) ↔
      n.val ≤ types.MAX_CLOSURE_NODES.val ∧ e.val ≤ types.MAX_CLOSURE_EDGES.val) ∧
    (resolve.check_closure_budget n e =
        ok (core.result.Result.Err types.CoreError.ClosureBudgetExceeded) ↔
      ¬ (n.val ≤ types.MAX_CLOSURE_NODES.val ∧ e.val ≤ types.MAX_CLOSURE_EDGES.val)) ∧
    (∃ r, resolve.check_closure_budget n e = ok r) ∧
    types.MAX_CLOSURE_NODES.val = 256 ∧
    types.MAX_CLOSURE_EDGES.val = 1024 ∧
    resolve.check_closure_budget 256#u32 1024#u32 = ok (core.result.Result.Ok ()) ∧
    resolve.check_closure_budget 257#u32 0#u32 =
      ok (core.result.Result.Err types.CoreError.ClosureBudgetExceeded) ∧
    resolve.check_closure_budget 0#u32 1025#u32 =
      ok (core.result.Result.Err types.CoreError.ClosureBudgetExceeded) := by
  refine ⟨?_, ?_, ⟨_, budget_eq n e⟩, max_nodes_val, max_edges_val, ?_, ?_, ?_⟩
  · rw [budget_eq]
    by_cases h : n.val ≤ types.MAX_CLOSURE_NODES.val ∧ e.val ≤ types.MAX_CLOSURE_EDGES.val <;>
      simp [h]
  · rw [budget_eq]
    by_cases h : n.val ≤ types.MAX_CLOSURE_NODES.val ∧ e.val ≤ types.MAX_CLOSURE_EDGES.val <;>
      simp [h]
  all_goals rw [budget_eq, max_nodes_val, max_edges_val]; simp +decide

/-! ## 21. `resolve_same_repo_pin` -/

/-- Full-domain `Ok`/`Err` `iff` for `admit_member_pin` across both `same = true` and
    `same = false`. -/
theorem resolve_same_repo_pin (same : Bool) (rs rc ms mc : Std.U64) (n e : Std.U32) :
    (resolve.admit_member_pin same rs rc ms mc n e = ok (core.result.Result.Ok ()) ↔
      n.val ≤ types.MAX_CLOSURE_NODES.val ∧ e.val ≤ types.MAX_CLOSURE_EDGES.val ∧
        (same = true → rs = ms ∧ rc = mc)) ∧
    (resolve.admit_member_pin same rs rc ms mc n e =
        ok (core.result.Result.Err types.CoreError.ClosureBudgetExceeded) ↔
      ¬ (n.val ≤ types.MAX_CLOSURE_NODES.val ∧ e.val ≤ types.MAX_CLOSURE_EDGES.val)) ∧
    (resolve.admit_member_pin same rs rc ms mc n e =
        ok (core.result.Result.Err types.CoreError.SameRepoCommitMismatch) ↔
      n.val ≤ types.MAX_CLOSURE_NODES.val ∧ e.val ≤ types.MAX_CLOSURE_EDGES.val ∧
        same = true ∧ ¬ (rs = ms ∧ rc = mc)) ∧
    (∃ r, resolve.admit_member_pin same rs rc ms mc n e = ok r) ∧
    resolve.admit_member_pin true 7#u64 9#u64 7#u64 9#u64 256#u32 1024#u32 =
      ok (core.result.Result.Ok ()) ∧
    resolve.admit_member_pin true 7#u64 9#u64 7#u64 8#u64 1#u32 1#u32 =
      ok (core.result.Result.Err types.CoreError.SameRepoCommitMismatch) ∧
    resolve.admit_member_pin false 7#u64 9#u64 1#u64 2#u64 256#u32 1024#u32 =
      ok (core.result.Result.Ok ()) ∧
    resolve.admit_member_pin false 7#u64 9#u64 7#u64 9#u64 257#u32 1#u32 =
      ok (core.result.Result.Err types.CoreError.ClosureBudgetExceeded) := by
  refine ⟨?_, ?_, ?_, ⟨_, member_pin_eq same rs rc ms mc n e⟩, ?_, ?_, ?_, ?_⟩
  · rw [member_pin_eq]
    by_cases hb : n.val ≤ types.MAX_CLOSURE_NODES.val ∧ e.val ≤ types.MAX_CLOSURE_EDGES.val
    · cases same <;> by_cases hp : rs = ms ∧ rc = mc <;> simp [hb, hp]
    · simp only [hb, ↓reduceIte, Result.ok.injEq, reduceCtorEq, false_iff]
      rintro ⟨h1, h2, _⟩
      exact hb ⟨h1, h2⟩
  · rw [member_pin_eq]
    by_cases hb : n.val ≤ types.MAX_CLOSURE_NODES.val ∧ e.val ≤ types.MAX_CLOSURE_EDGES.val
    · cases same <;> by_cases hp : rs = ms ∧ rc = mc <;> simp [hb, hp]
    · simp [hb]
  · rw [member_pin_eq]
    by_cases hb : n.val ≤ types.MAX_CLOSURE_NODES.val ∧ e.val ≤ types.MAX_CLOSURE_EDGES.val
    · cases same <;> by_cases hp : rs = ms ∧ rc = mc <;> simp [hb, hp]
    · simp only [hb, ↓reduceIte, Result.ok.injEq, core.result.Result.Err.injEq, reduceCtorEq, false_iff]
      rintro ⟨h1, h2, _⟩
      exact hb ⟨h1, h2⟩
  all_goals rw [member_pin_eq, max_nodes_val, max_edges_val]; simp +decide

/-! ## 22. `resolve_cycle_and_weights_refused` -/

/-- A topological emission that did not emit every node fails `ClosureCycleDetected`, and a
    non-root member declaring weights fails `NonRootWeightsForbidden`. Controls: a complete
    emission, root weights and a weightless non-root member are accepted. -/
theorem resolve_cycle_and_weights_refused (emitted total : Std.U32) (root : Bool) :
    (emitted ≠ total → resolve.check_cycle_detected emitted total =
      ok (core.result.Result.Err types.CoreError.ClosureCycleDetected)) ∧
    resolve.check_non_root_weights false true =
      ok (core.result.Result.Err types.CoreError.NonRootWeightsForbidden) ∧
    resolve.check_cycle_detected total total = ok (core.result.Result.Ok ()) ∧
    resolve.check_non_root_weights true true = ok (core.result.Result.Ok ()) ∧
    resolve.check_non_root_weights root false = ok (core.result.Result.Ok ()) := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · intro hne
    simp [resolve.check_cycle_detected, hne]
  · simp [resolve.check_non_root_weights]
  · simp [resolve.check_cycle_detected]
  · simp [resolve.check_non_root_weights]
  · simp [resolve.check_non_root_weights]

/-! ## Ordering helpers (`order.rs`) -/

private theorem cmp_u32_eq (a b : Std.U32) :
    order.cmp_u32 a b =
      ok (if a.val < b.val then types.OrderCmp.Less
        else if b.val < a.val then types.OrderCmp.Greater else types.OrderCmp.Equal) := by
  unfold order.cmp_u32 order.order_from_flags
  simp only [gt_iff_lt, UScalar.lt_equiv, decide_eq_true_eq]
  split_ifs <;> rfl

private theorem cmp_i64_eq (a b : Std.I64) :
    order.cmp_i64 a b =
      ok (if a.val < b.val then types.OrderCmp.Less
        else if b.val < a.val then types.OrderCmp.Greater else types.OrderCmp.Equal) := by
  unfold order.cmp_i64 order.order_from_flags
  simp only [gt_iff_lt, IScalar.lt_equiv, decide_eq_true_eq]
  split_ifs <;> rfl

/-! ## 23. `emitted_order_weight_correct` -/

/-- Independent direction specification (`HW-CORE-006`): for weights `wa < wb` the four
    `(WinnerRule, PlacementRule)` combinations are pinned explicitly. The winner is the heavier
    member under `HigherWeight` and the lighter one under `LowerWeight`; `WinnerLast` emits the
    winner after the loser and `WinnerFirst` before it. So `(HigherWeight, WinnerLast)` and
    `(LowerWeight, WinnerFirst)` emit ascending, the other two descending, in both argument
    orders and for every topological index; `emitted_ascending` equals the same table. -/
theorem emitted_order_weight_correct (wa wb : Std.I64) (ta tb : Std.U32) (hlt : wa.val < wb.val) :
    order.emitted_ascending .HigherWeight .WinnerLast = ok true ∧
    order.emitted_ascending .HigherWeight .WinnerFirst = ok false ∧
    order.emitted_ascending .LowerWeight .WinnerLast = ok false ∧
    order.emitted_ascending .LowerWeight .WinnerFirst = ok true ∧
    order.compare_emitted_members wa ta wb tb .HigherWeight .WinnerLast = ok .Less ∧
    order.compare_emitted_members wb tb wa ta .HigherWeight .WinnerLast = ok .Greater ∧
    order.compare_emitted_members wa ta wb tb .HigherWeight .WinnerFirst = ok .Greater ∧
    order.compare_emitted_members wb tb wa ta .HigherWeight .WinnerFirst = ok .Less ∧
    order.compare_emitted_members wa ta wb tb .LowerWeight .WinnerLast = ok .Greater ∧
    order.compare_emitted_members wb tb wa ta .LowerWeight .WinnerLast = ok .Less ∧
    order.compare_emitted_members wa ta wb tb .LowerWeight .WinnerFirst = ok .Less ∧
    order.compare_emitted_members wb tb wa ta .LowerWeight .WinnerFirst = ok .Greater := by
  have hne : wa ≠ wb := fun h => by subst h; omega
  have hne' : wb ≠ wa := fun h => hne h.symm
  have hgt : ¬ wb.val < wa.val := by omega
  simp [order.compare_emitted_members, order.emitted_ascending, hne, hne', cmp_i64_eq, hlt, hgt]

/-! ## 24. `emitted_order_equal_weight_topo_stable` -/

/-- When the weights are equal, `compare_emitted_members` orders strictly by the topological
    index (`HW-CORE-006`), independently of the winner and placement rules. -/
theorem emitted_order_equal_weight_topo_stable (wa wb : Std.I64) (ta tb : Std.U32)
    (w : types.WinnerRule) (p : types.PlacementRule) :
    (wa = wb → order.compare_emitted_members wa ta wb tb w p =
      ok (if ta.val < tb.val then types.OrderCmp.Less
        else if tb.val < ta.val then types.OrderCmp.Greater else types.OrderCmp.Equal)) ∧
    order.compare_emitted_members 4#i64 2#u32 4#i64 3#u32 .LowerWeight .WinnerFirst =
      ok types.OrderCmp.Less ∧
    order.compare_emitted_members 4#i64 3#u32 4#i64 2#u32 .HigherWeight .WinnerLast =
      ok types.OrderCmp.Greater ∧
    order.compare_emitted_members 4#i64 3#u32 4#i64 3#u32 .HigherWeight .WinnerFirst =
      ok types.OrderCmp.Equal := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro heq
    unfold order.compare_emitted_members
    simp only [heq, ↓reduceIte, cmp_u32_eq]
  · simp +decide [order.compare_emitted_members, cmp_u32_eq]
  · simp +decide [order.compare_emitted_members, cmp_u32_eq]
  · simp +decide [order.compare_emitted_members, cmp_u32_eq]

/-! ## 25. `ccj_bounds_sound` -/

private theorem ccj_eq (v : Std.I64) :
    order.check_ccj_int_bounds v =
      ok (if types.MIN_CCJ_SAFE_INT.val ≤ v.val ∧ v.val ≤ types.MAX_CCJ_SAFE_INT.val
        then core.result.Result.Ok ()
        else core.result.Result.Err types.CoreError.CcjNumberOutOfBounds) := by
  have hlo : ((-9007199254740991)#i64 : Std.I64).val = -9007199254740991 := by decide
  have hhi : (9007199254740991#i64 : Std.I64).val = 9007199254740991 := by decide
  unfold order.check_ccj_int_bounds
  simp only [IScalar.le_equiv, hlo, hhi, min_ccj_val, max_ccj_val]
  split_ifs <;> first | rfl | omega

/-- `check_ccj_int_bounds v` succeeds iff `MIN_CCJ_SAFE_INT ≤ v ≤ MAX_CCJ_SAFE_INT`; every
    other value fails exactly `CcjNumberOutOfBounds`. Witnesses pin both boundaries. -/
theorem ccj_bounds_sound (v : Std.I64) :
    (order.check_ccj_int_bounds v = ok (core.result.Result.Ok ()) ↔
      types.MIN_CCJ_SAFE_INT.val ≤ v.val ∧ v.val ≤ types.MAX_CCJ_SAFE_INT.val) ∧
    (order.check_ccj_int_bounds v = ok (core.result.Result.Ok ()) ∨
      order.check_ccj_int_bounds v =
        ok (core.result.Result.Err types.CoreError.CcjNumberOutOfBounds)) ∧
    types.MIN_CCJ_SAFE_INT.val = -9007199254740991 ∧
    types.MAX_CCJ_SAFE_INT.val = 9007199254740991 ∧
    order.check_ccj_int_bounds 9007199254740991#i64 = ok (core.result.Result.Ok ()) ∧
    order.check_ccj_int_bounds (-9007199254740991)#i64 = ok (core.result.Result.Ok ()) ∧
    order.check_ccj_int_bounds 9007199254740992#i64 =
      ok (core.result.Result.Err types.CoreError.CcjNumberOutOfBounds) ∧
    order.check_ccj_int_bounds (-9007199254740992)#i64 =
      ok (core.result.Result.Err types.CoreError.CcjNumberOutOfBounds) := by
  refine ⟨?_, ?_, min_ccj_val, max_ccj_val, ?_, ?_, ?_, ?_⟩
  · rw [ccj_eq]
    split <;> rename_i hc <;> simpa using hc
  · rw [ccj_eq]
    split
    · exact Or.inl rfl
    · exact Or.inr rfl
  all_goals rw [ccj_eq, min_ccj_val, max_ccj_val]; simp +decide

/-! ## Path confinement helpers (`ident.rs`) -/

private theorem u32_one_val : (1#u32 : Std.U32).val = 1 := by decide

private theorem uadd_exists {ty} (x y : UScalar ty) (hb : x.val + y.val < 2 ^ ty.numBits) :
    ∃ z, x + y = ok z ∧ z.val = x.val + y.val := by
  have he := UScalar.add_equiv x y
  split at he
  · rename_i z hz
    exact ⟨z, Result.match.isOk.mp hz, he.2.1⟩
  · simp [UScalar.inBounds] at he
    omega
  · exact he.elim

private theorem usub_exists {ty} (x y : UScalar ty) (hb : y.val ≤ x.val) :
    ∃ z, x - y = ok z ∧ z.val = x.val - y.val := by
  have he := UScalar.sub_equiv x y
  split at he
  · rename_i z hz
    exact ⟨z, Result.match.isOk.mp hz, by omega⟩
  · omega
  · exact he.elim

private theorem step_parent_cases (d : Std.U32) :
    (d.val = 0 ∧
      ident.step_parent d = ok (core.result.Result.Err types.CoreError.PathEscapeRefused)) ∨
    (d.val ≠ 0 ∧ ∃ z : Std.U32, z.val + 1 = d.val ∧
      ident.step_parent d = ok (core.result.Result.Ok z)) := by
  unfold ident.step_parent
  by_cases h0 : d = 0#u32
  · left
    subst h0
    exact ⟨by decide, by simp⟩
  · right
    have hv : d.val ≠ 0 := fun hh => h0 (UScalar.eq_of_val_eq (by rw [hh]; decide))
    obtain ⟨z, hz, hzv⟩ := usub_exists d 1#u32 (by rw [u32_one_val]; omega)
    rw [u32_one_val] at hzv
    exact ⟨hv, z, by omega, by simp only [h0, ↓reduceIte, hz, bind_ok]⟩

private theorem step_child_cases (d : Std.U32) :
    (64 ≤ d.val ∧
      ident.step_child d = ok (core.result.Result.Err types.CoreError.PathDepthExceeded)) ∨
    (d.val < 64 ∧ ∃ z : Std.U32, z.val = d.val + 1 ∧
      ident.step_child d = ok (core.result.Result.Ok z)) := by
  unfold ident.step_child
  by_cases h : d >= types.MAX_PATH_DEPTH
  · left
    have hv : 64 ≤ d.val := by
      simp only [ge_iff_le, UScalar.le_equiv, max_path_depth_val] at h; exact h
    exact ⟨hv, by simp only [h, ↓reduceIte]⟩
  · right
    have hv : d.val < 64 := by
      simp only [ge_iff_le, UScalar.le_equiv, max_path_depth_val, not_le] at h; exact h
    obtain ⟨z, hz, hzv⟩ := uadd_exists d 1#u32 (by
      rw [u32_one_val]; simp only [UScalarTy.numBits]; omega)
    rw [u32_one_val] at hzv
    exact ⟨hv, z, hzv, by simp only [h, ↓reduceIte, hz, bind_ok]⟩

private theorem path_eq (d : Std.U32) (step : types.PathStepKind) :
    ident.path_confinement_step d step =
      if d.val ≤ 64 then
        match step with
        | .Absolute => ok (core.result.Result.Err types.CoreError.PathEscapeRefused)
        | .ForbiddenByte => ok (core.result.Result.Err types.CoreError.PathInvalidComponent)
        | .DotDot => ident.step_parent d
        | .Dot => ok (core.result.Result.Ok d)
        | .Normal => ident.step_child d
      else ok (core.result.Result.Err types.CoreError.PathDepthExceeded) := by
  unfold ident.path_confinement_step ident.check_depth_bound
  simp only [gt_iff_lt, UScalar.lt_equiv, max_path_depth_val]
  by_cases hd : d.val ≤ 64
  · have hd' : ¬ 64 < d.val := by omega
    simp only [hd, hd', ↓reduceIte, bind_ok, try_branch_ok]
    cases step <;> rfl
  · have hd' : 64 < d.val := by omega
    simp only [hd, hd', ↓reduceIte, bind_ok, try_branch_err, from_residual_err]

/-! ## 26. `path_confinement_step_safe` -/

/-- Full-domain `Ok`/`Err` `iff` for `path_confinement_step` over typed `PathStepKind` (pinning
    exact depth transitions `d+1`, `d`, `d-1`, `d' ≤ 64`, and constructor-indexed error
    equivalences for `PathDepthExceeded`, `PathEscapeRefused`, `PathInvalidComponent`) and full
    `iff` for `prefix_match_boundary`. -/
theorem path_confinement_step_safe (d d' : Std.U32) (step : types.PathStepKind)
    (idl pl : Std.U32) (eqb nextSlash : Bool) :
    (ident.path_confinement_step d step = ok (core.result.Result.Ok d') ↔
      d.val ≤ 64 ∧ d'.val ≤ 64 ∧
        ((step = .Normal ∧ d.val < 64 ∧ d'.val = d.val + 1) ∨
         (step = .Dot ∧ d' = d) ∨
         (step = .DotDot ∧ 0 < d.val ∧ d'.val + 1 = d.val))) ∧
    (ident.path_confinement_step d step =
        ok (core.result.Result.Err types.CoreError.PathDepthExceeded) ↔
      d.val > 64 ∨ (d.val = 64 ∧ step = .Normal)) ∧
    (ident.path_confinement_step d step =
        ok (core.result.Result.Err types.CoreError.PathEscapeRefused) ↔
      d.val ≤ 64 ∧ (step = .Absolute ∨ (step = .DotDot ∧ d.val = 0))) ∧
    (ident.path_confinement_step d step =
        ok (core.result.Result.Err types.CoreError.PathInvalidComponent) ↔
      d.val ≤ 64 ∧ step = .ForbiddenByte) ∧
    (∃ r, ident.path_confinement_step d step = ok r) ∧
    (ident.prefix_match_boundary idl pl eqb nextSlash = ok true ↔
      eqb = true ∧ (idl = pl ∨ (pl.val < idl.val ∧ nextSlash = true))) ∧
    ident.path_confinement_step 0#u32 .Normal = ok (core.result.Result.Ok 1#u32) ∧
    ident.path_confinement_step 64#u32 .Normal =
      ok (core.result.Result.Err types.CoreError.PathDepthExceeded) ∧
    ident.prefix_match_boundary 5#u32 5#u32 true false = ok true ∧
    ident.prefix_match_boundary 9#u32 5#u32 true true = ok true ∧
    ident.prefix_match_boundary 9#u32 5#u32 true false = ok false := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · rw [path_eq]
    by_cases hd : d.val ≤ 64
    · simp only [hd, ↓reduceIte, true_and]
      cases step
      · -- Normal
        rcases step_child_cases d with ⟨hge, hc⟩ | ⟨hlt, z, hz, hc⟩
        · rw [hc]
          simp only [Result.ok.injEq, reduceCtorEq, false_iff]
          rintro ⟨_, ⟨_, hlt, _⟩ | ⟨h, _⟩ | ⟨h, _⟩⟩
          · omega
          · cases h
          · cases h
        · rw [hc]; simp only [Result.ok.injEq, core.result.Result.Ok.injEq]
          constructor
          · intro h; subst h; exact ⟨by omega, Or.inl ⟨trivial, hlt, hz⟩⟩
          · rintro ⟨_, ⟨_, _, hzv⟩ | ⟨h, _⟩ | ⟨h, _⟩⟩
            · exact UScalar.eq_of_val_eq (by omega)
            · cases h
            · cases h
      · -- Dot
        simp only [Result.ok.injEq, core.result.Result.Ok.injEq]
        constructor
        · intro h; subst h; exact ⟨hd, Or.inr (Or.inl ⟨trivial, rfl⟩)⟩
        · rintro ⟨_, ⟨h, _⟩ | ⟨_, heq⟩ | ⟨h, _⟩⟩
          · cases h
          · exact heq.symm
          · cases h
      · -- DotDot
        rcases step_parent_cases d with ⟨h0, hp⟩ | ⟨hne, z, hz, hp⟩
        · rw [hp]
          simp only [Result.ok.injEq, reduceCtorEq, false_iff]
          rintro ⟨_, ⟨h, _⟩ | ⟨h, _⟩ | ⟨_, hpos, _⟩⟩
          · cases h
          · cases h
          · omega
        · rw [hp]; simp only [Result.ok.injEq, core.result.Result.Ok.injEq]
          constructor
          · intro h; subst h; exact ⟨by omega, Or.inr (Or.inr ⟨trivial, by omega, hz⟩)⟩
          · rintro ⟨_, ⟨h, _⟩ | ⟨h, _⟩ | ⟨_, _, hzv⟩⟩
            · cases h
            · cases h
            · exact UScalar.eq_of_val_eq (by omega)
      · simp
      · simp
    · simp only [hd, ↓reduceIte, Result.ok.injEq, reduceCtorEq, false_and, iff_self]
  · rw [path_eq]
    by_cases hd : d.val ≤ 64
    · simp only [hd, ↓reduceIte]
      cases step
      · rcases step_child_cases d with ⟨hge, hc⟩ | ⟨hlt, _, _, hc⟩
        · rw [hc]; simp only [true_iff]; right; exact ⟨by omega, trivial⟩
        · rw [hc]; simp only [Result.ok.injEq, reduceCtorEq, false_iff]; omega
      · simp only [Result.ok.injEq, reduceCtorEq, false_iff]
        rintro (hgt | ⟨_, h⟩)
        · omega
        · exact h
      · rcases step_parent_cases d with ⟨_, hp⟩ | ⟨_, _, _, hp⟩
        · rw [hp]; simp only [Result.ok.injEq, core.result.Result.Err.injEq, reduceCtorEq, false_iff]
          rintro (hgt | ⟨_, h⟩)
          · omega
          · exact h
        · rw [hp]; simp only [Result.ok.injEq, reduceCtorEq, false_iff]
          rintro (hgt | ⟨_, h⟩)
          · omega
          · exact h
      · simp only [Result.ok.injEq, core.result.Result.Err.injEq, reduceCtorEq, false_iff]
        rintro (hgt | ⟨_, h⟩)
        · omega
        · exact h
      · simp only [Result.ok.injEq, core.result.Result.Err.injEq, reduceCtorEq, false_iff]
        rintro (hgt | ⟨_, h⟩)
        · omega
        · exact h
    · simp only [hd, ↓reduceIte, true_iff]; left; omega
  · rw [path_eq]
    by_cases hd : d.val ≤ 64
    · simp only [hd, ↓reduceIte, true_and]
      cases step
      · rcases step_child_cases d with ⟨_, hc⟩ | ⟨_, _, _, hc⟩
        · rw [hc]; simp only [Result.ok.injEq, core.result.Result.Err.injEq, reduceCtorEq, false_iff]
          rintro (h | ⟨h, _⟩) <;> exact h
        · rw [hc]; simp only [Result.ok.injEq, reduceCtorEq, false_iff]
          rintro (h | ⟨h, _⟩) <;> exact h
      · simp only [Result.ok.injEq, reduceCtorEq, false_iff]
        rintro (h | ⟨h, _⟩) <;> exact h
      · rcases step_parent_cases d with ⟨h0, hp⟩ | ⟨hne, _, _, hp⟩
        · rw [hp]; simp only [true_iff]; right; exact ⟨trivial, by simp [h0]⟩
        · rw [hp]; simp only [Result.ok.injEq, reduceCtorEq, false_iff]
          rintro (h | ⟨_, h0⟩)
          · exact h
          · exact hne h0
      · simp
      · simp
    · simp only [hd, ↓reduceIte, Result.ok.injEq, core.result.Result.Err.injEq, reduceCtorEq, false_and, iff_self]
  · rw [path_eq]
    by_cases hd : d.val ≤ 64
    · simp only [hd, ↓reduceIte, true_and]
      cases step
      · rcases step_child_cases d with ⟨_, hc⟩ | ⟨_, _, _, hc⟩
        · rw [hc]; simp
        · rw [hc]; simp
      · simp
      · rcases step_parent_cases d with ⟨_, hp⟩ | ⟨_, _, _, hp⟩
        · rw [hp]; simp
        · rw [hp]; simp
      · simp
      · simp
    · simp only [hd, ↓reduceIte, Result.ok.injEq, core.result.Result.Err.injEq, reduceCtorEq, false_and, iff_self]
  · rw [path_eq]
    by_cases hd : d.val ≤ 64
    · simp only [hd, ↓reduceIte]
      cases step
      · rcases step_child_cases d with ⟨_, hc⟩ | ⟨_, _, _, hc⟩ <;> exact ⟨_, hc⟩
      · exact ⟨_, rfl⟩
      · rcases step_parent_cases d with ⟨_, hc⟩ | ⟨_, _, _, hc⟩ <;> exact ⟨_, hc⟩
      · exact ⟨_, rfl⟩
      · exact ⟨_, rfl⟩
    · simp [hd]
  · unfold ident.prefix_match_boundary
    cases eqb <;> cases nextSlash <;> by_cases heq : idl = pl <;> by_cases hlt : pl.val < idl.val
    all_goals simp [heq, gt_iff_lt, UScalar.lt_equiv, hlt]
  · rw [path_eq]
    have h0 : (0#u32 : Std.U32).val ≤ 64 := by decide
    simp only [h0, ↓reduceIte]
    rcases step_child_cases 0#u32 with ⟨hge, _⟩ | ⟨_, z, hz, hc⟩
    · exact absurd hge (by decide)
    · rw [hc]; have : z = 1#u32 := UScalar.eq_of_val_eq (by rw [hz]; decide); rw [this]
  · rw [path_eq]
    have h64 : (64#u32 : Std.U32).val ≤ 64 := by decide
    simp only [h64, ↓reduceIte]
    rcases step_child_cases 64#u32 with ⟨_, hc⟩ | ⟨hlt, _⟩
    · exact hc
    · exact absurd hlt (by decide)
  · simp [ident.prefix_match_boundary]
  · simp +decide [ident.prefix_match_boundary]
  · simp +decide [ident.prefix_match_boundary]

/-! ## 27. `skill_guards_and_inert_sound` -/

/-- Full-domain `Ok`/`Err` `iff` for `check_skill_inert` and `decide_skill_file_admission` over
    `FileDecision`. -/
theorem skill_guards_and_inert_sound (cmd bd hx req pi pe ci ce : Bool) :
    (skills.check_skill_inert cmd bd = ok (core.result.Result.Ok ()) ↔
      cmd = false ∧ bd = false) ∧
    (skills.check_skill_inert cmd bd =
        ok (core.result.Result.Err types.CoreError.UnsupportedExecutableSkill) ↔
      cmd = true ∨ bd = true) ∧
    (skills.decide_skill_file_admission hx req pi pe ci ce =
        ok (core.result.Result.Err types.CoreError.HardExcludedSkillPath) ↔
      hx = true ∧ req = true) ∧
    (skills.decide_skill_file_admission hx req pi pe ci ce =
        ok (core.result.Result.Ok types.FileDecision.Include) ↔
      hx = false ∧ (req = true ∨ (pi = true ∧ pe = false ∧ ci = true ∧ ce = false))) ∧
    (skills.decide_skill_file_admission hx req pi pe ci ce =
        ok (core.result.Result.Ok types.FileDecision.Exclude) ↔
      (hx = true ∧ req = false) ∨
      (hx = false ∧ req = false ∧ ¬ (pi = true ∧ pe = false ∧ ci = true ∧ ce = false))) ∧
    (∃ r, skills.decide_skill_file_admission hx req pi pe ci ce = ok r) ∧
    skills.decide_skill_file_admission false false true false true false =
      ok (core.result.Result.Ok types.FileDecision.Include) ∧
    skills.decide_skill_file_admission false false true false true true =
      ok (core.result.Result.Ok types.FileDecision.Exclude) ∧
    skills.decide_skill_file_admission true true pi pe ci ce =
      ok (core.result.Result.Err types.CoreError.HardExcludedSkillPath) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · cases cmd <;> cases bd <;> simp [skills.check_skill_inert]
  · cases cmd <;> cases bd <;> simp [skills.check_skill_inert]
  all_goals cases hx <;> cases req <;> cases pi <;> cases pe <;> cases ci <;> cases ce <;>
    simp [skills.decide_skill_file_admission, skills.decide_hard_excluded,
      skills.producer_selects, skills.consumer_selects]

/-! ## 27a. `host_byte_admitted_iff` -/

private abbrev isHostByteVal (v : Nat) : Prop :=
  (97 ≤ v ∧ v ≤ 122) ∨ (48 ≤ v ∧ v ≤ 57) ∨ v = 45 ∨ v = 46

private theorem host_byte_eq (b : Std.U8) :
    ident.is_valid_host_byte b = ok (decide (isHostByteVal b.val)) := by
  by_cases h45 : b = 45#u8
  · subst h45; rfl
  by_cases h46 : b = 46#u8
  · subst h46; rfl
  have hv45 : b.val ≠ 45 := fun h => h45 (UScalar.eq_of_val_eq (by rw [h]; decide))
  have hv46 : b.val ≠ 46 := fun h => h46 (UScalar.eq_of_val_eq (by rw [h]; decide))
  unfold ident.is_valid_host_byte
  have h1 : (97#u8 : Std.U8).val = 97 := by decide
  have h2 : (122#u8 : Std.U8).val = 122 := by decide
  have h3 : (48#u8 : Std.U8).val = 48 := by decide
  have h4 : (57#u8 : Std.U8).val = 57 := by decide
  simp only [UScalar.le_equiv, h1, h2, h3, h4]
  split_ifs
  all_goals try
    (split
     · exact absurd rfl h45
     · exact absurd rfl h46
     · simp only [Result.ok.injEq]; symm; exact decide_eq_false (by unfold isHostByteVal; omega))
  all_goals simp only [Result.ok.injEq]
  all_goals symm; exact decide_eq_true (by unfold isHostByteVal; omega)

/-- Full-domain `U8` `iff` for `is_valid_host_byte`: lowercase ASCII letter, digit, `-`, or `.`. -/
theorem host_byte_admitted_iff (b : Std.U8) :
    (ident.is_valid_host_byte b = ok true ↔ isHostByteVal b.val) ∧
    (ident.is_valid_host_byte b = ok false ↔ ¬ isHostByteVal b.val) ∧
    ident.is_valid_host_byte 97#u8 = ok true ∧
    ident.is_valid_host_byte 65#u8 = ok false ∧
    ident.is_valid_host_byte 47#u8 = ok false := by
  refine ⟨?_, ?_, rfl, rfl, rfl⟩
  · rw [host_byte_eq]; simp
  · rw [host_byte_eq]; simp

/-! ## 27b. `component_byte_rejects_forbidden` -/

private abbrev isIdentByteVal (v : Nat) : Prop :=
  (97 ≤ v ∧ v ≤ 122) ∨ (65 ≤ v ∧ v ≤ 90) ∨ (48 ≤ v ∧ v ≤ 57) ∨ v = 45 ∨ v = 95 ∨ v = 46

private theorem component_byte_eq (b : Std.U8) :
    ident.is_valid_component_byte b = ok (decide (isIdentByteVal b.val)) := by
  by_cases h45 : b = 45#u8
  · subst h45; rfl
  by_cases h95 : b = 95#u8
  · subst h95; rfl
  by_cases h46 : b = 46#u8
  · subst h46; rfl
  have hv45 : b.val ≠ 45 := fun h => h45 (UScalar.eq_of_val_eq (by rw [h]; decide))
  have hv95 : b.val ≠ 95 := fun h => h95 (UScalar.eq_of_val_eq (by rw [h]; decide))
  have hv46 : b.val ≠ 46 := fun h => h46 (UScalar.eq_of_val_eq (by rw [h]; decide))
  unfold ident.is_valid_component_byte ident.is_valid_ident_byte
  have h1 : (97#u8 : Std.U8).val = 97 := by decide
  have h2 : (122#u8 : Std.U8).val = 122 := by decide
  have h3 : (65#u8 : Std.U8).val = 65 := by decide
  have h4 : (90#u8 : Std.U8).val = 90 := by decide
  have h5 : (48#u8 : Std.U8).val = 48 := by decide
  have h6 : (57#u8 : Std.U8).val = 57 := by decide
  simp only [UScalar.le_equiv, h1, h2, h3, h4, h5, h6]
  split_ifs
  all_goals try
    (split
     · exact absurd rfl h45
     · exact absurd rfl h95
     · exact absurd rfl h46
     · simp only [Result.ok.injEq]; symm; exact decide_eq_false (by unfold isIdentByteVal; omega))
  all_goals simp only [Result.ok.injEq]
  all_goals symm; exact decide_eq_true (by unfold isIdentByteVal; omega)

/-- Full-domain `U8` `iff` for `is_valid_component_byte`: admits strictly ASCII alphanumerics,
    `-`, `_`, `.` (and therefore rejects `/`, `\\`, `:`, NUL and all control/space bytes). -/
theorem component_byte_rejects_forbidden (b : Std.U8) :
    (ident.is_valid_component_byte b = ok true ↔ isIdentByteVal b.val) ∧
    (ident.is_valid_component_byte b = ok true →
      b ≠ 47#u8 ∧ b ≠ 92#u8 ∧ b ≠ 58#u8 ∧ b ≠ 0#u8) ∧
    ident.is_valid_component_byte 47#u8 = ok false ∧
    ident.is_valid_component_byte 92#u8 = ok false ∧
    ident.is_valid_component_byte 58#u8 = ok false ∧
    ident.is_valid_component_byte 0#u8 = ok false ∧
    ident.is_valid_component_byte 97#u8 = ok true ∧
    ident.is_valid_component_byte 90#u8 = ok true ∧
    ident.is_valid_component_byte 48#u8 = ok true ∧
    ident.is_valid_component_byte 45#u8 = ok true ∧
    ident.is_valid_component_byte 95#u8 = ok true ∧
    ident.is_valid_component_byte 46#u8 = ok true := by
  refine ⟨?_, ?_, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩
  · rw [component_byte_eq]; simp
  · intro h
    rw [component_byte_eq] at h
    refine ⟨?_, ?_, ?_, ?_⟩ <;> rintro rfl <;> simp_all +decide

/-! ## 27c2. `canonical_length_iff` -/

private theorem canonical_length_eq (len : Std.U32) :
    ident.validate_canonical_length len =
      ok (if 1 ≤ len.val ∧ len.val ≤ 4096 then core.result.Result.Ok ()
        else core.result.Result.Err types.CoreError.InvalidSourceIdentity) := by
  unfold ident.validate_canonical_length
  have h1 : (1#u32 : Std.U32).val = 1 := by decide
  have h4096 : (4096#u32 : Std.U32).val = 4096 := by decide
  simp only [UScalar.le_equiv, h1, h4096]
  split_ifs <;> first | rfl | omega

/-- Full-domain `Ok`/`Err` `iff` for `validate_canonical_length`: `1 ≤ len ≤ 4096`. -/
theorem canonical_length_iff (len : Std.U32) :
    (ident.validate_canonical_length len = ok (core.result.Result.Ok ()) ↔
      1 ≤ len.val ∧ len.val ≤ 4096) ∧
    (ident.validate_canonical_length len =
        ok (core.result.Result.Err types.CoreError.InvalidSourceIdentity) ↔
      ¬ (1 ≤ len.val ∧ len.val ≤ 4096)) ∧
    (∃ r, ident.validate_canonical_length len = ok r) ∧
    ident.validate_canonical_length 1#u32 = ok (core.result.Result.Ok ()) ∧
    ident.validate_canonical_length 4096#u32 = ok (core.result.Result.Ok ()) ∧
    ident.validate_canonical_length 0#u32 =
      ok (core.result.Result.Err types.CoreError.InvalidSourceIdentity) ∧
    ident.validate_canonical_length 4097#u32 =
      ok (core.result.Result.Err types.CoreError.InvalidSourceIdentity) := by
  refine ⟨?_, ?_, ⟨_, canonical_length_eq len⟩, ?_, ?_, ?_, ?_⟩
  · rw [canonical_length_eq]; by_cases h : 1 ≤ len.val ∧ len.val ≤ 4096 <;> simp [h]
  · rw [canonical_length_eq]; by_cases h : 1 ≤ len.val ∧ len.val ≤ 4096 <;> simp [h]
  all_goals rw [canonical_length_eq]; simp +decide

/-! ## 27c. `repo_rel_component_sound` -/

/-- `validate_repo_rel_component` admits a component iff it has no forbidden byte, is
    non-empty and is neither `.` nor `..`; it always terminates. Witnesses pin each refusal
    code and the admitted control. -/
theorem repo_rel_component_sound (len : Std.U32) (dot dd bad : Bool) :
    (ident.validate_repo_rel_component len dot dd bad = ok (core.result.Result.Ok ()) ↔
      bad = false ∧ len ≠ 0#u32 ∧ dot = false ∧ dd = false) ∧
    (∃ r, ident.validate_repo_rel_component len dot dd bad = ok r) ∧
    ident.validate_repo_rel_component 0#u32 false false false =
      ok (core.result.Result.Err types.CoreError.PathInvalidComponent) ∧
    ident.validate_repo_rel_component 1#u32 true false false =
      ok (core.result.Result.Err types.CoreError.PathInvalidComponent) ∧
    ident.validate_repo_rel_component 2#u32 false true false =
      ok (core.result.Result.Err types.CoreError.PathEscapeRefused) ∧
    ident.validate_repo_rel_component 2#u32 false false true =
      ok (core.result.Result.Err types.CoreError.PathInvalidComponent) ∧
    ident.validate_repo_rel_component 3#u32 false false false = ok (core.result.Result.Ok ()) := by
  have heq : ident.validate_repo_rel_component len dot dd bad =
      ok (if bad = true then core.result.Result.Err types.CoreError.PathInvalidComponent
        else if len = 0#u32 then core.result.Result.Err types.CoreError.PathInvalidComponent
        else if dot = true then core.result.Result.Err types.CoreError.PathInvalidComponent
        else if dd = true then core.result.Result.Err types.CoreError.PathEscapeRefused
        else core.result.Result.Ok ()) := by
    cases bad <;>
      simp only [ident.validate_repo_rel_component, ident.check_component_bytes,
        Bool.false_eq_true, ↓reduceIte, bind_ok, try_branch_ok, try_branch_err,
        from_residual_err]
    split_ifs <;> rfl
  refine ⟨?_, ⟨_, heq⟩, ?_, ?_, ?_, ?_, ?_⟩
  · rw [heq]
    by_cases hl : len = 0#u32 <;> cases bad <;> cases dot <;> cases dd <;> simp [hl]
  all_goals simp [ident.validate_repo_rel_component, ident.check_component_bytes,
    try_branch_ok, try_branch_err, from_residual_err]

/-! ## 27d. `provider_timeout_bounds` -/

/-- `validate_provider_timeout s` succeeds iff `1 ≤ s ≤ 300` seconds; every other value fails
    exactly `ProviderTimeoutOutOfBounds`. Witnesses pin both boundaries and both overflows. -/
theorem provider_timeout_bounds (s : Std.U32) :
    (homes_txn.validate_provider_timeout s = ok (core.result.Result.Ok ()) ↔
      1#u32 ≤ s ∧ s ≤ 300#u32) ∧
    (homes_txn.validate_provider_timeout s = ok (core.result.Result.Ok ()) ∨
      homes_txn.validate_provider_timeout s =
        ok (core.result.Result.Err types.CoreError.ProviderTimeoutOutOfBounds)) ∧
    homes_txn.validate_provider_timeout 1#u32 = ok (core.result.Result.Ok ()) ∧
    homes_txn.validate_provider_timeout 300#u32 = ok (core.result.Result.Ok ()) ∧
    homes_txn.validate_provider_timeout 0#u32 =
      ok (core.result.Result.Err types.CoreError.ProviderTimeoutOutOfBounds) ∧
    homes_txn.validate_provider_timeout 301#u32 =
      ok (core.result.Result.Err types.CoreError.ProviderTimeoutOutOfBounds) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
  · by_cases h1 : 1#u32 ≤ s <;> by_cases h2 : s ≤ 300#u32 <;>
      simp [homes_txn.validate_provider_timeout, h1, h2]
  · by_cases h1 : 1#u32 ≤ s <;> by_cases h2 : s ≤ 300#u32 <;>
      simp [homes_txn.validate_provider_timeout, h1, h2]
  all_goals simp +decide [homes_txn.validate_provider_timeout]

/-! ## 27e. `locked_override_sound` -/

/-- A user override of a system-locked knob is accepted iff the knob is unlocked or the override
    equals the system value; a differing locked override fails exactly `LockedBySystem`; the
    evaluation always terminates. -/
theorem locked_override_sound (locked same : Bool) :
    (policy.evaluate_locked_override locked same = ok (core.result.Result.Ok ()) ↔
      locked = false ∨ same = true) ∧
    (∃ r, policy.evaluate_locked_override locked same = ok r) ∧
    policy.evaluate_locked_override true false =
      ok (core.result.Result.Err types.CoreError.LockedBySystem) ∧
    policy.evaluate_locked_override true true = ok (core.result.Result.Ok ()) ∧
    policy.evaluate_locked_override false same = ok (core.result.Result.Ok ()) := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩ <;> cases locked <;> cases same <;>
    simp [policy.evaluate_locked_override]

/-! ## Harness helpers (`homes_txn.rs`) -/

/-- Catalog bit of each harness, mirroring `harness_bit`. -/
private def bitOf : types.Harness → Std.U32
  | .Antigravity => 1#u32
  | .ClaudeCode => 2#u32
  | .CodexCli => 4#u32
  | .KimiCode => 8#u32

private theorem harness_bit_lit (h : types.Harness) : homes_txn.harness_bit h = ok (bitOf h) := by
  cases h <;> unfold homes_txn.harness_bit bitOf
  · unfold types.HARNESS_ANTIGRAVITY_BIT; rfl
  · unfold types.HARNESS_CLAUDE_CODE_BIT; rfl
  · unfold types.HARNESS_CODEX_CLI_BIT; rfl
  · unfold types.HARNESS_KIMI_CODE_BIT; rfl

private theorem harness_eq (m : homes_txn.HarnessMask) (h : types.Harness) :
    homes_txn.harness_effect_allowed m h =
      ok (if m.bits.val ≤ 15 then
          (if (m.bits &&& bitOf h) = 0#u32
            then core.result.Result.Err types.CoreError.HarnessDisabled
            else core.result.Result.Ok ())
        else core.result.Result.Err types.CoreError.UnsupportedHarness) := by
  unfold homes_txn.harness_effect_allowed homes_txn.check_mask_in_catalog
  simp only [gt_iff_lt, UScalar.lt_equiv, harness_all_val]
  by_cases hm : m.bits.val ≤ 15
  · have hm' : ¬ 15 < m.bits.val := by omega
    simp only [hm, hm', ↓reduceIte, bind_ok, try_branch_ok, harness_bit_lit, lift]
    split_ifs <;> rfl
  · have hm' : 15 < m.bits.val := by omega
    simp only [hm, hm', ↓reduceIte, bind_ok, try_branch_err, from_residual_err]

/-! ## 27f. `harness_from_index_iff` and `harness_mask_parse_iff` -/

private theorem harness_from_index_eq (idx : Std.U32) :
    homes_txn.harness_from_index idx =
      ok (if idx = 0#u32 then .Ok .Antigravity
        else if idx = 1#u32 then .Ok .ClaudeCode
        else if idx = 2#u32 then .Ok .CodexCli
        else if idx = 3#u32 then .Ok .KimiCode
        else .Err .UnsupportedHarness) := by
  unfold homes_txn.harness_from_index
  by_cases h0 : idx = 0#u32; · subst h0; rfl
  by_cases h1 : idx = 1#u32; · subst h1; rfl
  by_cases h2 : idx = 2#u32; · subst h2; rfl
  by_cases h3 : idx = 3#u32; · subst h3; rfl
  simp only [h0, h1, h2, h3, ↓reduceIte]
  split
  · exact absurd rfl h0
  · exact absurd rfl h1
  · exact absurd rfl h2
  · exact absurd rfl h3
  · rfl

/-- Full-domain `Ok`/`Err` `iff` for `harness_from_index` over `U32`. -/
theorem harness_from_index_iff (idx : Std.U32) (h : types.Harness) :
    (homes_txn.harness_from_index idx = ok (core.result.Result.Ok h) ↔
      (idx = 0#u32 ∧ h = .Antigravity) ∨ (idx = 1#u32 ∧ h = .ClaudeCode) ∨
      (idx = 2#u32 ∧ h = .CodexCli) ∨ (idx = 3#u32 ∧ h = .KimiCode)) ∧
    (homes_txn.harness_from_index idx =
        ok (core.result.Result.Err types.CoreError.UnsupportedHarness) ↔
      3 < idx.val) ∧
    (∃ r, homes_txn.harness_from_index idx = ok r) ∧
    homes_txn.harness_from_index 0#u32 = ok (core.result.Result.Ok .Antigravity) ∧
    homes_txn.harness_from_index 3#u32 = ok (core.result.Result.Ok .KimiCode) ∧
    homes_txn.harness_from_index 4#u32 =
      ok (core.result.Result.Err types.CoreError.UnsupportedHarness) := by
  refine ⟨?_, ?_, ⟨_, harness_from_index_eq idx⟩, rfl, rfl, rfl⟩
  · rw [harness_from_index_eq]
    by_cases h0 : idx = 0#u32; · subst h0; cases h <;> simp
    by_cases h1 : idx = 1#u32; · subst h1; cases h <;> simp
    by_cases h2 : idx = 2#u32; · subst h2; cases h <;> simp
    by_cases h3 : idx = 3#u32; · subst h3; cases h <;> simp
    simp [h0, h1, h2, h3]
  · rw [harness_from_index_eq]
    by_cases h0 : idx = 0#u32; · subst h0; simp +decide
    by_cases h1 : idx = 1#u32; · subst h1; simp +decide
    by_cases h2 : idx = 2#u32; · subst h2; simp +decide
    by_cases h3 : idx = 3#u32; · subst h3; simp +decide
    have hgt : 3 < idx.val := by
      have n0 : idx.val ≠ 0 := fun hc => h0 (UScalar.eq_of_val_eq (by rw [hc]; decide))
      have n1 : idx.val ≠ 1 := fun hc => h1 (UScalar.eq_of_val_eq (by rw [hc]; decide))
      have n2 : idx.val ≠ 2 := fun hc => h2 (UScalar.eq_of_val_eq (by rw [hc]; decide))
      have n3 : idx.val ≠ 3 := fun hc => h3 (UScalar.eq_of_val_eq (by rw [hc]; decide))
      omega
    simp [h0, h1, h2, h3, hgt]

private theorem parse_harness_mask_eq (bits : Std.U32) :
    homes_txn.parse_harness_mask bits =
      ok (if bits.val ≤ 15 then .Ok { bits } else .Err .UnsupportedHarness) := by
  unfold homes_txn.parse_harness_mask
  simp only [gt_iff_lt, UScalar.lt_equiv, harness_all_val]
  split_ifs <;> first | rfl | omega

/-- Boundary `parse_iff` for `HarnessMask`: succeeds iff `bits ≤ 15`, preserves raw `bits` via
    `harness_mask_bits`, and fails `UnsupportedHarness` above `15`. -/
theorem harness_mask_parse_iff (bits : Std.U32) (m : homes_txn.HarnessMask) :
    (homes_txn.parse_harness_mask bits = ok (core.result.Result.Ok m) ↔
      bits.val ≤ 15 ∧ m.bits = bits) ∧
    (homes_txn.parse_harness_mask bits =
        ok (core.result.Result.Err types.CoreError.UnsupportedHarness) ↔
      15 < bits.val) ∧
    homes_txn.harness_mask_bits m = ok m.bits ∧
    (∃ r, homes_txn.parse_harness_mask bits = ok r) ∧
    homes_txn.parse_harness_mask 0#u32 = ok (core.result.Result.Ok { bits := 0#u32 }) ∧
    homes_txn.parse_harness_mask 15#u32 = ok (core.result.Result.Ok { bits := 15#u32 }) ∧
    homes_txn.parse_harness_mask 16#u32 =
      ok (core.result.Result.Err types.CoreError.UnsupportedHarness) := by
  refine ⟨?_, ?_, rfl, ⟨_, parse_harness_mask_eq bits⟩, ?_, ?_, ?_⟩
  · rw [parse_harness_mask_eq]
    by_cases h : bits.val ≤ 15
    · cases m
      simp only [h, ↓reduceIte, Result.ok.injEq, core.result.Result.Ok.injEq,
        homes_txn.HarnessMask.mk.injEq, true_and]
      exact eq_comm
    · simp [h]
  · rw [parse_harness_mask_eq]
    by_cases h : bits.val ≤ 15
    · simp [h]
    · simp [h]; omega
  all_goals rw [parse_harness_mask_eq]; simp +decide

/-! ## 28. `disabled_harness_no_effect` -/

/-- Full-domain `Ok`/`Err` `iff` for `harness_effect_allowed` over `HarnessMask × Harness`. -/
theorem disabled_harness_no_effect (m : homes_txn.HarnessMask) (h : types.Harness) :
    (homes_txn.harness_effect_allowed m h = ok (core.result.Result.Ok ()) ↔
      m.bits.val ≤ types.HARNESS_ALL_MASK.val ∧
        ∃ b, homes_txn.harness_bit h = ok b ∧ (m.bits &&& b) ≠ 0#u32) ∧
    (homes_txn.harness_effect_allowed m h =
        ok (core.result.Result.Err types.CoreError.UnsupportedHarness) ↔
      types.HARNESS_ALL_MASK.val < m.bits.val) ∧
    (homes_txn.harness_effect_allowed m h =
        ok (core.result.Result.Err types.CoreError.HarnessDisabled) ↔
      m.bits.val ≤ types.HARNESS_ALL_MASK.val ∧
        ∃ b, homes_txn.harness_bit h = ok b ∧ (m.bits &&& b) = 0#u32) ∧
    (∃ r, homes_txn.harness_effect_allowed m h = ok r) ∧
    homes_txn.harness_effect_allowed { bits := 15#u32 } h = ok (core.result.Result.Ok ()) ∧
    homes_txn.harness_effect_allowed { bits := 1#u32 } .ClaudeCode =
      ok (core.result.Result.Err types.CoreError.HarnessDisabled) ∧
    homes_txn.harness_effect_allowed { bits := 16#u32 } h =
      ok (core.result.Result.Err types.CoreError.UnsupportedHarness) := by
  refine ⟨?_, ?_, ?_, ⟨_, harness_eq m h⟩, ?_, ?_, ?_⟩
  · rw [harness_eq, harness_all_val]
    by_cases hm : m.bits.val ≤ 15
    · by_cases hz : (m.bits &&& bitOf h) = 0#u32
      · simp only [hm, hz, ↓reduceIte, Result.ok.injEq, reduceCtorEq, false_iff, not_and]
        rintro _ ⟨b, hb, hne⟩
        rw [harness_bit_lit] at hb; simp only [Result.ok.injEq] at hb; subst hb; exact hne hz
      · simp only [hm, hz, ↓reduceIte, true_iff, true_and]
        exact ⟨bitOf h, harness_bit_lit h, hz⟩
    · simp [hm]
  · rw [harness_eq, harness_all_val]
    by_cases hm : m.bits.val ≤ 15
    · by_cases hz : (m.bits &&& bitOf h) = 0#u32 <;> simp [hm, hz]
    · simp [hm]; omega
  · rw [harness_eq, harness_all_val]
    by_cases hm : m.bits.val ≤ 15
    · by_cases hz : (m.bits &&& bitOf h) = 0#u32
      · simp only [hm, hz, ↓reduceIte, true_iff, true_and]
        exact ⟨bitOf h, harness_bit_lit h, hz⟩
      · simp only [hm, hz, ↓reduceIte, Result.ok.injEq, reduceCtorEq, false_iff, not_and]
        rintro _ ⟨b, hb, hze⟩
        rw [harness_bit_lit] at hb; simp only [Result.ok.injEq] at hb; subst hb; exact hz hze
    · simp [hm]
  · cases h <;> rw [harness_eq] <;> simp +decide
  · rw [harness_eq]; simp +decide
  · rw [harness_eq]; simp +decide

/-! ## 28b. `lock_schema_readable_iff` and `marker_schema_readable_iff` -/

private theorem lock_v1_val : types.LOCK_SCHEMA_V1.val = 1 := by unfold types.LOCK_SCHEMA_V1; decide
private theorem lock_v2_val : types.LOCK_SCHEMA_V2.val = 2 := by unfold types.LOCK_SCHEMA_V2; decide
private theorem lock_v4_val : types.LOCK_SCHEMA_V4.val = 4 := by unfold types.LOCK_SCHEMA_V4; decide
private theorem lock_v5_val : types.LOCK_SCHEMA_V5.val = 5 := by unfold types.LOCK_SCHEMA_V5; decide
private theorem lock_v6_val : types.LOCK_SCHEMA_V6.val = 6 := by unfold types.LOCK_SCHEMA_V6; decide

private theorem lock_schema_readable_eq (s : Std.U16) :
    homes_txn.lock_schema_readable s =
      ok (if s.val = 1 ∨ s.val = 2 ∨ s.val = 4 ∨ s.val = 5 ∨ s.val = 6
        then .Ok () else .Err .UnsupportedLockSchema) := by
  unfold homes_txn.lock_schema_readable
  simp only [u16_eq_iff, lock_v1_val, lock_v2_val, lock_v4_val, lock_v5_val, lock_v6_val]
  split_ifs <;> simp_all

/-- Full-domain `Ok`/`Err` `iff` for `lock_schema_readable`: `{1, 2, 4, 5, 6}` (v3 rejected). -/
theorem lock_schema_readable_iff (s : Std.U16) :
    (homes_txn.lock_schema_readable s = ok (core.result.Result.Ok ()) ↔
      s.val = 1 ∨ s.val = 2 ∨ s.val = 4 ∨ s.val = 5 ∨ s.val = 6) ∧
    (homes_txn.lock_schema_readable s =
        ok (core.result.Result.Err types.CoreError.UnsupportedLockSchema) ↔
      ¬ (s.val = 1 ∨ s.val = 2 ∨ s.val = 4 ∨ s.val = 5 ∨ s.val = 6)) ∧
    (∃ r, homes_txn.lock_schema_readable s = ok r) ∧
    homes_txn.lock_schema_readable 1#u16 = ok (core.result.Result.Ok ()) ∧
    homes_txn.lock_schema_readable 6#u16 = ok (core.result.Result.Ok ()) ∧
    homes_txn.lock_schema_readable 3#u16 =
      ok (core.result.Result.Err types.CoreError.UnsupportedLockSchema) := by
  refine ⟨?_, ?_, ⟨_, lock_schema_readable_eq s⟩, ?_, ?_, ?_⟩
  · rw [lock_schema_readable_eq]
    by_cases h : s.val = 1 ∨ s.val = 2 ∨ s.val = 4 ∨ s.val = 5 ∨ s.val = 6 <;> simp [h]
  · rw [lock_schema_readable_eq]
    by_cases h : s.val = 1 ∨ s.val = 2 ∨ s.val = 4 ∨ s.val = 5 ∨ s.val = 6 <;> simp [h]
  all_goals rw [lock_schema_readable_eq]; simp +decide

private theorem marker_schema_readable_eq (s : Std.U16) :
    homes_txn.marker_schema_readable s =
      ok (if (1 ≤ s.val ∧ s.val ≤ 4) ∨ s.val = 7
        then .Ok () else .Err .UnsupportedMarkerSchema) := by
  by_cases hs7 : s = 7#u16
  · subst hs7; rfl
  have hv7 : s.val ≠ 7 := fun hc => hs7 (UScalar.eq_of_val_eq (by rw [hc]; decide))
  unfold homes_txn.marker_schema_readable
  have h1 : (1#u16 : Std.U16).val = 1 := by decide
  have h4 : (4#u16 : Std.U16).val = 4 := by decide
  simp only [UScalar.le_equiv, h1, h4]
  split_ifs
  all_goals try
    (split
     · exact absurd rfl hs7
     · first | omega | simp_all)
  all_goals first | omega | simp_all

/-- Full-domain `Ok`/`Err` `iff` for `marker_schema_readable`: `{1, 2, 3, 4, 7}`. -/
theorem marker_schema_readable_iff (s : Std.U16) :
    (homes_txn.marker_schema_readable s = ok (core.result.Result.Ok ()) ↔
      (1 ≤ s.val ∧ s.val ≤ 4) ∨ s.val = 7) ∧
    (homes_txn.marker_schema_readable s =
        ok (core.result.Result.Err types.CoreError.UnsupportedMarkerSchema) ↔
      ¬ ((1 ≤ s.val ∧ s.val ≤ 4) ∨ s.val = 7)) ∧
    (∃ r, homes_txn.marker_schema_readable s = ok r) ∧
    homes_txn.marker_schema_readable 1#u16 = ok (core.result.Result.Ok ()) ∧
    homes_txn.marker_schema_readable 7#u16 = ok (core.result.Result.Ok ()) ∧
    homes_txn.marker_schema_readable 5#u16 =
      ok (core.result.Result.Err types.CoreError.UnsupportedMarkerSchema) ∧
    homes_txn.marker_schema_readable 0#u16 =
      ok (core.result.Result.Err types.CoreError.UnsupportedMarkerSchema) := by
  refine ⟨?_, ?_, ⟨_, marker_schema_readable_eq s⟩, ?_, ?_, ?_, ?_⟩
  · rw [marker_schema_readable_eq]
    by_cases h : (1 ≤ s.val ∧ s.val ≤ 4) ∨ s.val = 7 <;> simp [h]
  · rw [marker_schema_readable_eq]
    by_cases h : (1 ≤ s.val ∧ s.val ≤ 4) ∨ s.val = 7 <;> simp [h]
  all_goals rw [marker_schema_readable_eq]; simp +decide

/-! ## Publication helpers (`homes_txn.rs`) -/

private theorem begin_eq (adm pm : Bool) :
    homes_txn.begin_publication adm pm =
      ok (if adm = true
        then (if pm = true then core.result.Result.Ok types.PublicationPhase.Staged
          else core.result.Result.Err types.CoreError.PublicationPreimageMismatch)
        else core.result.Result.Err types.CoreError.PublicationNotAdmitted) := by
  cases adm <;> cases pm <;>
    simp [homes_txn.begin_publication, homes_txn.begin_staged_publication, try_branch_ok,
      try_branch_err, from_residual_err]

/-! ## 29. `begin_staged_publication_requires_admission` -/

/-- Full-domain `Ok`/`Err` `iff` for `begin_staged_publication` over `Bool × Bool × StagedPublication`:
    a token is minted iff admitted and preimage matches (recording both facts); unadmitted plans
    fail `PublicationNotAdmitted`; admitted preimage mismatches fail `PublicationPreimageMismatch`. -/
theorem begin_staged_publication_requires_admission (a p : Bool)
    (tok : homes_txn.StagedPublication) :
    (homes_txn.begin_staged_publication a p = ok (core.result.Result.Ok tok) ↔
      a = true ∧ p = true ∧ tok.admitted = true ∧ tok.preimage_verified = true) ∧
    (homes_txn.begin_staged_publication a p =
        ok (core.result.Result.Err types.CoreError.PublicationNotAdmitted) ↔
      a = false) ∧
    (homes_txn.begin_staged_publication a p =
        ok (core.result.Result.Err types.CoreError.PublicationPreimageMismatch) ↔
      a = true ∧ p = false) ∧
    (∃ r, homes_txn.begin_staged_publication a p = ok r) ∧
    homes_txn.begin_staged_publication true true =
      ok (core.result.Result.Ok { admitted := true, preimage_verified := true }) ∧
    homes_txn.begin_staged_publication true false =
      ok (core.result.Result.Err types.CoreError.PublicationPreimageMismatch) ∧
    homes_txn.begin_staged_publication false p =
      ok (core.result.Result.Err types.CoreError.PublicationNotAdmitted) := by
  rcases tok with ⟨ad, pv⟩
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · cases a <;> cases p <;> cases ad <;> cases pv <;> simp [homes_txn.begin_staged_publication]
  · cases a <;> cases p <;> simp [homes_txn.begin_staged_publication]
  · cases a <;> cases p <;> simp [homes_txn.begin_staged_publication]
  · cases a <;> cases p <;> simp [homes_txn.begin_staged_publication]
  all_goals simp [homes_txn.begin_staged_publication]

/-! ## 30. `commit_staged_requires_verified_token` -/

/-- Full-domain `Ok`/`Err` `iff` for `commit_staged_publication`. -/
theorem commit_staged_requires_verified_token (tok : homes_txn.StagedPublication) (p : Bool) :
    (homes_txn.commit_staged_publication tok p =
        ok (core.result.Result.Ok types.PublicationPhase.Committed) ↔
      tok.admitted = true ∧ tok.preimage_verified = true ∧ p = true) ∧
    (homes_txn.commit_staged_publication tok p =
        ok (core.result.Result.Err types.CoreError.PublicationNotAdmitted) ↔
      tok.admitted = false) ∧
    (homes_txn.commit_staged_publication tok p =
        ok (core.result.Result.Err types.CoreError.PublicationPreimageMismatch) ↔
      tok.admitted = true ∧ (tok.preimage_verified = false ∨ p = false)) ∧
    (∃ r, homes_txn.commit_staged_publication tok p = ok r) ∧
    (do let r ← homes_txn.begin_staged_publication true true
        match r with
        | core.result.Result.Ok t => homes_txn.commit_staged_publication t true
        | core.result.Result.Err e => ok (core.result.Result.Err e)) =
      ok (core.result.Result.Ok types.PublicationPhase.Committed) ∧
    homes_txn.commit_staged_publication { admitted := true, preimage_verified := true } false =
      ok (core.result.Result.Err types.CoreError.PublicationPreimageMismatch) ∧
    homes_txn.commit_staged_publication { admitted := false, preimage_verified := false } p =
      ok (core.result.Result.Err types.CoreError.PublicationNotAdmitted) := by
  rcases tok with ⟨ad, pv⟩
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · cases ad <;> cases pv <;> cases p <;> simp [homes_txn.commit_staged_publication]
  · cases ad <;> cases pv <;> cases p <;> simp [homes_txn.commit_staged_publication]
  · cases ad <;> cases pv <;> cases p <;> simp [homes_txn.commit_staged_publication]
  · cases ad <;> cases pv <;> cases p <;> simp [homes_txn.commit_staged_publication]
  · simp [homes_txn.begin_staged_publication, homes_txn.commit_staged_publication]
  · simp [homes_txn.commit_staged_publication]
  · cases p <;> simp [homes_txn.commit_staged_publication]

/-! ## 31. `publication_requires_admission_and_recovery_idempotent` -/

/-- Full-domain characterization of `begin_publication`, `commit_publication` (including
    idempotent re-commit on `Committed`), and idempotent `recover_publication`. -/
theorem publication_requires_admission_and_recovery_idempotent (adm pm : Bool)
    (p q : types.PublicationPhase) :
    (homes_txn.begin_publication adm pm = ok (core.result.Result.Ok q) ↔
      adm = true ∧ pm = true ∧ q = types.PublicationPhase.Staged) ∧
    (homes_txn.begin_publication adm pm =
        ok (core.result.Result.Err types.CoreError.PublicationNotAdmitted) ↔
      adm = false) ∧
    (homes_txn.begin_publication adm pm =
        ok (core.result.Result.Err types.CoreError.PublicationPreimageMismatch) ↔
      adm = true ∧ pm = false) ∧
    (∃ r, homes_txn.begin_publication adm pm = ok r) ∧
    (homes_txn.commit_publication p pm = ok (core.result.Result.Ok types.PublicationPhase.Committed) ↔
      (p = types.PublicationPhase.Staged ∧ pm = true) ∨ p = types.PublicationPhase.Committed) ∧
    homes_txn.commit_publication .Committed pm =
      ok (core.result.Result.Ok types.PublicationPhase.Committed) ∧
    homes_txn.commit_publication .Planned pm =
      ok (core.result.Result.Err types.CoreError.PublicationNotAdmitted) ∧
    homes_txn.commit_publication .Recovered pm =
      ok (core.result.Result.Err types.CoreError.PublicationNotAdmitted) ∧
    (∃ r, homes_txn.commit_publication p pm = ok r) ∧
    (do let r ← homes_txn.recover_publication p; homes_txn.recover_publication r) =
      homes_txn.recover_publication p ∧
    (p ≠ types.PublicationPhase.Committed →
      homes_txn.recover_publication p = ok types.PublicationPhase.Recovered) ∧
    (∃ r, homes_txn.recover_publication p = ok r) ∧
    homes_txn.begin_publication true true = ok (core.result.Result.Ok .Staged) ∧
    homes_txn.commit_publication .Staged true = ok (core.result.Result.Ok .Committed) ∧
    homes_txn.commit_publication .Staged false =
      ok (core.result.Result.Err types.CoreError.PublicationPreimageMismatch) ∧
    homes_txn.recover_publication .Committed = ok .Committed := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · cases adm <;> cases pm <;> cases q <;> simp [begin_eq]
  · cases adm <;> cases pm <;> simp [begin_eq]
  · cases adm <;> cases pm <;> simp [begin_eq]
  · cases adm <;> cases pm <;> simp [begin_eq]
  · cases p <;> cases pm <;> simp [homes_txn.commit_publication]
  · cases pm <;> simp [homes_txn.commit_publication]
  · cases pm <;> simp [homes_txn.commit_publication]
  · cases pm <;> simp [homes_txn.commit_publication]
  · cases p <;> cases pm <;> simp [homes_txn.commit_publication]
  · cases p <;> simp [homes_txn.recover_publication]
  · cases p <;> simp [homes_txn.recover_publication]
  · cases p <;> simp [homes_txn.recover_publication]
  · simp [begin_eq]
  · simp [homes_txn.commit_publication]
  · simp [homes_txn.commit_publication]
  · simp [homes_txn.recover_publication]

/-! ## 31b. `required_file_present_iff`, `codex_skill_bounds_iff`, `skill_capability_set_parse_iff` -/

/-- Full-domain `Ok`/`Err` `iff` for `check_required_file_present`. -/
theorem required_file_present_iff (present : Bool) :
    (skills.check_required_file_present present = ok (core.result.Result.Ok ()) ↔
      present = true) ∧
    (skills.check_required_file_present present =
        ok (core.result.Result.Err types.CoreError.RequiredSkillFileMissing) ↔
      present = false) ∧
    (∃ r, skills.check_required_file_present present = ok r) := by
  refine ⟨?_, ?_, ?_⟩ <;> cases present <;> simp [skills.check_required_file_present]

private theorem codex_skill_bounds_eq (nl dl : Std.U32) (nul : Bool) :
    skills.check_codex_skill_bounds nl dl nul =
      ok (if nul = false ∧ 1 ≤ nl.val ∧ nl.val ≤ 64 ∧ 1 ≤ dl.val ∧ dl.val ≤ 1024
        then .Ok () else .Err .SkillBoundsExceeded) := by
  unfold skills.check_codex_skill_bounds skills.check_skill_name_len skills.check_skill_desc_len
  have h1 : (1#u32 : Std.U32).val = 1 := by decide
  have h64 : (64#u32 : Std.U32).val = 64 := by decide
  have h1024 : (1024#u32 : Std.U32).val = 1024 := by decide
  cases nul
  · simp only [Bool.false_eq_true, ↓reduceIte, UScalar.le_equiv, h1, h64, h1024]
    by_cases hn : 1 ≤ nl.val ∧ nl.val ≤ 64
    · simp only [hn.1, hn.2, ↓reduceIte, bind_ok, try_branch_ok, true_and]
      split_ifs <;> first | rfl | omega
    · have hno : ¬ (1 ≤ nl.val ∧ nl.val ≤ 64) := hn
      by_cases hn1 : 1 ≤ nl.val
      · have hn2 : ¬ nl.val ≤ 64 := fun h => hno ⟨hn1, h⟩
        simp [hn1, hn2, try_branch_err, from_residual_err]
      · simp [hn1, try_branch_err, from_residual_err]
  · simp

/-- Full-domain `Ok`/`Err` `iff` for `check_codex_skill_bounds`: `¬has_nul`, `1 ≤ name ≤ 64`,
    `1 ≤ desc ≤ 1024`. -/
theorem codex_skill_bounds_iff (nl dl : Std.U32) (nul : Bool) :
    (skills.check_codex_skill_bounds nl dl nul = ok (core.result.Result.Ok ()) ↔
      nul = false ∧ 1 ≤ nl.val ∧ nl.val ≤ 64 ∧ 1 ≤ dl.val ∧ dl.val ≤ 1024) ∧
    (skills.check_codex_skill_bounds nl dl nul =
        ok (core.result.Result.Err types.CoreError.SkillBoundsExceeded) ↔
      ¬ (nul = false ∧ 1 ≤ nl.val ∧ nl.val ≤ 64 ∧ 1 ≤ dl.val ∧ dl.val ≤ 1024)) ∧
    (∃ r, skills.check_codex_skill_bounds nl dl nul = ok r) ∧
    skills.check_codex_skill_bounds 1#u32 1#u32 false = ok (core.result.Result.Ok ()) ∧
    skills.check_codex_skill_bounds 64#u32 1024#u32 false = ok (core.result.Result.Ok ()) ∧
    skills.check_codex_skill_bounds 65#u32 1#u32 false =
      ok (core.result.Result.Err types.CoreError.SkillBoundsExceeded) ∧
    skills.check_codex_skill_bounds 1#u32 1025#u32 false =
      ok (core.result.Result.Err types.CoreError.SkillBoundsExceeded) ∧
    skills.check_codex_skill_bounds 1#u32 1#u32 true =
      ok (core.result.Result.Err types.CoreError.SkillBoundsExceeded) := by
  refine ⟨?_, ?_, ⟨_, codex_skill_bounds_eq nl dl nul⟩, ?_, ?_, ?_, ?_, ?_⟩
  · rw [codex_skill_bounds_eq]
    by_cases h : nul = false ∧ 1 ≤ nl.val ∧ nl.val ≤ 64 ∧ 1 ≤ dl.val ∧ dl.val ≤ 1024 <;> simp [h]
  · rw [codex_skill_bounds_eq]
    by_cases h : nul = false ∧ 1 ≤ nl.val ∧ nl.val ≤ 64 ∧ 1 ≤ dl.val ∧ dl.val ≤ 1024 <;> simp [h]
  all_goals rw [codex_skill_bounds_eq]; simp +decide

private theorem parse_skill_capability_set_eq (d e : Std.U32) :
    skills.parse_skill_capability_set d e =
      ok (if d.val ≤ 31 ∧ e.val ≤ 31 then .Ok { declared := d, enforceable := e }
        else .Err .SkillCapabilityDenied) := by
  have hmask : types.SKILL_CAP_ALL_MASK.val = 31 := by unfold types.SKILL_CAP_ALL_MASK; decide
  unfold skills.parse_skill_capability_set
  simp only [gt_iff_lt, UScalar.lt_equiv, hmask]
  split_ifs <;> first | rfl | omega

/-- Boundary `parse_iff` for `SkillCapabilitySet`: succeeds iff both bitmasks fit within
    `SKILL_CAP_ALL_MASK = 0x001F (31)`, preserves both fields, and fails `SkillCapabilityDenied`
    on any stray unknown capability bit. -/
theorem skill_capability_set_parse_iff (d e : Std.U32) (set : skills.SkillCapabilitySet) :
    (skills.parse_skill_capability_set d e = ok (core.result.Result.Ok set) ↔
      d.val ≤ 31 ∧ e.val ≤ 31 ∧ set.declared = d ∧ set.enforceable = e) ∧
    (skills.parse_skill_capability_set d e =
        ok (core.result.Result.Err types.CoreError.SkillCapabilityDenied) ↔
      31 < d.val ∨ 31 < e.val) ∧
    (∃ r, skills.parse_skill_capability_set d e = ok r) ∧
    skills.parse_skill_capability_set 31#u32 31#u32 =
      ok (core.result.Result.Ok { declared := 31#u32, enforceable := 31#u32 }) ∧
    skills.parse_skill_capability_set 32#u32 0#u32 =
      ok (core.result.Result.Err types.CoreError.SkillCapabilityDenied) ∧
    skills.parse_skill_capability_set 0#u32 32#u32 =
      ok (core.result.Result.Err types.CoreError.SkillCapabilityDenied) := by
  refine ⟨?_, ?_, ⟨_, parse_skill_capability_set_eq d e⟩, ?_, ?_, ?_⟩
  · rw [parse_skill_capability_set_eq]
    by_cases h : d.val ≤ 31 ∧ e.val ≤ 31
    · cases set
      simp only [h, ↓reduceIte, Result.ok.injEq, core.result.Result.Ok.injEq,
        skills.SkillCapabilitySet.mk.injEq, true_and]
      exact ⟨fun ⟨a, b⟩ => ⟨a.symm, b.symm⟩, fun ⟨a, b⟩ => ⟨a.symm, b.symm⟩⟩
    · simp only [h, ↓reduceIte, Result.ok.injEq, reduceCtorEq, false_iff]
      rintro ⟨hd, he, _⟩; exact h ⟨hd, he⟩
  · rw [parse_skill_capability_set_eq]
    by_cases h : d.val ≤ 31 ∧ e.val ≤ 31
    · simp [h]
    · simp [h]; omega
  all_goals rw [parse_skill_capability_set_eq]; simp +decide

/-! ## 32–37. Skill runtime (`skills.rs`, `SPEC-023`) -/

/-- Unit `CoreError` results `ok (Ok ())` and `ok (Err e)`. -/
private abbrev OK : Result (core.result.Result Unit types.CoreError) := ok (.Ok ())
private abbrev ERR (e : types.CoreError) : Result (core.result.Result Unit types.CoreError) :=
  ok (.Err e)
/-- Support bit of each runtime mode, mirroring `support_bit`. -/
private def supBit : types.SkillRuntimeMode → Std.U32
  | .Inert => 0#u32 | .ScriptV1 => 1#u32 | .BuildGoV1 => 2#u32 | .BuildCargoV1 => 4#u32

private theorem admission_eq (m : types.SkillRuntimeMode) (h : types.ObservationKind)
    (a : Std.U32) (sv : Bool) (hm : m ≠ .Inert) :
    skills.evaluate_skill_admission m h a sv = ok (match h with
      | .Present => if types.SKILL_SUPPORT_ALL_MASK.val < a.val then .Err .EvidenceUnavailable
          else if (a &&& supBit m) = 0#u32 then .Err .UnsupportedExecutableSkill
          else if sv then .Ok () else .Err .SignerNotAuthorized
      | .Absent => .Err .UnsupportedExecutableSkill
      | .Unavailable => .Err .EvidenceUnavailable) := by
  cases m
  · exact absurd rfl hm
  all_goals cases h <;>
    simp only [skills.evaluate_skill_admission, skills.check_handshake, skills.check_support,
      skills.check_exec_source, skills.support_bit, supBit, gt_iff_lt, UScalar.lt_equiv, lift,
      bind_ok, try_branch_ok, try_branch_err, from_residual_err]
  all_goals split_ifs <;> simp [try_branch_ok, try_branch_err, from_residual_err]

private theorem skill_cap_eq (s : skills.SkillCapabilitySet) (b : Std.U32) :
    skills.check_cap s b = ok (if (s.declared &&& b) ≠ 0#u32 ∨ (s.enforceable &&& b) ≠ 0#u32
      then .Ok () else .Err .SkillCapabilityDenied) := by
  simp only [skills.check_cap, lift, bind_ok]; split_ifs <;> simp_all

private def capsCovered (s : skills.SkillCapabilitySet) : Prop :=
  ((s.declared &&& 1#u32) ≠ 0#u32 ∨ (s.enforceable &&& 1#u32) ≠ 0#u32) ∧
  ((s.declared &&& 2#u32) ≠ 0#u32 ∨ (s.enforceable &&& 2#u32) ≠ 0#u32) ∧
  ((s.declared &&& 4#u32) ≠ 0#u32 ∨ (s.enforceable &&& 4#u32) ≠ 0#u32) ∧
  ((s.declared &&& 8#u32) ≠ 0#u32 ∨ (s.enforceable &&& 8#u32) ≠ 0#u32) ∧
  ((s.declared &&& 16#u32) ≠ 0#u32 ∨ (s.enforceable &&& 16#u32) ≠ 0#u32)

private instance (s : skills.SkillCapabilitySet) : Decidable (capsCovered s) := by
  unfold capsCovered; infer_instance

private theorem check_caps_eq (s : skills.SkillCapabilitySet) :
    skills.check_caps s = ok (if capsCovered s then .Ok () else .Err .SkillCapabilityDenied) := by
  unfold skills.check_caps capsCovered
  simp only [skill_cap_eq, bind_ok]
  by_cases c1 : (s.declared &&& 1#u32) ≠ 0#u32 ∨ (s.enforceable &&& 1#u32) ≠ 0#u32
  · simp only [c1, ↓reduceIte, try_branch_ok, bind_ok, true_and]
    by_cases c2 : (s.declared &&& 2#u32) ≠ 0#u32 ∨ (s.enforceable &&& 2#u32) ≠ 0#u32
    · simp only [c2, ↓reduceIte, try_branch_ok, bind_ok, true_and]
      by_cases c4 : (s.declared &&& 4#u32) ≠ 0#u32 ∨ (s.enforceable &&& 4#u32) ≠ 0#u32
      · simp only [c4, ↓reduceIte, try_branch_ok, bind_ok, true_and]
        by_cases c8 : (s.declared &&& 8#u32) ≠ 0#u32 ∨ (s.enforceable &&& 8#u32) ≠ 0#u32
        · simp only [c8, ↓reduceIte, try_branch_ok, bind_ok, true_and]
        · simp only [c8, ↓reduceIte, try_branch_err, bind_ok, from_residual_err, false_and]
      · simp only [c4, ↓reduceIte, try_branch_err, bind_ok, from_residual_err, false_and]
    · simp only [c2, ↓reduceIte, try_branch_err, bind_ok, from_residual_err, false_and]
  · simp only [c1, ↓reduceIte, try_branch_err, bind_ok, from_residual_err, false_and]

private theorem evaluate_capability_eq (s : skills.SkillCapabilitySet) (q : types.SkillExecRequest) :
    skills.evaluate_skill_capability s q =
      ok (if ¬ (1 ≤ q.timeout_seconds.val ∧ q.timeout_seconds.val ≤ 300) then
            .Err .ProviderTimeoutOutOfBounds
          else if q.timeout_seconds.val ≥ q.provider_timeout_seconds.val ∨
              q.max_output_bytes.val = 0 ∨ q.max_output_bytes.val > 131072 then
            .Err .SkillExecBoundsExceeded
          else if q.isolated = false ∨ s.declared.val > 31 ∨ s.enforceable.val > 31 ∨
              ¬ capsCovered s then
            .Err .SkillCapabilityDenied
          else .Ok ()) := by
  have hmask : types.SKILL_CAP_ALL_MASK.val = 31 := by unfold types.SKILL_CAP_ALL_MASK; decide
  have hout : types.MAX_SKILL_OUTPUT_BYTES.val = 131072 := by
    unfold types.MAX_SKILL_OUTPUT_BYTES; decide
  have h1 : (1#u32 : Std.U32).val = 1 := by decide
  have h300 : (300#u32 : Std.U32).val = 300 := by decide
  have h0 : (0#u32 : Std.U32).val = 0 := by decide
  unfold skills.evaluate_skill_capability skills.check_exec_bounds
    homes_txn.validate_provider_timeout skills.check_isolated skills.check_cap_mask_valid
  simp only [UScalar.le_equiv, UScalar.lt_equiv, UScalar.eq_equiv, gt_iff_lt, ge_iff_le,
    h1, h300, h0, hout, hmask]
  by_cases ht : 1 ≤ q.timeout_seconds.val ∧ q.timeout_seconds.val ≤ 300
  · simp only [ht.1, ht.2, ↓reduceIte, bind_ok, try_branch_ok]
    by_cases hb : q.provider_timeout_seconds.val ≤ q.timeout_seconds.val ∨
        q.max_output_bytes.val = 0 ∨ 131072 < q.max_output_bytes.val
    · rcases hb with h | h | h <;>
        simp [h, try_branch_err, from_residual_err]
    · push Not at hb
      rcases hb with ⟨hpt, hm0, hmhi⟩
      have hnot1 : ¬ q.provider_timeout_seconds.val ≤ q.timeout_seconds.val := by omega
      have hnot3 : ¬ 131072 < q.max_output_bytes.val := by omega
      simp only [hnot1, hm0, hnot3, or_self, ↓reduceIte, bind_ok, try_branch_ok]
      cases hiso : q.isolated
      · simp [try_branch_err, from_residual_err]
      · simp only [↓reduceIte, bind_ok, try_branch_ok, Bool.true_eq_false, false_or]
        by_cases hvalid : s.declared.val ≤ 31 ∧ s.enforceable.val ≤ 31
        · have nd : ¬ 31 < s.declared.val := by omega
          have ne : ¬ 31 < s.enforceable.val := by omega
          simp only [nd, ne, ↓reduceIte, bind_ok, try_branch_ok, false_or]
          rw [check_caps_eq]
          by_cases hc : capsCovered s <;> simp [hc]
        · have hbad : 31 < s.declared.val ∨ 31 < s.enforceable.val := by omega
          rcases hbad with hd | he
          · simp [hd, try_branch_err, from_residual_err]
          · simp [he, try_branch_err, from_residual_err]
  · by_cases ht1 : 1 ≤ q.timeout_seconds.val
    · have ht2 : ¬ q.timeout_seconds.val ≤ 300 := fun h => ht ⟨ht1, h⟩
      simp [ht1, ht2, try_branch_err, from_residual_err]
    · simp [ht1, try_branch_err, from_residual_err]

private theorem and_sub_zero {m k b : Std.U32} (hk : (k &&& b) = b) (h : (m &&& k) = 0#u32) :
    (m &&& b) = 0#u32 := by
  rw [UScalar.eq_equiv] at h hk ⊢
  simp only [UScalar.val_and] at h hk ⊢
  rw [← hk, ← Nat.and_assoc, h]; simp

/-- T1 (`HW-PROV-010`): an `Absent` handshake refuses every executable mode and `Unavailable`
    closes it; `Inert` always admits. Control: `ScriptV1` present advertising bit `1` admits. -/
theorem skill_default_refuses_exec (m : types.SkillRuntimeMode) (h : types.ObservationKind)
    (a : Std.U32) (sv : Bool) :
    (m ≠ .Inert → skills.evaluate_skill_admission m .Absent a sv = ERR .UnsupportedExecutableSkill
      ∧ skills.evaluate_skill_admission m .Unavailable a sv = ERR .EvidenceUnavailable) ∧
    skills.evaluate_skill_admission .Inert h a sv = OK ∧
    skills.evaluate_skill_admission .ScriptV1 .Present 1#u32 true = OK := by
  refine ⟨fun hm => ⟨by rw [admission_eq _ _ _ _ hm], by rw [admission_eq _ _ _ _ hm]⟩,
    by simp [skills.evaluate_skill_admission], ?_⟩
  rw [admission_eq _ _ _ _ (by simp)]; simp +decide [types.SKILL_SUPPORT_ALL_MASK]

/-- T2 (`HW-CORE-011`): full-domain `Ok`/`Err` `iff` for `evaluate_skill_admission` across every
    `SkillRuntimeMode × ObservationKind × U32 × Bool`. -/
theorem skill_admission_sound (m : types.SkillRuntimeMode) (h : types.ObservationKind)
    (a : Std.U32) (sv : Bool) :
    (skills.evaluate_skill_admission m h a sv = OK ↔
      m = .Inert ∨
      (h = .Present ∧ a.val ≤ 7 ∧ (a &&& supBit m) ≠ 0#u32 ∧ sv = true)) ∧
    (m ≠ .Inert → a.val > 7 → h = .Present →
      skills.evaluate_skill_admission m h a sv = ERR .EvidenceUnavailable) ∧
    (m ≠ .Inert → h = .Present → a.val ≤ 7 → (a &&& supBit m) ≠ 0#u32 → sv = false →
      skills.evaluate_skill_admission m h a sv = ERR .SignerNotAuthorized) ∧
    (∃ r, skills.evaluate_skill_admission m h a sv = ok r) ∧
    skills.evaluate_skill_admission .ScriptV1 .Present 1#u32 false = ERR .SignerNotAuthorized ∧
    skills.evaluate_skill_admission .ScriptV1 .Present 8#u32 true = ERR .EvidenceUnavailable := by
  have hsup : types.SKILL_SUPPORT_ALL_MASK.val = 7 := by unfold types.SKILL_SUPPORT_ALL_MASK; decide
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
  · unfold OK
    cases m
    · simp [skills.evaluate_skill_admission]
    all_goals
      rw [admission_eq _ _ _ _ (by simp)]
      cases h
      · simp only [hsup, reduceCtorEq, false_or, true_and]
        by_cases h1 : 7 < a.val
        · have hle : ¬ a.val ≤ 7 := by omega
          simp [h1, hle]
        · have hle : a.val ≤ 7 := by omega
          simp only [h1, ↓reduceIte, hle, true_and]
          split_ifs with h2 hsv
          · simp [h2]
          · simp [h2, hsv]
          · simp [h2, hsv]
      · simp
      · simp
  · intro hm hgt hh; subst hh; rw [admission_eq _ _ _ _ hm]; simp [hsup, hgt]
  · intro hm hh hle hnz hsv; subst hh; subst hsv
    rw [admission_eq _ _ _ _ hm]
    have hng : ¬ 7 < a.val := by omega
    simp [hsup, hng, hnz]
  · cases m
    · exact ⟨.Ok (), by simp [skills.evaluate_skill_admission]⟩
    all_goals exact ⟨_, admission_eq _ _ _ _ (by simp)⟩
  all_goals rw [admission_eq _ _ _ _ (by simp)]; simp +decide [types.SKILL_SUPPORT_ALL_MASK]

/-- T3 (`HW-PROV-012`): `BuildGoV1` needs advertised bit `2`, `BuildCargoV1` bit `4`. Witnesses:
    Phase-1 mask `1` refuses both; mask `2` admits `BuildGoV1` only; mask `4` admits `BuildCargoV1`. -/
theorem skill_build_requires_advertisement (a : Std.U32) (sv : Bool) :
    (∀ m b, (m, b) ∈ [(.BuildGoV1, 2#u32), (.BuildCargoV1, 4#u32)] → (a &&& b) = 0#u32 →
      a.val ≤ 7 → skills.evaluate_skill_admission m .Present a sv = ERR .UnsupportedExecutableSkill)
    ∧ (∀ w ∈ ([(.BuildGoV1, 1#u32, ERR .UnsupportedExecutableSkill),
        (.BuildCargoV1, 1#u32, ERR .UnsupportedExecutableSkill), (.BuildGoV1, 2#u32, OK),
        (.BuildCargoV1, 2#u32, ERR .UnsupportedExecutableSkill),
        (.BuildCargoV1, 4#u32, OK)] : List (_ × Std.U32 × _)),
      skills.evaluate_skill_admission w.1 .Present w.2.1 true = w.2.2) := by
  refine ⟨fun m b hmb hz ha => ?_, ?_⟩
  · simp only [List.mem_cons, Prod.mk.injEq, List.not_mem_nil, or_false] at hmb
    rcases hmb with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ <;> rw [admission_eq _ _ _ _ (by simp)] <;>
      simp [supBit, hz, types.SKILL_SUPPORT_ALL_MASK, show ¬ 7 < a.val by omega]
  simp only [List.mem_cons, List.not_mem_nil, or_false, forall_eq_or_imp, forall_eq]
  refine ⟨?_, ?_, ?_, ?_, ?_⟩ <;> rw [admission_eq _ _ _ _ (by simp)] <;>
    simp +decide [types.SKILL_SUPPORT_ALL_MASK]

/-- T4 (`HW-CORE-012`): full-domain `Ok` `iff` and totality for `evaluate_skill_capability`,
    enforcing bounds, isolation, valid bitmask `≤ 0x1F`, and every one of the 5 capability bits
    (witnessing refusal when each individual bit `{1,2,4,8,16}` is missing or stray bit `32` set). -/
theorem skill_capability_undeclared_enforced (s : skills.SkillCapabilitySet)
    (q : types.SkillExecRequest) :
    (skills.evaluate_skill_capability s q = OK ↔
      1 ≤ q.timeout_seconds.val ∧ q.timeout_seconds.val ≤ 300 ∧
      q.timeout_seconds.val < q.provider_timeout_seconds.val ∧
      1 ≤ q.max_output_bytes.val ∧ q.max_output_bytes.val ≤ 131072 ∧
      q.isolated = true ∧ s.declared.val ≤ 31 ∧ s.enforceable.val ≤ 31 ∧ capsCovered s) ∧
    (∃ r, skills.evaluate_skill_capability s q = ok r) ∧
    (∀ w ∈ ([(⟨31#u32, 0#u32⟩, true, OK), (⟨0#u32, 31#u32⟩, true, OK),
        (⟨30#u32, 0#u32⟩, true, ERR .SkillCapabilityDenied),
        (⟨29#u32, 0#u32⟩, true, ERR .SkillCapabilityDenied),
        (⟨27#u32, 0#u32⟩, true, ERR .SkillCapabilityDenied),
        (⟨23#u32, 0#u32⟩, true, ERR .SkillCapabilityDenied),
        (⟨15#u32, 0#u32⟩, true, ERR .SkillCapabilityDenied),
        (⟨63#u32, 0#u32⟩, true, ERR .SkillCapabilityDenied),
        (⟨31#u32, 0#u32⟩, false, ERR .SkillCapabilityDenied)] :
          List (skills.SkillCapabilitySet × Bool × _)),
      skills.evaluate_skill_capability w.1 ⟨30#u32, 31#u32, 1#u32, w.2.1⟩ = w.2.2) := by
  refine ⟨?_, ⟨_, evaluate_capability_eq s q⟩, ?_⟩
  · unfold OK
    rw [evaluate_capability_eq]
    by_cases h1 : 1 ≤ q.timeout_seconds.val ∧ q.timeout_seconds.val ≤ 300
    · simp only [h1, not_true_eq_false, ↓reduceIte, true_and]
      by_cases h2 : q.timeout_seconds.val ≥ q.provider_timeout_seconds.val ∨
          q.max_output_bytes.val = 0 ∨ q.max_output_bytes.val > 131072
      · simp only [h2, ↓reduceIte, Result.ok.injEq, reduceCtorEq, false_iff]
        rintro ⟨hlt, hm1, hm2, _⟩; omega
      · simp only [h2, ↓reduceIte]
        by_cases h3 : q.isolated = false ∨ s.declared.val > 31 ∨ s.enforceable.val > 31 ∨
            ¬ capsCovered s
        · simp only [h3, ↓reduceIte, Result.ok.injEq, reduceCtorEq, false_iff]
          rintro ⟨_, _, _, hiso, hd, he, hc⟩
          rcases h3 with h | h | h | h
          · rw [hiso] at h; cases h
          · omega
          · omega
          · exact h hc
        · simp only [h3, ↓reduceIte, true_iff]
          push Not at h2 h3
          have hiso : q.isolated = true := by cases hq : q.isolated <;> simp_all
          exact ⟨by omega, by omega, by omega, hiso, by omega, by omega, h3.2.2.2⟩
    · simp only [h1, not_false_eq_true, ↓reduceIte, Result.ok.injEq, reduceCtorEq, false_iff]
      rintro ⟨ht1, ht2, _⟩; exact h1 ⟨ht1, ht2⟩
  · simp +decide [evaluate_capability_eq, capsCovered]

/-- T5 (`HW-PROV-011`): full-domain `Err` `iff` for exec bounds and provider response cap
    arithmetic `6 * MAX_SKILL_OUTPUT_BYTES + 4096 ≤ MAX_PROVIDER_RESPONSE_BYTES`. -/
theorem skill_exec_bounds (s : skills.SkillCapabilitySet) (q : types.SkillExecRequest) :
    (skills.evaluate_skill_capability s q = ERR .ProviderTimeoutOutOfBounds ↔
      ¬ (1 ≤ q.timeout_seconds.val ∧ q.timeout_seconds.val ≤ 300)) ∧
    (skills.evaluate_skill_capability s q = ERR .SkillExecBoundsExceeded ↔
      1 ≤ q.timeout_seconds.val ∧ q.timeout_seconds.val ≤ 300 ∧
      (q.provider_timeout_seconds.val ≤ q.timeout_seconds.val ∨
        q.max_output_bytes.val = 0 ∨ 131072 < q.max_output_bytes.val)) ∧
    (∃ r, skills.evaluate_skill_capability s q = ok r) ∧
    6 * types.MAX_SKILL_OUTPUT_BYTES.val + 4096 ≤ types.MAX_PROVIDER_RESPONSE_BYTES.val ∧
    (∀ w ∈ ([(0#u32, 300#u32, 1#u32, ERR .ProviderTimeoutOutOfBounds), (1#u32, 2#u32, 1#u32, OK),
        (299#u32, 300#u32, 1#u32, OK), (300#u32, 300#u32, 1#u32, ERR .SkillExecBoundsExceeded),
        (301#u32, 302#u32, 1#u32, ERR .ProviderTimeoutOutOfBounds),
        (30#u32, 31#u32, 0#u32, ERR .SkillExecBoundsExceeded), (30#u32, 31#u32, 131072#u32, OK),
        (30#u32, 31#u32, 131073#u32, ERR .SkillExecBoundsExceeded)] : List (_ × _ × _ × _)),
      skills.evaluate_skill_capability ⟨31#u32, 0#u32⟩ ⟨w.1, w.2.1, w.2.2.1, true⟩ = w.2.2.2) := by
  refine ⟨?_, ?_, ⟨_, evaluate_capability_eq s q⟩,
    by simp [types.MAX_SKILL_OUTPUT_BYTES, max_resp_val], ?_⟩
  · unfold ERR; rw [evaluate_capability_eq]; split_ifs <;> simp_all
  · unfold ERR; rw [evaluate_capability_eq]; split_ifs <;> simp_all
  · simp +decide [evaluate_capability_eq]

/-- T6 (`HW-SKILL-003`): full-domain `Ok`/`Err` `iff` and totality for `check_inert_file_mode`,
    forbidding all 8 bits of `0x0E5B` (setuid/setgid/sticky/group-w/other-w/owner-x/group-x/other-x). -/
theorem inert_file_mode_sound (m : Std.U32) :
    types.INERT_MODE_FORBIDDEN_MASK = 3675#u32 ∧
    (skills.check_inert_file_mode m = OK ↔ (m &&& 3675#u32) = 0#u32) ∧
    (skills.check_inert_file_mode m = ERR .UnsupportedExecutableSkill ↔
      (m &&& 3675#u32) ≠ 0#u32) ∧
    (∃ r, skills.check_inert_file_mode m = ok r) ∧
    (skills.check_inert_file_mode m = OK → ∀ b ∈ [2048#u32, 1024#u32, 512#u32, 64#u32, 16#u32,
      8#u32, 2#u32, 1#u32], (m &&& b) = 0#u32) ∧
    (∀ x ∈ [384#u32, 420#u32], skills.check_inert_file_mode x = OK) ∧
    (∀ b ∈ [2048#u32, 1024#u32, 512#u32, 64#u32, 16#u32, 8#u32, 2#u32, 1#u32],
      skills.check_inert_file_mode b = ERR .UnsupportedExecutableSkill) := by
  have heq : skills.check_inert_file_mode m =
      ok (if (m &&& 3675#u32) = 0#u32 then .Ok () else .Err .UnsupportedExecutableSkill) := by
    unfold skills.check_inert_file_mode
    simp only [types.INERT_MODE_FORBIDDEN_MASK, lift, bind_ok]
    split_ifs <;> rfl
  refine ⟨by simp [types.INERT_MODE_FORBIDDEN_MASK], ?_, ?_, ⟨_, heq⟩, ?_, ?_, ?_⟩
  · rw [heq]; by_cases hz : (m &&& 3675#u32) = 0#u32 <;> simp [hz]
  · rw [heq]; by_cases hz : (m &&& 3675#u32) = 0#u32 <;> simp [hz]
  · intro h b hb
    rw [heq] at h
    have hz : (m &&& 3675#u32) = 0#u32 := by by_contra hc; simp [hc] at h
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hb
    rcases hb with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
      exact and_sub_zero (by decide) hz
  all_goals simp +decide [skills.check_inert_file_mode, types.INERT_MODE_FORBIDDEN_MASK, lift]

end HaligwardCore.Proofs
