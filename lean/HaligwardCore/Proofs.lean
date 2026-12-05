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

/-- `combine_verdict` is associative (as a `Result` computation) for every three verdicts,
    including `Refuse`/`Close` operands carrying different codes. -/
theorem verdict_combine_assoc (a b c : types.Verdict) :
    (do let ab ← verdict.combine_verdict a b; verdict.combine_verdict ab c) =
      (do let bc ← verdict.combine_verdict b c; verdict.combine_verdict a bc) := by
  simp only [combine_eq, bind_ok]
  cases a <;> cases b <;> cases c <;> simp [rk]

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
    (do let a ← verdict.verdict_admit; verdict.verdict_permits_effect a) = ok true := by
  refine ⟨?_, ?_, ?_⟩ <;> cases v <;>
    simp [combine_eq, rk, verdict.verdict_permits_effect, verdict.verdict_admit]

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

/-! ## 7. `locked_policy_dominates` -/

/-- A present, locked, `Hardened` system policy always yields `Hardened`, for every user posture
    and every user schema (including `SCHEMA_V1`, `B11`); the hardened system posture wins even
    unlocked. Controls: a locked `Permissive` system yields `Permissive`, an unlocked one defers to
    the user, and an absent system policy yields the user posture. -/
theorem locked_policy_dominates (user : types.Posture) (s : Std.U16) (locked : Bool)
    (sp : types.Posture) :
    policy.effective_posture user s true .Hardened true = ok .Hardened ∧
    policy.effective_posture user types.SCHEMA_V1 true .Hardened true = ok .Hardened ∧
    policy.effective_posture user s true .Hardened locked = ok .Hardened ∧
    policy.effective_posture .Hardened s true .Permissive true = ok .Permissive ∧
    policy.effective_posture user s true .Permissive false = ok user ∧
    policy.effective_posture user s false sp locked = ok user := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩ <;> cases locked <;> simp [policy.effective_posture]

/-! ## 8. `hardened_floor_no_weakening` -/

/-- Under `Hardened`, an explicit `require_source_signers = false` fails with
    `HardenedFloorViolation` and every `Ok b` has `b = true`; the call always terminates.
    Control: `Permissive` honours an explicit `false`. -/
theorem hardened_floor_no_weakening (ep ev b : Bool) :
    policy.evaluate_require_signers .Hardened true false =
      ok (core.result.Result.Err types.CoreError.HardenedFloorViolation) ∧
    (policy.evaluate_require_signers .Hardened ep ev = ok (core.result.Result.Ok b) → b = true) ∧
    (∃ r, policy.evaluate_require_signers .Hardened ep ev = ok r) ∧
    policy.evaluate_require_signers .Hardened true true = ok (core.result.Result.Ok true) ∧
    policy.evaluate_require_signers .Hardened false ev = ok (core.result.Result.Ok true) ∧
    policy.evaluate_require_signers .Permissive true false = ok (core.result.Result.Ok false) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩ <;> cases ep <;> cases ev <;>
    simp [policy.evaluate_require_signers]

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

/-- `system_policy_gate` returns `Ok true` iff the policy file is `Present`, root-owned and not
    writable by others; an `Unavailable` observation always fails `PolicyPathUntrusted` (`B10`);
    the gate always terminates. Controls: `Absent` yields `Ok false`. -/
theorem system_policy_gate_soundness (obs : types.ObservationKind) (ro w : Bool) :
    (policy.system_policy_gate obs ro w = ok (core.result.Result.Ok true) ↔
      obs = types.ObservationKind.Present ∧ ro = true ∧ w = false) ∧
    policy.system_policy_gate .Unavailable ro w =
      ok (core.result.Result.Err types.CoreError.PolicyPathUntrusted) ∧
    (∃ r, policy.system_policy_gate obs ro w = ok r) ∧
    policy.system_policy_gate .Absent ro w = ok (core.result.Result.Ok false) ∧
    policy.system_policy_gate .Present true false = ok (core.result.Result.Ok true) ∧
    policy.system_policy_gate .Present true true =
      ok (core.result.Result.Err types.CoreError.PolicyPathUntrusted) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩ <;> cases obs <;> cases ro <;> cases w <;>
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

/-- Under `Hardened`, startup verification succeeds iff the evidence is `Present` and verified;
    the call always terminates. Control: `Permissive` tolerates `Absent` evidence. -/
theorem startup_verification_hardened_complete (v : Bool) (obs : types.ObservationKind) :
    (policy.evaluate_startup_verification .Hardened v obs = ok (core.result.Result.Ok ()) ↔
      obs = types.ObservationKind.Present ∧ v = true) ∧
    (∃ r, policy.evaluate_startup_verification .Hardened v obs = ok r) ∧
    policy.evaluate_startup_verification .Hardened true .Present = ok (core.result.Result.Ok ()) ∧
    policy.evaluate_startup_verification .Hardened v .Absent =
      ok (core.result.Result.Err types.CoreError.EvidenceUnavailable) ∧
    policy.evaluate_startup_verification .Hardened false .Present =
      ok (core.result.Result.Err types.CoreError.StartupVerificationFailed) ∧
    policy.evaluate_startup_verification .Permissive v .Absent = ok (core.result.Result.Ok ()) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩ <;> cases obs <;> cases v <;>
    simp [policy.evaluate_startup_verification, policy.check_startup_verified,
      policy.check_startup_evidence_optional]

/-! ## Knob schema helpers (`knob.rs`) -/

private theorem is_supported_val (s : Std.U16) :
    knob.is_supported_read_schema s =
      ok (decide (s.val = 1 ∨ s.val = 2 ∨ s.val = 3 ∨ s.val = 5 ∨ s.val = 7 ∨ s.val = 11 ∨
        s.val = 12)) := by
  unfold knob.is_supported_read_schema
  simp only [u16_eq_iff, schema_v1_val, schema_v2_val, schema_v3_val, schema_v5_val,
    schema_v7_val, schema_v11_val, schema_v12_val]
  split_ifs <;> simp_all

private theorem check_supported_eq (s : Std.U16) :
    knob.check_supported_schema s =
      ok (if s.val = 1 ∨ s.val = 2 ∨ s.val = 3 ∨ s.val = 5 ∨ s.val = 7 ∨ s.val = 11 ∨
          s.val = 12
        then core.result.Result.Ok ()
        else core.result.Result.Err types.CoreError.UnsupportedSchemaVersion) := by
  unfold knob.check_supported_schema
  rw [is_supported_val, bind_ok]
  by_cases hs : s.val = 1 ∨ s.val = 2 ∨ s.val = 3 ∨ s.val = 5 ∨ s.val = 7 ∨ s.val = 11 ∨ s.val = 12 <;> simp [hs]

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

/-- Every successful promotion satisfies `current ≤ next` and `knob_min_schema knob ≤ next`
    (never demotes, `B2`); promotion always terminates and succeeds for every supported read
    schema. Witnesses: `v12` stays `v12` for a `v5` knob, `v1` is promoted to `v11` for
    `StartupVerification`, and the unsupported schema `4` is refused. -/
theorem config_schema_monotone (cur nxt : Std.U16) (k : types.KnobKind) :
    (knob.promote_schema_monotone cur k = ok (core.result.Result.Ok nxt) →
      cur.val ≤ nxt.val ∧ ∃ m, knob.knob_min_schema k = ok m ∧ m.val ≤ nxt.val) ∧
    (∃ r, knob.promote_schema_monotone cur k = ok r) ∧
    ((cur.val = 1 ∨ cur.val = 2 ∨ cur.val = 3 ∨ cur.val = 5 ∨ cur.val = 7 ∨ cur.val = 11 ∨
        cur.val = 12) →
      ∃ n, knob.promote_schema_monotone cur k = ok (core.result.Result.Ok n)) ∧
    knob.promote_schema_monotone types.SCHEMA_V12 types.KnobKind.CredentialStoreDefault =
      ok (core.result.Result.Ok types.SCHEMA_V12) ∧
    knob.promote_schema_monotone types.SCHEMA_V1 types.KnobKind.StartupVerification =
      ok (core.result.Result.Ok types.SCHEMA_V11) ∧
    knob.promote_schema_monotone 4#u16 k =
      ok (core.result.Result.Err types.CoreError.UnsupportedSchemaVersion) := by
  obtain ⟨m, hm⟩ := min_schema_exists k
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro h
    rw [promote_eq cur k m hm] at h
    by_cases hs : cur.val = 1 ∨ cur.val = 2 ∨ cur.val = 3 ∨ cur.val = 5 ∨ cur.val = 7 ∨ cur.val = 11 ∨
        cur.val = 12
    · simp only [hs, ↓reduceIte, Result.ok.injEq, core.result.Result.Ok.injEq] at h
      subst h
      refine ⟨?_, m, hm, ?_⟩ <;> split <;> omega
    · simp [hs] at h
  · rw [promote_eq cur k m hm]
    exact ⟨_, rfl⟩
  · intro hs
    rw [promote_eq cur k m hm]
    simp only [hs, ↓reduceIte]
    exact ⟨_, rfl⟩
  · rw [promote_eq _ _ types.SCHEMA_V5 (by simp [knob.knob_min_schema]), schema_v12_val,
      schema_v5_val]
    simp
  · rw [promote_eq _ _ types.SCHEMA_V11 (by simp [knob.knob_min_schema]), schema_v1_val,
      schema_v11_val]
    simp
  · rw [promote_eq _ _ m hm]
    simp +decide

/-! ## 14. `system_schema_v12_admitted` -/

/-- The system policy accepts machine-config schema `v12` (`B3`) and `v11`; unsupported schemas
    `4` and `13` are refused with `UnsupportedSchemaVersion`. -/
theorem system_schema_v12_admitted :
    knob.validate_system_schema types.SCHEMA_V12 = ok (core.result.Result.Ok ()) ∧
    knob.validate_system_schema types.SCHEMA_V11 = ok (core.result.Result.Ok ()) ∧
    knob.validate_system_schema 4#u16 =
      ok (core.result.Result.Err types.CoreError.UnsupportedSchemaVersion) ∧
    knob.validate_system_schema 13#u16 =
      ok (core.result.Result.Err types.CoreError.UnsupportedSchemaVersion) := by
  refine ⟨?_, ?_, ?_, ?_⟩ <;> rw [knob.validate_system_schema, check_supported_eq]
  · rw [schema_v12_val]; simp
  · rw [schema_v11_val]; simp
  · simp +decide
  · simp +decide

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

/-- A waiver carrying `hash_version` is accepted at schemas `v11` and `v12` (`B9`) and rejected
    with `InvalidKnobValue` at `v1`/`v2`; every accepted `hash_version` waiver has schema `≥ v3`
    and a supported read schema. Control: `v1` without `hash_version` is accepted. -/
theorem waiver_hash_version_v11_v12_admitted (s : Std.U16) :
    knob.validate_waiver_hash_version types.SCHEMA_V11 true = ok (core.result.Result.Ok ()) ∧
    knob.validate_waiver_hash_version types.SCHEMA_V12 true = ok (core.result.Result.Ok ()) ∧
    knob.validate_waiver_hash_version types.SCHEMA_V1 true =
      ok (core.result.Result.Err types.CoreError.InvalidKnobValue) ∧
    knob.validate_waiver_hash_version types.SCHEMA_V2 true =
      ok (core.result.Result.Err types.CoreError.InvalidKnobValue) ∧
    knob.validate_waiver_hash_version types.SCHEMA_V1 false = ok (core.result.Result.Ok ()) ∧
    (knob.validate_waiver_hash_version s true = ok (core.result.Result.Ok ()) →
      3 ≤ s.val ∧ (s.val = 3 ∨ s.val = 5 ∨ s.val = 7 ∨ s.val = 11 ∨ s.val = 12)) ∧
    (∃ r, knob.validate_waiver_hash_version s true = ok r) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · rw [waiver_eq, schema_v11_val]; simp
  · rw [waiver_eq, schema_v12_val]; simp
  · rw [waiver_eq, schema_v1_val]; simp
  · rw [waiver_eq, schema_v2_val]; simp
  · rw [waiver_eq, schema_v1_val]; simp
  · intro h
    rw [waiver_eq] at h
    split_ifs at h with hs hl
    · simp at h
    · simp only [true_and, not_lt] at hl
      omega
    · simp at h
  · rw [waiver_eq]
    exact ⟨_, rfl⟩

/-! ## 16. `isolation_default_star_unlocked` -/

/-- An unlocked `default/*` isolation selector is accepted (`B5`) and a locked one fails with
    `LockedBySystem`; a named selector is accepted either way. -/
theorem isolation_default_star_unlocked (locked : Bool) :
    knob.validate_isolation_profile_sel .DefaultStar false = ok (core.result.Result.Ok ()) ∧
    knob.validate_isolation_profile_sel .DefaultStar true =
      ok (core.result.Result.Err types.CoreError.LockedBySystem) ∧
    knob.validate_isolation_profile_sel .Named locked = ok (core.result.Result.Ok ()) := by
  refine ⟨?_, ?_, ?_⟩ <;> simp [knob.validate_isolation_profile_sel, knob.check_not_locked]

private theorem edit_unlocked (k : types.KnobKind) (cur : Std.U16) (dry : Bool) :
    knob.validate_knob_edit k cur false dry = knob.promote_schema_monotone cur k := by
  simp only [knob.validate_knob_edit, knob.check_not_locked, Bool.false_eq_true, ↓reduceIte,
    bind_ok, try_branch_ok]

/-! ## 17. `dry_run_matches_apply` -/

/-- A dry-run knob edit returns exactly the apply result for every input (`B7`). Witnesses show
    the shared result is non-trivial: a locked edit fails `LockedBySystem` and an unlocked
    `v1` profile edit succeeds at `v1`. -/
theorem dry_run_matches_apply (k : types.KnobKind) (cur : Std.U16) (locked dry : Bool) :
    knob.validate_knob_edit k cur locked true = knob.validate_knob_edit k cur locked false ∧
    knob.validate_knob_edit k cur true dry =
      ok (core.result.Result.Err types.CoreError.LockedBySystem) ∧
    knob.validate_knob_edit .CurrentProfile types.SCHEMA_V1 false dry =
      ok (core.result.Result.Ok types.SCHEMA_V2) := by
  refine ⟨rfl, ?_, ?_⟩
  · simp [knob.validate_knob_edit, knob.check_not_locked, try_branch_err, from_residual_err]
  · rw [edit_unlocked, promote_eq _ _ types.SCHEMA_V2 (by simp [knob.knob_min_schema]),
      schema_v1_val, schema_v2_val]
    simp

/-! ## 17b. `knob_edit_progress` -/

/-- `validate_knob_edit` terminates with a result for every input (`LRL-12`: no knob kind,
    schema or lock state panics or diverges). A successful edit is unlocked, never demotes the
    schema and meets the knob minimum. Witnesses: an unlocked `CurrentProfile` edit at `v7`
    returns `Ok 7`, an unlocked `ProviderRoleEntry` edit from `v1` returns `Ok 12`, and an edit
    at the unsupported schema `4` fails `UnsupportedSchemaVersion`. -/
theorem knob_edit_progress (k : types.KnobKind) (cur n : Std.U16) (locked dry : Bool) :
    (∃ r, knob.validate_knob_edit k cur locked dry = ok r) ∧
    (knob.validate_knob_edit k cur locked dry = ok (core.result.Result.Ok n) →
      locked = false ∧ cur.val ≤ n.val ∧
        ∃ m, knob.knob_min_schema k = ok m ∧ m.val ≤ n.val) ∧
    knob.validate_knob_edit .CurrentProfile 7#u16 false dry = ok (core.result.Result.Ok 7#u16) ∧
    knob.validate_knob_edit .ProviderRoleEntry 1#u16 false dry =
      ok (core.result.Result.Ok 12#u16) ∧
    knob.validate_knob_edit k 4#u16 false dry =
      ok (core.result.Result.Err types.CoreError.UnsupportedSchemaVersion) := by
  obtain ⟨m, hm⟩ := min_schema_exists k
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · cases locked
    · rw [edit_unlocked, promote_eq cur k m hm]; exact ⟨_, rfl⟩
    · simp [knob.validate_knob_edit, knob.check_not_locked, try_branch_err, from_residual_err]
  · intro h
    cases locked
    · rw [edit_unlocked] at h
      exact ⟨rfl, (config_schema_monotone cur n k).1 h⟩
    · simp [knob.validate_knob_edit, knob.check_not_locked, try_branch_err,
        from_residual_err] at h
  · rw [edit_unlocked, promote_eq _ _ types.SCHEMA_V2 (by simp [knob.knob_min_schema]),
      schema_v2_val]
    simp +decide
  · rw [edit_unlocked, promote_eq _ _ types.SCHEMA_V12 (by simp [knob.knob_min_schema]),
      schema_v12_val]
    simp +decide [schema_v12_eq]
  · rw [edit_unlocked, promote_eq _ _ m hm]
    simp +decide

/-! ## Source trust helpers (`sig.rs`) -/

private theorem signed_source_ok {p : types.Posture} {sc sia sv it ttm : Bool} {alg : types.SigAlg}
    (h : sig.check_signed_source p sc sia alg sv it ttm = ok (core.result.Result.Ok ())) :
    sc = true ∧ sig.admit_sig_algorithm p alg = ok (core.result.Result.Ok ()) ∧ sia = true ∧
      sv = true ∧ (it = true → ttm = true) := by
  unfold sig.check_signed_source at h
  obtain ⟨r0, hr0, h⟩ := result_bind_eq_ok h
  cases r0 with
  | Err e => simp [try_branch_err, from_residual_err] at h
  | Ok u0 =>
    simp only [try_branch_ok, bind_ok] at h
    obtain ⟨r1, hr1, h⟩ := result_bind_eq_ok h
    cases r1 with
    | Err e => simp [try_branch_err, from_residual_err] at h
    | Ok u1 =>
      simp only [try_branch_ok, bind_ok] at h
      obtain ⟨r2, hr2, h⟩ := result_bind_eq_ok h
      cases r2 with
      | Err e => simp [try_branch_err, from_residual_err] at h
      | Ok u2 =>
        simp only [try_branch_ok, bind_ok] at h
        obtain ⟨r3, hr3, h⟩ := result_bind_eq_ok h
        cases r3 with
        | Err e => simp [try_branch_err, from_residual_err] at h
        | Ok u3 =>
          simp only [try_branch_ok, bind_ok] at h
          cases u1
          refine ⟨?_, hr1, ?_, ?_, ?_⟩
          · cases sc <;> simp [sig.check_signer_configured] at hr0 ⊢
          · cases sia <;> simp [sig.check_signer_in_allowlist] at hr2 ⊢
          · cases sv <;> simp [sig.check_signature_verified] at hr3 ⊢
          · intro hit
            subst hit
            cases sv <;> cases ttm <;> simp [sig.check_tag_commit_binding] at h ⊢

private theorem signers_required_exists (p : types.Posture) (rs : Bool) :
    ∃ b, sig.signers_required p rs = ok b ∧ (p = types.Posture.Hardened → b = true) ∧
      (rs = true → b = true) := by
  cases p <;> cases rs <;> simp [sig.signers_required]

private theorem optional_alg_ok {p : types.Posture} {alg : types.SigAlg}
    (h : sig.check_optional_sig_alg p alg = ok (core.result.Result.Ok ())) :
    alg = types.SigAlg.Unsigned ∨ sig.admit_sig_algorithm p alg = ok (core.result.Result.Ok ()) := by
  cases alg <;> simp only [sig.check_optional_sig_alg] at h <;> simp [h]

/-- Decomposition of an admitted source: it is allowed, a tag target matches, the signed path
    passed every signer check, and the algorithm is either absent (`Unsigned`) or admitted. -/
private theorem source_trust_ok {p : types.Posture} {sa rs sc sia sv it ttm : Bool}
    {alg : types.SigAlg}
    (h : sig.evaluate_source_trust p sa rs sc sia alg sv it ttm = ok (core.result.Result.Ok ())) :
    sa = true ∧ (it = true → ttm = true) ∧
      ((p = types.Posture.Hardened ∨ rs = true) →
        sc = true ∧ sig.admit_sig_algorithm p alg = ok (core.result.Result.Ok ()) ∧ sia = true ∧
          sv = true) ∧
      (alg = types.SigAlg.Unsigned ∨
        sig.admit_sig_algorithm p alg = ok (core.result.Result.Ok ())) := by
  unfold sig.evaluate_source_trust at h
  cases sa
  · simp [sig.check_source_allowed, try_branch_err, from_residual_err] at h
  · simp only [sig.check_source_allowed, ↓reduceIte, bind_ok, try_branch_ok] at h
    obtain ⟨b, hb, hbh, hbr⟩ := signers_required_exists p rs
    rw [hb, bind_ok] at h
    cases b
    · simp only [Bool.false_eq_true, ↓reduceIte] at h
      obtain ⟨r1, hr1, h⟩ := result_bind_eq_ok h
      cases r1 with
      | Err e => simp [try_branch_err, from_residual_err] at h
      | Ok u =>
        simp only [try_branch_ok, bind_ok] at h
        refine ⟨rfl, ?_, ?_, optional_alg_ok (by cases u; exact hr1)⟩
        · intro hit
          subst hit
          cases ttm <;> simp [sig.check_unsigned_tag_target] at h ⊢
        · intro hc
          rcases hc with hc | hc
          · exact absurd (hbh hc) (by simp)
          · exact absurd (hbr hc) (by simp)
    · simp only [↓reduceIte] at h
      have hs := signed_source_ok h
      exact ⟨rfl, hs.2.2.2.2, fun _ => ⟨hs.1, hs.2.1, hs.2.2.1, hs.2.2.2.1⟩, Or.inr hs.2.1⟩

private theorem source_trust_total (p : types.Posture) (sa rs sc sia sv it ttm : Bool)
    (alg : types.SigAlg) : ∃ r, sig.evaluate_source_trust p sa rs sc sia alg sv it ttm = ok r := by
  unfold sig.evaluate_source_trust
  cases sa
  · simp [sig.check_source_allowed, try_branch_err, from_residual_err]
  · simp only [sig.check_source_allowed, ↓reduceIte, bind_ok, try_branch_ok]
    obtain ⟨b, hb, -, -⟩ := signers_required_exists p rs
    rw [hb, bind_ok]
    cases b
    · simp only [Bool.false_eq_true, ↓reduceIte]
      cases p <;> cases alg <;>
        simp [sig.check_optional_sig_alg, sig.admit_sig_algorithm, try_branch_ok,
          try_branch_err, from_residual_err] <;>
        cases it <;> cases ttm <;> simp [sig.check_unsigned_tag_target]
    · simp only [↓reduceIte]
      unfold sig.check_signed_source
      cases sc
      · simp [sig.check_signer_configured, try_branch_err, from_residual_err]
      · cases p <;> cases alg <;>
          simp [sig.check_signer_configured, sig.admit_sig_algorithm, try_branch_ok,
            try_branch_err, from_residual_err] <;>
          cases sia <;>
          simp [sig.check_signer_in_allowlist, try_branch_ok, try_branch_err,
            from_residual_err] <;>
          cases sv <;>
          simp [sig.check_signature_verified, sig.check_tag_commit_binding, try_branch_ok,
            try_branch_err, from_residual_err] <;>
          cases it <;> cases ttm <;> simp

/-! ## 18. `source_admit_authorized` -/

/-- Under `Hardened`, an admitted source is allowed, has a configured signer in the allowlist,
    a verified signature, and an Ed25519 / SK-Ed25519 algorithm; the evaluation always
    terminates. Witnesses: a fully authorized source is admitted and an unknown algorithm is
    refused with `SignerAlgUnsupported`. -/
theorem source_admit_authorized (sa rs sc sia sv it ttm : Bool) (alg : types.SigAlg) :
    (sig.evaluate_source_trust .Hardened sa rs sc sia alg sv it ttm =
        ok (core.result.Result.Ok ()) →
      sa = true ∧ sc = true ∧ sia = true ∧ sv = true ∧
        (alg = types.SigAlg.SshEd25519 ∨ alg = types.SigAlg.SkSshEd25519)) ∧
    (∃ r, sig.evaluate_source_trust .Hardened sa rs sc sia alg sv it ttm = ok r) ∧
    sig.evaluate_source_trust .Hardened true false true true .SshEd25519 true false false =
      ok (core.result.Result.Ok ()) ∧
    sig.evaluate_source_trust .Hardened true false true true .Unknown true false false =
      ok (core.result.Result.Err types.CoreError.SignerAlgUnsupported) := by
  refine ⟨?_, source_trust_total _ _ _ _ _ _ _ _ _, ?_, ?_⟩
  · intro h
    obtain ⟨hsa, -, hsig, -⟩ := source_trust_ok h
    obtain ⟨hsc, halg, hsia, hsv⟩ := hsig (Or.inl rfl)
    refine ⟨hsa, hsc, hsia, hsv, ?_⟩
    cases alg <;> simp [sig.admit_sig_algorithm] at halg ⊢
  · simp [sig.evaluate_source_trust, sig.check_source_allowed, sig.signers_required,
      sig.check_signed_source, sig.check_signer_configured, sig.admit_sig_algorithm,
      sig.check_signer_in_allowlist, sig.check_signature_verified, sig.check_tag_commit_binding,
      try_branch_ok]
  · simp [sig.evaluate_source_trust, sig.check_source_allowed, sig.signers_required,
      sig.check_signed_source, sig.check_signer_configured, sig.admit_sig_algorithm,
      try_branch_ok, try_branch_err, from_residual_err]

/-! ## 19. `tag_signature_binds_selected_commit` -/

/-- A tag whose target does not match the selected commit is never admitted, under every
    posture and regardless of signature validity (`B14`). Controls: the same signed tag with a
    matching target is admitted, and the unsigned permissive path refuses the mismatch with
    `TagCommitBindingMismatch`. -/
theorem tag_signature_binds_selected_commit (p : types.Posture) (sa rs sc sia sv : Bool)
    (alg : types.SigAlg) :
    sig.evaluate_source_trust p sa rs sc sia alg sv true false ≠ ok (core.result.Result.Ok ()) ∧
    sig.evaluate_source_trust .Hardened true false true true .SshEd25519 true true true =
      ok (core.result.Result.Ok ()) ∧
    sig.evaluate_source_trust .Permissive true false false false .Unsigned false true false =
      ok (core.result.Result.Err types.CoreError.TagCommitBindingMismatch) := by
  refine ⟨?_, ?_, ?_⟩
  · intro h
    have := (source_trust_ok h).2.1 rfl
    simp at this
  · simp [sig.evaluate_source_trust, sig.check_source_allowed, sig.signers_required,
      sig.check_signed_source, sig.check_signer_configured, sig.admit_sig_algorithm,
      sig.check_signer_in_allowlist, sig.check_signature_verified, sig.check_tag_commit_binding,
      try_branch_ok]
  · simp [sig.evaluate_source_trust, sig.check_source_allowed, sig.signers_required,
      sig.check_optional_sig_alg, sig.check_unsigned_tag_target, try_branch_ok]

/-! ## 20. `signature_algorithm_no_fallback` -/

/-- `ReservedPq` and `Unknown` always fail `SignerAlgUnsupported` and never admit a source,
    for every posture, signer requirement, signer configuration, allowlist, verification and
    tag input (`HW-CORE-007`, no `require_signers` premise). When signers are not required an
    allowed source carrying such a signature fails exactly `SignerAlgUnsupported`. `Unsigned`
    never satisfies a signer requirement and `ClassicalWeak` never admits under `Hardened`.
    Controls: Ed25519 is admitted under every posture, `ClassicalWeak` under `Permissive`, and
    an unsigned permissive source without a tag is admitted. -/
theorem signature_algorithm_no_fallback (p : types.Posture) (sa rs sc sia sv it ttm : Bool) :
    sig.admit_sig_algorithm p .ReservedPq =
      ok (core.result.Result.Err types.CoreError.SignerAlgUnsupported) ∧
    sig.admit_sig_algorithm p .Unknown =
      ok (core.result.Result.Err types.CoreError.SignerAlgUnsupported) ∧
    sig.admit_sig_algorithm .Hardened .ClassicalWeak =
      ok (core.result.Result.Err types.CoreError.SignerAlgUnsupported) ∧
    sig.evaluate_source_trust p sa rs sc sia .ReservedPq sv it ttm ≠
      ok (core.result.Result.Ok ()) ∧
    sig.evaluate_source_trust p sa rs sc sia .Unknown sv it ttm ≠ ok (core.result.Result.Ok ()) ∧
    (sig.signers_required p rs = ok false →
      sig.evaluate_source_trust p true rs sc sia .ReservedPq sv it ttm =
        ok (core.result.Result.Err types.CoreError.SignerAlgUnsupported) ∧
      sig.evaluate_source_trust p true rs sc sia .Unknown sv it ttm =
        ok (core.result.Result.Err types.CoreError.SignerAlgUnsupported)) ∧
    sig.evaluate_source_trust .Permissive true false sc sia .ReservedPq sv it ttm =
      ok (core.result.Result.Err types.CoreError.SignerAlgUnsupported) ∧
    ((p = types.Posture.Hardened ∨ rs = true) →
      sig.evaluate_source_trust p sa rs sc sia .Unsigned sv it ttm ≠
        ok (core.result.Result.Ok ())) ∧
    sig.evaluate_source_trust .Hardened sa rs sc sia .ClassicalWeak sv it ttm ≠
      ok (core.result.Result.Ok ()) ∧
    sig.admit_sig_algorithm p .SshEd25519 = ok (core.result.Result.Ok ()) ∧
    sig.admit_sig_algorithm p .SkSshEd25519 = ok (core.result.Result.Ok ()) ∧
    sig.admit_sig_algorithm .Permissive .ClassicalWeak = ok (core.result.Result.Ok ()) ∧
    sig.evaluate_source_trust .Permissive true false false false .Unsigned false false false =
      ok (core.result.Result.Ok ()) := by
  have unsupported : ∀ q r, sig.signers_required q r = ok false →
      ∀ alg, (alg = types.SigAlg.ReservedPq ∨ alg = types.SigAlg.Unknown) →
      sig.evaluate_source_trust q true r sc sia alg sv it ttm =
        ok (core.result.Result.Err types.CoreError.SignerAlgUnsupported) := by
    intro q r hq alg halg
    rcases halg with rfl | rfl <;>
      simp [sig.evaluate_source_trust, sig.check_source_allowed, hq, sig.check_optional_sig_alg,
        sig.admit_sig_algorithm, try_branch_ok, try_branch_err, from_residual_err]
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · cases p <;> simp [sig.admit_sig_algorithm]
  · cases p <;> simp [sig.admit_sig_algorithm]
  · simp [sig.admit_sig_algorithm]
  · intro h
    have := (source_trust_ok h).2.2.2
    cases p <;> simp [sig.admit_sig_algorithm] at this
  · intro h
    have := (source_trust_ok h).2.2.2
    cases p <;> simp [sig.admit_sig_algorithm] at this
  · intro hq
    exact ⟨unsupported p rs hq _ (Or.inl rfl), unsupported p rs hq _ (Or.inr rfl)⟩
  · exact unsupported .Permissive false (by simp [sig.signers_required]) _ (Or.inl rfl)
  · intro hreq h
    have := ((source_trust_ok h).2.2.1 hreq).2.1
    cases p <;> simp [sig.admit_sig_algorithm] at this
  · intro h
    have := ((source_trust_ok h).2.2.1 (Or.inl rfl)).2.1
    simp [sig.admit_sig_algorithm] at this
  · cases p <;> simp [sig.admit_sig_algorithm]
  · cases p <;> simp [sig.admit_sig_algorithm]
  · simp [sig.admit_sig_algorithm]
  · simp [sig.evaluate_source_trust, sig.check_source_allowed, sig.signers_required,
      sig.check_optional_sig_alg, sig.check_unsigned_tag_target, try_branch_ok]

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

/-! ## 21. `resolve_same_repo_pin` -/

/-- An admitted same-repo member pin has the root's source and commit, and the closure is
    within `MAX_CLOSURE_NODES` / `MAX_CLOSURE_EDGES`; admission always terminates. Witnesses:
    a matching pin is admitted, a commit mismatch fails `SameRepoCommitMismatch`, and `257`
    nodes fail `ClosureBudgetExceeded`. -/
theorem resolve_same_repo_pin (same : Bool) (rs rc ms mc : Std.U64) (n e : Std.U32) :
    (resolve.admit_member_pin true rs rc ms mc n e = ok (core.result.Result.Ok ()) →
      rs = ms ∧ rc = mc ∧ n.val ≤ types.MAX_CLOSURE_NODES.val ∧
        e.val ≤ types.MAX_CLOSURE_EDGES.val) ∧
    (∃ r, resolve.admit_member_pin same rs rc ms mc n e = ok r) ∧
    resolve.admit_member_pin true 7#u64 9#u64 7#u64 9#u64 256#u32 1024#u32 =
      ok (core.result.Result.Ok ()) ∧
    resolve.admit_member_pin true 7#u64 9#u64 7#u64 8#u64 1#u32 1#u32 =
      ok (core.result.Result.Err types.CoreError.SameRepoCommitMismatch) ∧
    resolve.admit_member_pin false 7#u64 9#u64 7#u64 9#u64 257#u32 1#u32 =
      ok (core.result.Result.Err types.CoreError.ClosureBudgetExceeded) := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · intro h
    rw [member_pin_eq] at h
    by_cases hb : n.val ≤ types.MAX_CLOSURE_NODES.val ∧ e.val ≤ types.MAX_CLOSURE_EDGES.val
    · by_cases hp : rs = ms ∧ rc = mc
      · exact ⟨hp.1, hp.2, hb.1, hb.2⟩
      · simp [hb, hp] at h
    · simp [hb] at h
  · rw [member_pin_eq]
    exact ⟨_, rfl⟩
  · rw [member_pin_eq, max_nodes_val, max_edges_val]; simp +decide
  · rw [member_pin_eq, max_nodes_val, max_edges_val]; simp +decide
  · rw [member_pin_eq, max_nodes_val, max_edges_val]; simp +decide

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

private theorem path_eq (d : Std.U32) (a dd dot hb : Bool) :
    ident.path_confinement_step d a dd dot hb =
      if d.val ≤ 64 then
        (if a = true then ok (core.result.Result.Err types.CoreError.PathEscapeRefused)
        else if hb = true then ok (core.result.Result.Err types.CoreError.PathInvalidComponent)
        else if dd = true then ident.step_parent d
        else if dot = true then ok (core.result.Result.Ok d)
        else ident.step_child d)
      else ok (core.result.Result.Err types.CoreError.PathDepthExceeded) := by
  unfold ident.path_confinement_step ident.check_depth_bound
  simp only [gt_iff_lt, UScalar.lt_equiv, max_path_depth_val]
  by_cases hd : d.val ≤ 64
  · have hd' : ¬ 64 < d.val := by omega
    simp only [hd, hd', ↓reduceIte, bind_ok, try_branch_ok]
    cases a <;> cases hb <;>
      simp [ident.check_not_absolute, ident.check_component_bytes, try_branch_ok,
        try_branch_err, from_residual_err]
  · have hd' : 64 < d.val := by omega
    simp only [hd, hd', ↓reduceIte, bind_ok, try_branch_err, from_residual_err]

/-! ## 26. `path_confinement_step_safe` -/

/-- `path_confinement_step` refuses absolute components, components with a backslash or NUL,
    and `..` at depth `0`; every successful step stays within `MAX_PATH_DEPTH`; the step always
    terminates. `prefix_match_boundary` rejects a longer identifier whose next byte is not `/`.
    Witnesses: a child step from depth `0` reaches depth `1`, a child step at depth `64` fails
    `PathDepthExceeded`, and an exact or `/`-bounded prefix matches. -/
theorem path_confinement_step_safe (d d' : Std.U32) (a dd dot hb : Bool)
    (idl pl : Std.U32) (eqb : Bool) :
    (d.val ≤ types.MAX_PATH_DEPTH.val → ident.path_confinement_step d true dd dot hb =
      ok (core.result.Result.Err types.CoreError.PathEscapeRefused)) ∧
    (∀ x, ident.path_confinement_step d true dd dot hb ≠ ok (core.result.Result.Ok x)) ∧
    (∀ x, ident.path_confinement_step d a dd dot true ≠ ok (core.result.Result.Ok x)) ∧
    (∀ x, ident.path_confinement_step 0#u32 a true dot hb ≠ ok (core.result.Result.Ok x)) ∧
    ident.path_confinement_step 0#u32 false true dot false =
      ok (core.result.Result.Err types.CoreError.PathEscapeRefused) ∧
    (ident.path_confinement_step d a dd dot hb = ok (core.result.Result.Ok d') →
      d'.val ≤ types.MAX_PATH_DEPTH.val) ∧
    (∃ r, ident.path_confinement_step d a dd dot hb = ok r) ∧
    (idl.val > pl.val → ident.prefix_match_boundary idl pl eqb false = ok false) ∧
    ident.path_confinement_step 0#u32 false false false false = ok (core.result.Result.Ok 1#u32) ∧
    ident.path_confinement_step 64#u32 false false false false =
      ok (core.result.Result.Err types.CoreError.PathDepthExceeded) ∧
    ident.prefix_match_boundary 5#u32 5#u32 true false = ok true ∧
    ident.prefix_match_boundary 9#u32 5#u32 true true = ok true := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro hd
    rw [max_path_depth_val] at hd
    simp [path_eq, hd]
  · intro x
    by_cases hd : d.val ≤ 64 <;> simp [path_eq, hd]
  · intro x
    by_cases hd : d.val ≤ 64 <;> cases a <;> simp [path_eq, hd]
  · intro x
    rcases step_parent_cases 0#u32 with ⟨_, hp⟩ | ⟨hne, _⟩
    · cases a <;> cases hb <;> simp [path_eq, hp]
    · exact absurd (by decide) hne
  · rcases step_parent_cases 0#u32 with ⟨_, hp⟩ | ⟨hne, _⟩
    · simp [path_eq, hp]
    · exact absurd (by decide) hne
  · intro h
    rw [max_path_depth_val]
    rw [path_eq] at h
    by_cases hd : d.val ≤ 64
    · simp only [hd, ↓reduceIte] at h
      cases a <;> cases hb <;> cases dd <;> cases dot <;>
        simp only [Bool.false_eq_true, ↓reduceIte, Result.ok.injEq, reduceCtorEq,
          core.result.Result.Ok.injEq] at h
      · rcases step_child_cases d with ⟨_, hc⟩ | ⟨_, z, hz, hc⟩
        · rw [hc] at h; simp at h
        · rw [hc] at h; simp only [Result.ok.injEq, core.result.Result.Ok.injEq] at h
          subst h; omega
      · subst h; exact hd
      · rcases step_parent_cases d with ⟨_, hc⟩ | ⟨_, z, hz, hc⟩
        · rw [hc] at h; simp at h
        · rw [hc] at h; simp only [Result.ok.injEq, core.result.Result.Ok.injEq] at h
          subst h; omega
      · rcases step_parent_cases d with ⟨_, hc⟩ | ⟨_, z, hz, hc⟩
        · rw [hc] at h; simp at h
        · rw [hc] at h; simp only [Result.ok.injEq, core.result.Result.Ok.injEq] at h
          subst h; omega
    · simp [hd] at h
  · rw [path_eq]
    split_ifs
    all_goals first
      | exact ⟨_, rfl⟩
      | (rcases step_parent_cases d with ⟨_, hc⟩ | ⟨_, z, _, hc⟩ <;> exact ⟨_, hc⟩)
      | (rcases step_child_cases d with ⟨_, hc⟩ | ⟨_, z, _, hc⟩ <;> exact ⟨_, hc⟩)
  · intro hgt
    have hne : idl ≠ pl := fun hh => by subst hh; omega
    have hgt' : idl > pl := (UScalar.lt_equiv _ _).2 hgt
    unfold ident.prefix_match_boundary
    cases eqb <;> simp [hne, hgt']
  · have h0 : (0#u32 : Std.U32).val ≤ 64 := by decide
    rw [path_eq]
    simp only [h0, Bool.false_eq_true, ↓reduceIte]
    rcases step_child_cases 0#u32 with ⟨hge, _⟩ | ⟨_, z, hz, hc⟩
    · exact absurd hge (by decide)
    · rw [hc]
      have : z = 1#u32 := UScalar.eq_of_val_eq (by rw [hz]; decide)
      rw [this]
  · have h0 : (64#u32 : Std.U32).val ≤ 64 := by decide
    rw [path_eq]
    simp only [h0, Bool.false_eq_true, ↓reduceIte]
    rcases step_child_cases 64#u32 with ⟨_, hc⟩ | ⟨hlt, _⟩
    · exact hc
    · exact absurd hlt (by decide)
  · simp [ident.prefix_match_boundary]
  · simp +decide [ident.prefix_match_boundary]

/-! ## 27. `skill_guards_and_inert_sound` -/

/-- `check_skill_inert` refuses skills with commands or a build driver; a hard-excluded skill
    file is never admitted (`Ok true`) and fails `HardExcludedSkillPath` when required; a
    required, non-excluded file is always admitted; admission always terminates. Witnesses
    cover the producer/consumer selection path. -/
theorem skill_guards_and_inert_sound (cmd bd hx req pi pe ci ce : Bool) :
    skills.check_skill_inert true bd =
      ok (core.result.Result.Err types.CoreError.UnsupportedExecutableSkill) ∧
    skills.check_skill_inert cmd true =
      ok (core.result.Result.Err types.CoreError.UnsupportedExecutableSkill) ∧
    skills.check_skill_inert false false = ok (core.result.Result.Ok ()) ∧
    skills.decide_skill_file_admission true req pi pe ci ce ≠ ok (core.result.Result.Ok true) ∧
    skills.decide_skill_file_admission true true pi pe ci ce =
      ok (core.result.Result.Err types.CoreError.HardExcludedSkillPath) ∧
    skills.decide_skill_file_admission true false pi pe ci ce = ok (core.result.Result.Ok false) ∧
    skills.decide_skill_file_admission false true pi pe ci ce = ok (core.result.Result.Ok true) ∧
    (∃ r, skills.decide_skill_file_admission hx req pi pe ci ce = ok r) ∧
    skills.decide_skill_file_admission false false true false true false =
      ok (core.result.Result.Ok true) ∧
    skills.decide_skill_file_admission false false true false true true =
      ok (core.result.Result.Ok false) ∧
    skills.decide_skill_file_admission false false false false true false =
      ok (core.result.Result.Ok false) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · simp [skills.check_skill_inert]
  · cases cmd <;> simp [skills.check_skill_inert]
  · simp [skills.check_skill_inert]
  · cases req <;> simp [skills.decide_skill_file_admission, skills.decide_hard_excluded]
  · simp [skills.decide_skill_file_admission, skills.decide_hard_excluded]
  · simp [skills.decide_skill_file_admission, skills.decide_hard_excluded]
  · simp [skills.decide_skill_file_admission]
  · cases hx <;> cases req <;> cases pi <;> cases pe <;> cases ci <;> cases ce <;>
      simp [skills.decide_skill_file_admission, skills.decide_hard_excluded,
        skills.producer_selects, skills.consumer_selects]
  all_goals simp [skills.decide_skill_file_admission, skills.producer_selects,
    skills.consumer_selects]

/-! ## 27b. `component_byte_rejects_forbidden` -/

/-- A byte admitted by `is_valid_component_byte` is never `/`, `\\`, `:` or NUL, so a
    component containing a separator or a drive prefix such as `C:` carries a forbidden byte
    (`SPEC-021 §3`). Controls: `a`, `Z`, `0`, `-`, `_` and `.` are admitted. -/
theorem component_byte_rejects_forbidden (b : Std.U8) :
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
  have h47 : ident.is_valid_component_byte 47#u8 = ok false := by rfl
  have h92 : ident.is_valid_component_byte 92#u8 = ok false := by rfl
  have h58 : ident.is_valid_component_byte 58#u8 = ok false := by rfl
  have h0 : ident.is_valid_component_byte 0#u8 = ok false := by rfl
  refine ⟨?_, h47, h92, h58, h0, rfl, rfl, rfl, rfl, rfl, rfl⟩
  intro h
  refine ⟨?_, ?_, ?_, ?_⟩ <;> rintro rfl <;> simp_all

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

private theorem harness_eq (m : Std.U32) (h : types.Harness) :
    homes_txn.harness_effect_allowed m h =
      ok (if m.val ≤ 15 then
          (if (m &&& bitOf h) = 0#u32
            then core.result.Result.Err types.CoreError.HarnessDisabled
            else core.result.Result.Ok ())
        else core.result.Result.Err types.CoreError.UnsupportedHarness) := by
  unfold homes_txn.harness_effect_allowed homes_txn.check_mask_in_catalog
  simp only [gt_iff_lt, UScalar.lt_equiv, harness_all_val]
  by_cases hm : m.val ≤ 15
  · have hm' : ¬ 15 < m.val := by omega
    simp only [hm, hm', ↓reduceIte, bind_ok, try_branch_ok, harness_bit_lit, lift]
    split_ifs <;> rfl
  · have hm' : 15 < m.val := by omega
    simp only [hm, hm', ↓reduceIte, bind_ok, try_branch_err, from_residual_err]

/-! ## 28. `disabled_harness_no_effect` -/

/-- An allowed harness effect implies the enabled mask is inside the harness catalog and has
    the harness bit set; an all-zero mask disables every harness; the check always terminates.
    Witnesses: the full mask enables every harness, mask `1` disables `ClaudeCode`, and mask
    `16` is outside the catalog. -/
theorem disabled_harness_no_effect (m : Std.U32) (h : types.Harness) :
    (homes_txn.harness_effect_allowed m h = ok (core.result.Result.Ok ()) →
      m.val ≤ types.HARNESS_ALL_MASK.val ∧
        ∃ b, homes_txn.harness_bit h = ok b ∧ (m &&& b) ≠ 0#u32) ∧
    homes_txn.harness_effect_allowed 0#u32 h =
      ok (core.result.Result.Err types.CoreError.HarnessDisabled) ∧
    (∃ r, homes_txn.harness_effect_allowed m h = ok r) ∧
    homes_txn.harness_effect_allowed 15#u32 h = ok (core.result.Result.Ok ()) ∧
    homes_txn.harness_effect_allowed 1#u32 .ClaudeCode =
      ok (core.result.Result.Err types.CoreError.HarnessDisabled) ∧
    homes_txn.harness_effect_allowed 16#u32 h =
      ok (core.result.Result.Err types.CoreError.UnsupportedHarness) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro hok
    rw [harness_eq] at hok
    rw [harness_all_val]
    by_cases hm : m.val ≤ 15
    · by_cases hz : (m &&& bitOf h) = 0#u32
      · simp [hm, hz] at hok
      · exact ⟨hm, bitOf h, harness_bit_lit h, hz⟩
    · simp [hm] at hok
  · cases h <;> rw [harness_eq] <;> simp +decide
  · rw [harness_eq]
    exact ⟨_, rfl⟩
  · cases h <;> rw [harness_eq] <;> simp +decide
  · rw [harness_eq]; simp +decide
  · rw [harness_eq]; simp +decide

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

/-- A `StagedPublication` token is minted only from an admitted plan with a matching preimage,
    and every minted token records both facts (`HW-CORE-009`); minting always terminates.
    Witnesses: admitted+matching mints `{admitted, preimage_verified}`, a preimage mismatch
    fails `PublicationPreimageMismatch`, an unadmitted plan fails `PublicationNotAdmitted`. -/
theorem begin_staged_publication_requires_admission (a p : Bool)
    (tok : homes_txn.StagedPublication) :
    (homes_txn.begin_staged_publication a p = ok (core.result.Result.Ok tok) →
      a = true ∧ p = true ∧ tok.admitted = true ∧ tok.preimage_verified = true) ∧
    (∃ r, homes_txn.begin_staged_publication a p = ok r) ∧
    homes_txn.begin_staged_publication true true =
      ok (core.result.Result.Ok { admitted := true, preimage_verified := true }) ∧
    homes_txn.begin_staged_publication true false =
      ok (core.result.Result.Err types.CoreError.PublicationPreimageMismatch) ∧
    homes_txn.begin_staged_publication false p =
      ok (core.result.Result.Err types.CoreError.PublicationNotAdmitted) := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · intro h
    cases a <;> cases p <;> simp [homes_txn.begin_staged_publication] at h
    subst h
    simp
  · cases a <;> cases p <;> simp [homes_txn.begin_staged_publication]
  all_goals simp [homes_txn.begin_staged_publication]

/-! ## 30. `commit_staged_requires_verified_token` -/

/-- `commit_staged_publication` commits only a token that records admission and a verified
    preimage, and only when the preimage still matches; it always terminates. Witnesses: the
    minted token commits, a stale preimage fails `PublicationPreimageMismatch`, and a forged
    unadmitted token fails `PublicationNotAdmitted`. -/
theorem commit_staged_requires_verified_token (tok : homes_txn.StagedPublication) (p : Bool) :
    (homes_txn.commit_staged_publication tok p =
        ok (core.result.Result.Ok types.PublicationPhase.Committed) →
      tok.admitted = true ∧ tok.preimage_verified = true ∧ p = true) ∧
    (∃ r, homes_txn.commit_staged_publication tok p = ok r) ∧
    (do let r ← homes_txn.begin_staged_publication true true
        match r with
        | core.result.Result.Ok t => homes_txn.commit_staged_publication t true
        | core.result.Result.Err e => ok (core.result.Result.Err e)) =
      ok (core.result.Result.Ok types.PublicationPhase.Committed) ∧
    homes_txn.commit_staged_publication { admitted := true, preimage_verified := true } false =
      ok (core.result.Result.Err types.CoreError.PublicationPreimageMismatch) ∧
    homes_txn.commit_staged_publication { admitted := false, preimage_verified := true } p =
      ok (core.result.Result.Err types.CoreError.PublicationNotAdmitted) ∧
    homes_txn.commit_staged_publication { admitted := true, preimage_verified := false } true =
      ok (core.result.Result.Err types.CoreError.PublicationPreimageMismatch) := by
  rcases tok with ⟨ad, pv⟩
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
  · cases ad <;> cases pv <;> cases p <;> simp [homes_txn.commit_staged_publication]
  · cases ad <;> cases pv <;> cases p <;> simp [homes_txn.commit_staged_publication]
  all_goals simp [homes_txn.begin_staged_publication, homes_txn.commit_staged_publication]

/-! ## 31. `publication_requires_admission_and_recovery_idempotent` -/

/-- Publication begins only when admitted with a matching preimage; `commit_publication` never
    commits from `Planned` or `Recovered`; `recover_publication` is idempotent and maps every
    non-`Committed` phase to `Recovered` (never to `Committed`); all three always terminate.
    Witnesses: the `Staged → Committed` path and the preimage mismatch refusal. -/
theorem publication_requires_admission_and_recovery_idempotent (adm pm : Bool)
    (p q : types.PublicationPhase) :
    (homes_txn.begin_publication adm pm = ok (core.result.Result.Ok q) →
      adm = true ∧ pm = true ∧ q = types.PublicationPhase.Staged) ∧
    (¬ (adm = true ∧ pm = true) →
      ∃ e, homes_txn.begin_publication adm pm = ok (core.result.Result.Err e)) ∧
    (∃ r, homes_txn.begin_publication adm pm = ok r) ∧
    homes_txn.commit_publication .Planned pm =
      ok (core.result.Result.Err types.CoreError.PublicationNotAdmitted) ∧
    homes_txn.commit_publication .Recovered pm =
      ok (core.result.Result.Err types.CoreError.PublicationNotAdmitted) ∧
    (homes_txn.commit_publication p pm = ok (core.result.Result.Ok types.PublicationPhase.Committed) →
      p = types.PublicationPhase.Staged ∨ p = types.PublicationPhase.Committed) ∧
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
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · cases adm <;> cases pm <;> simp [begin_eq, eq_comm]
  · cases adm <;> cases pm <;> simp [begin_eq]
  · cases adm <;> cases pm <;> simp [begin_eq]
  · simp [homes_txn.commit_publication]
  · simp [homes_txn.commit_publication]
  · cases p <;> cases pm <;> simp [homes_txn.commit_publication]
  · cases p <;> cases pm <;> simp [homes_txn.commit_publication]
  · cases p <;> simp [homes_txn.recover_publication]
  · cases p <;> simp [homes_txn.recover_publication]
  · cases p <;> simp [homes_txn.recover_publication]
  all_goals simp [begin_eq, homes_txn.commit_publication, homes_txn.recover_publication]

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

private theorem skill_cap_eq (s : types.SkillCapabilitySet) (b : Std.U32) :
    skills.check_cap s b = ok (if (s.declared &&& b) ≠ 0#u32 ∨ (s.enforceable &&& b) ≠ 0#u32
      then .Ok () else .Err .SkillCapabilityDenied) := by
  simp only [skills.check_cap, lift, bind_ok]; split_ifs <;> simp_all

private theorem capability_ok {s : types.SkillCapabilitySet} {q : types.SkillExecRequest}
    (h : skills.evaluate_skill_capability s q = OK) :
    (1 ≤ q.timeout_seconds.val ∧ q.timeout_seconds.val ≤ 300 ∧
      q.timeout_seconds.val < q.provider_timeout_seconds.val ∧ 1 ≤ q.max_output_bytes.val ∧
      q.max_output_bytes.val ≤ 131072) ∧ q.isolated = true ∧ skills.check_caps s = OK := by
  simp only [skills.evaluate_skill_capability, skills.check_exec_bounds, skills.check_isolated,
    homes_txn.validate_provider_timeout, types.MAX_SKILL_OUTPUT_BYTES] at h
  split_ifs at h <;> simp [try_branch_ok, try_branch_err, from_residual_err] at h
  refine ⟨?_, ‹_›, h⟩
  simp [UScalar.le_equiv, UScalar.lt_equiv, UScalar.eq_equiv] at *; omega

private theorem caps_ok {s : types.SkillCapabilitySet} (h : skills.check_caps s = OK) :
    ∀ b ∈ [1#u32, 2#u32, 4#u32, 8#u32, 16#u32],
      (s.declared &&& b) ≠ 0#u32 ∨ (s.enforceable &&& b) ≠ 0#u32 := by
  simp only [skills.check_caps, skill_cap_eq, bind_ok] at h
  simp only [List.mem_cons, List.not_mem_nil, or_false, forall_eq_or_imp, forall_eq]
  split_ifs at h <;> simp [try_branch_ok, try_branch_err, from_residual_err] at h
  exact ⟨‹_›, ‹_›, ‹_›, ‹_›, ‹_›⟩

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

/-- T2 (`HW-CORE-011`): admission needs `Present`, an in-catalog mask with the mode's support bit
    and a verified source; it terminates. Witnesses: `sv = false` refuses, mask `8` closes. -/
theorem skill_admission_sound (m : types.SkillRuntimeMode) (h : types.ObservationKind)
    (a : Std.U32) (sv : Bool) :
    (m ≠ .Inert → skills.evaluate_skill_admission m h a sv = OK →
      h = .Present ∧ a.val ≤ 7 ∧ (∃ b, skills.support_bit m = ok b ∧ (a &&& b) ≠ 0#u32) ∧
        sv = true) ∧
    (∃ r, skills.evaluate_skill_admission m h a sv = ok r) ∧
    skills.evaluate_skill_admission .ScriptV1 .Present 1#u32 false = ERR .SignerNotAuthorized ∧
    skills.evaluate_skill_admission .ScriptV1 .Present 8#u32 true = ERR .EvidenceUnavailable := by
  refine ⟨fun hm hok => ?_, ?_, ?_, ?_⟩
  · rw [admission_eq _ _ _ _ hm] at hok
    cases h <;> split_ifs at hok with h1 h2 h3 <;> simp at hok
    simp [types.SKILL_SUPPORT_ALL_MASK] at h1
    exact ⟨rfl, by omega, ⟨supBit m, by cases m <;> rfl, h2⟩, h3⟩
  · cases m
    · exact ⟨.Ok (), by simp [skills.evaluate_skill_admission]⟩
    all_goals exact ⟨_, admission_eq _ _ _ _ (by simp)⟩
  all_goals rw [admission_eq _ _ _ _ (by simp)]; simp +decide [types.SKILL_SUPPORT_ALL_MASK]

/-- T3 (`HW-PROV-012`): `BuildGoV1` needs advertised bit `2`, `BuildCargoV1` bit `4`. Witnesses:
    Phase-1 mask `1` refuses both; control mask `2` admits `BuildGoV1` only. -/
theorem skill_build_requires_advertisement (a : Std.U32) (sv : Bool) :
    (∀ m b, (m, b) ∈ [(.BuildGoV1, 2#u32), (.BuildCargoV1, 4#u32)] → (a &&& b) = 0#u32 →
      a.val ≤ 7 → skills.evaluate_skill_admission m .Present a sv = ERR .UnsupportedExecutableSkill)
    ∧ (∀ w ∈ ([(.BuildGoV1, 1#u32, ERR .UnsupportedExecutableSkill),
        (.BuildCargoV1, 1#u32, ERR .UnsupportedExecutableSkill), (.BuildGoV1, 2#u32, OK),
        (.BuildCargoV1, 2#u32, ERR .UnsupportedExecutableSkill)] : List (_ × Std.U32 × _)),
      skills.evaluate_skill_admission w.1 .Present w.2.1 true = w.2.2) := by
  refine ⟨fun m b hmb hz ha => ?_, ?_⟩
  · simp only [List.mem_cons, Prod.mk.injEq, List.not_mem_nil, or_false] at hmb
    rcases hmb with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ <;> rw [admission_eq _ _ _ _ (by simp)] <;>
      simp [supBit, hz, types.SKILL_SUPPORT_ALL_MASK, show ¬ 7 < a.val by omega]
  simp only [List.mem_cons, List.not_mem_nil, or_false, forall_eq_or_imp, forall_eq]
  refine ⟨?_, ?_, ?_, ?_⟩ <;> rw [admission_eq _ _ _ _ (by simp)] <;>
    simp +decide [types.SKILL_SUPPORT_ALL_MASK]

/-- T4 (`HW-CORE-012`): an admitted request is isolated and declares or enforces each of the five
    capability bits. Witnesses: missing `filesystem`, `network` or isolation is denied. -/
theorem skill_capability_undeclared_enforced (s : types.SkillCapabilitySet)
    (q : types.SkillExecRequest) :
    (skills.evaluate_skill_capability s q = OK → q.isolated = true ∧
      ∀ b ∈ [1#u32, 2#u32, 4#u32, 8#u32, 16#u32],
        (s.declared &&& b) ≠ 0#u32 ∨ (s.enforceable &&& b) ≠ 0#u32) ∧
    (∀ w ∈ ([(⟨31#u32, 0#u32⟩, true, OK), (⟨0#u32, 31#u32⟩, true, OK),
        (⟨15#u32, 0#u32⟩, true, ERR .SkillCapabilityDenied),
        (⟨0#u32, 7#u32⟩, true, ERR .SkillCapabilityDenied),
        (⟨31#u32, 0#u32⟩, false, ERR .SkillCapabilityDenied)] : List (_ × Bool × _)),
      skills.evaluate_skill_capability w.1 ⟨30#u32, 31#u32, 1#u32, w.2.1⟩ = w.2.2) := by
  refine ⟨fun h => ⟨(capability_ok h).2.1, caps_ok (capability_ok h).2.2⟩, ?_⟩
  simp +decide [skills.evaluate_skill_capability, skills.check_exec_bounds,
    homes_txn.validate_provider_timeout, skills.check_isolated, skills.check_caps, skill_cap_eq,
    types.MAX_SKILL_OUTPUT_BYTES, try_branch_ok, try_branch_err, from_residual_err]

/-- T5 (`HW-PROV-011`): admitted bounds are `1 ≤ t ≤ 300`, `t < provider_t`, `1 ≤ out ≤ 0x20000`;
    `6 * out + 0x1000` fits the provider response cap. Witnesses pin each boundary both ways. -/
theorem skill_exec_bounds (s : types.SkillCapabilitySet) (q : types.SkillExecRequest) :
    (skills.evaluate_skill_capability s q = OK →
      1 ≤ q.timeout_seconds.val ∧ q.timeout_seconds.val ≤ 300 ∧
      q.timeout_seconds.val < q.provider_timeout_seconds.val ∧
      1 ≤ q.max_output_bytes.val ∧ q.max_output_bytes.val ≤ 131072) ∧
    6 * types.MAX_SKILL_OUTPUT_BYTES.val + 4096 ≤ types.MAX_PROVIDER_RESPONSE_BYTES.val ∧
    (∀ w ∈ ([(0#u32, 300#u32, 1#u32, ERR .ProviderTimeoutOutOfBounds), (1#u32, 2#u32, 1#u32, OK),
        (299#u32, 300#u32, 1#u32, OK), (300#u32, 300#u32, 1#u32, ERR .SkillExecBoundsExceeded),
        (301#u32, 302#u32, 1#u32, ERR .ProviderTimeoutOutOfBounds),
        (30#u32, 31#u32, 0#u32, ERR .SkillExecBoundsExceeded), (30#u32, 31#u32, 131072#u32, OK),
        (30#u32, 31#u32, 131073#u32, ERR .SkillExecBoundsExceeded)] : List (_ × _ × _ × _)),
      skills.evaluate_skill_capability ⟨31#u32, 0#u32⟩ ⟨w.1, w.2.1, w.2.2.1, true⟩ = w.2.2.2) := by
  refine ⟨fun h => (capability_ok h).1, by simp [types.MAX_SKILL_OUTPUT_BYTES, max_resp_val], ?_⟩
  simp +decide [skills.evaluate_skill_capability, skills.check_exec_bounds,
    homes_txn.validate_provider_timeout, skills.check_isolated, skills.check_caps, skill_cap_eq,
    types.MAX_SKILL_OUTPUT_BYTES, try_branch_ok, try_branch_err, from_residual_err]

/-- T6 (`HW-SKILL-003`): an admitted mode has none of the eight `0x0E5B` bits (set-id, sticky,
    group/other-w, any x). Witnesses: `0o600`, `0o644` admit; `0o700`, `0o755`, `0o664`,
    `0o646`, `0o4755` are refused. -/
theorem inert_file_mode_sound (m : Std.U32) :
    types.INERT_MODE_FORBIDDEN_MASK = 3675#u32 ∧
    (skills.check_inert_file_mode m = OK → ∀ b ∈ [2048#u32, 1024#u32, 512#u32, 64#u32, 16#u32,
      8#u32, 2#u32, 1#u32], (m &&& b) = 0#u32) ∧
    (∀ x ∈ [384#u32, 420#u32], skills.check_inert_file_mode x = OK) ∧
    (∀ x ∈ [448#u32, 493#u32, 436#u32, 422#u32, 2541#u32],
      skills.check_inert_file_mode x = ERR .UnsupportedExecutableSkill) := by
  refine ⟨by simp [types.INERT_MODE_FORBIDDEN_MASK], fun h b hb => ?_, ?_, ?_⟩
  · have hz : (m &&& 3675#u32) = 0#u32 := by
      by_contra hc
      simp [skills.check_inert_file_mode, types.INERT_MODE_FORBIDDEN_MASK, lift, hc] at h
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hb
    rcases hb with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
      exact and_sub_zero (by decide) hz
  all_goals simp +decide [skills.check_inert_file_mode, types.INERT_MODE_FORBIDDEN_MASK, lift]

end HaligwardCore.Proofs
