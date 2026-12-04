import HaligwardCore.HaligwardCore

/-!
Kernel-checked safety theorems over the Aeneas extraction of `haligward-core`
(`HaligwardCore.HaligwardCore`). Every theorem is stated directly over the extracted
definitions. Safety clauses conditioned on an `ok` result are paired with an unconditional
progress clause (`∃ r, f .. = ok r`) and concrete execution witnesses, so no safety clause
holds vacuously. Proofs use only `unfold`, `simp`, `decide`, `omega` and `cases`.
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

/-- Severity rank of a verdict kind, mirroring `verdict_rank`. -/
private def rk : types.VerdictKind → Nat
  | .Admit => 0
  | .Close => 1
  | .Refuse => 2

private theorem combine_eq (a b : types.Verdict) :
    verdict.combine_verdict a b = ok (if rk a.kind < rk b.kind then b else a) := by
  rcases a with ⟨ka, ca⟩
  rcases b with ⟨kb, cb⟩
  cases ka <;> cases kb <;> simp +decide [verdict.combine_verdict, verdict.verdict_rank, rk]

/-! ## 1. `verdict_combine_assoc` -/

/-- `combine_verdict` is associative (as a `Result` computation). -/
theorem verdict_combine_assoc (a b c : types.Verdict) :
    (do let ab ← verdict.combine_verdict a b; verdict.combine_verdict ab c) =
      (do let bc ← verdict.combine_verdict b c; verdict.combine_verdict a bc) := by
  simp only [combine_eq, bind_ok]
  rcases a with ⟨ka, ca⟩
  rcases b with ⟨kb, cb⟩
  rcases c with ⟨kc, cc⟩
  cases ka <;> cases kb <;> cases kc <;> simp [rk]

/-! ## 2. `verdict_combine_idem` -/

/-- `combine_verdict v v = ok v` for every verdict. -/
theorem verdict_combine_idem (v : types.Verdict) : verdict.combine_verdict v v = ok v := by
  rw [combine_eq]
  simp

/-! ## 3. `verdict_admit_identity` -/

/-- `verdict_admit` is a right identity for every verdict and a left identity for every verdict
    except a non-canonical `Admit` (whose code differs from `VERDICT_ADMIT_CODE`); the last
    clause records that exact limit. -/
theorem verdict_admit_identity (v : types.Verdict) (c : Std.U16) :
    verdict.verdict_admit =
      ok { kind := types.VerdictKind.Admit, code := types.VERDICT_ADMIT_CODE } ∧
    (do let a ← verdict.verdict_admit; verdict.combine_verdict v a) = ok v ∧
    ((v.kind ≠ types.VerdictKind.Admit ∨
        v = { kind := types.VerdictKind.Admit, code := types.VERDICT_ADMIT_CODE }) →
      (do let a ← verdict.verdict_admit; verdict.combine_verdict a v) = ok v) ∧
    (do let a ← verdict.verdict_admit
        verdict.combine_verdict a { kind := types.VerdictKind.Admit, code := c }) =
      ok { kind := types.VerdictKind.Admit, code := types.VERDICT_ADMIT_CODE } := by
  refine ⟨rfl, ?_, ?_, ?_⟩
  · simp only [verdict.verdict_admit, bind_ok, combine_eq]
    rcases v with ⟨k, cv⟩
    cases k <;> simp [rk]
  · intro h
    simp only [verdict.verdict_admit, bind_ok, combine_eq]
    rcases v with ⟨k, cv⟩
    cases k <;> simp_all [rk]
  · simp [verdict.verdict_admit, combine_eq, rk]

/-! ## 4. `verdict_refuse_absorbing` -/

/-- A `Refuse` verdict absorbs `Admit` and `Close` on both sides, and every combination with a
    `Refuse` operand is a `Refuse`. -/
theorem verdict_refuse_absorbing (r v : types.Verdict) (hr : r.kind = types.VerdictKind.Refuse) :
    ((v.kind = types.VerdictKind.Admit ∨ v.kind = types.VerdictKind.Close) →
      verdict.combine_verdict r v = ok r ∧ verdict.combine_verdict v r = ok r) ∧
    (∃ w, verdict.combine_verdict r v = ok w ∧ w.kind = types.VerdictKind.Refuse) ∧
    (∃ w, verdict.combine_verdict v r = ok w ∧ w.kind = types.VerdictKind.Refuse) := by
  rcases r with ⟨kr, cr⟩
  rcases v with ⟨k, cv⟩
  simp only at hr
  subst hr
  cases k <;> simp [combine_eq, rk]

/-! ## 5. `verdict_close_never_admits` -/

/-- Combining a `Close` verdict with any verdict, on either side, never permits the effect;
    the last clause is the positive control that a canonical `Admit` does permit it. -/
theorem verdict_close_never_admits (c v : types.Verdict) (hc : c.kind = types.VerdictKind.Close) :
    (do let w ← verdict.combine_verdict c v; verdict.verdict_permits_effect w) = ok false ∧
    (do let w ← verdict.combine_verdict v c; verdict.verdict_permits_effect w) = ok false ∧
    (do let a ← verdict.verdict_admit; verdict.verdict_permits_effect a) = ok true := by
  rcases c with ⟨kc, cc⟩
  rcases v with ⟨k, cv⟩
  simp only at hc
  subst hc
  refine ⟨?_, ?_, ?_⟩ <;> cases k <;>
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
      ok { kind := types.VerdictKind.Admit, code := types.VERDICT_ADMIT_CODE } ∧
    verdict.require_two_observations .Present .Absent =
      ok { kind := types.VerdictKind.Close, code := 1547#u16 } ∧
    verdict.require_two_observations .Unavailable .Present =
      ok { kind := types.VerdictKind.Close, code := 1547#u16 } := by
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

/-! ## 17. `dry_run_matches_apply` -/

/-- A dry-run knob edit returns exactly the apply result for every input (`B7`). Witnesses show
    the shared result is non-trivial: a locked edit fails `LockedBySystem` and an unlocked
    `v1` profile edit succeeds at `v1`. -/
theorem dry_run_matches_apply (k : types.KnobKind) (cur : Std.U16) (locked dry : Bool) :
    knob.validate_knob_edit k cur locked true = knob.validate_knob_edit k cur locked false ∧
    knob.validate_knob_edit k cur true dry =
      ok (core.result.Result.Err types.CoreError.LockedBySystem) ∧
    knob.validate_knob_edit .CurrentProfile types.SCHEMA_V1 false dry =
      ok (core.result.Result.Ok types.SCHEMA_V1) := by
  refine ⟨rfl, ?_, ?_⟩
  · simp [knob.validate_knob_edit, knob.check_not_locked, try_branch_err, from_residual_err]
  · simp only [knob.validate_knob_edit, knob.check_not_locked, Bool.false_eq_true,
      ↓reduceIte, bind_ok, try_branch_ok]
    rw [promote_eq _ _ types.SCHEMA_V1 (by simp [knob.knob_min_schema]), schema_v1_val]
    simp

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

private theorem source_trust_ok {p : types.Posture} {sa rs sc sia sv it ttm : Bool}
    {alg : types.SigAlg}
    (h : sig.evaluate_source_trust p sa rs sc sia alg sv it ttm = ok (core.result.Result.Ok ())) :
    sa = true ∧ (it = true → ttm = true) ∧
      ((p = types.Posture.Hardened ∨ rs = true) →
        sc = true ∧ sig.admit_sig_algorithm p alg = ok (core.result.Result.Ok ()) ∧ sia = true ∧
          sv = true) := by
  unfold sig.evaluate_source_trust at h
  cases sa
  · simp [sig.check_source_allowed, try_branch_err, from_residual_err] at h
  · simp only [sig.check_source_allowed, ↓reduceIte, bind_ok, try_branch_ok] at h
    obtain ⟨b, hb, hbh, hbr⟩ := signers_required_exists p rs
    rw [hb, bind_ok] at h
    cases b
    · simp only [Bool.false_eq_true, ↓reduceIte] at h
      refine ⟨rfl, ?_, ?_⟩
      · intro hit
        subst hit
        cases ttm <;> simp [sig.check_unsigned_tag_target] at h ⊢
      · intro hc
        rcases hc with hc | hc
        · exact absurd (hbh hc) (by simp)
        · exact absurd (hbr hc) (by simp)
    · simp only [↓reduceIte] at h
      have hs := signed_source_ok h
      exact ⟨rfl, hs.2.2.2.2, fun _ => ⟨hs.1, hs.2.1, hs.2.2.1, hs.2.2.2.1⟩⟩

private theorem source_trust_total (p : types.Posture) (sa rs sc sia sv it ttm : Bool)
    (alg : types.SigAlg) : ∃ r, sig.evaluate_source_trust p sa rs sc sia alg sv it ttm = ok r := by
  unfold sig.evaluate_source_trust
  cases sa
  · simp [sig.check_source_allowed, try_branch_err, from_residual_err]
  · simp only [sig.check_source_allowed, ↓reduceIte, bind_ok, try_branch_ok]
    obtain ⟨b, hb, -, -⟩ := signers_required_exists p rs
    rw [hb, bind_ok]
    cases b
    · cases it <;> cases ttm <;> simp [sig.check_unsigned_tag_target]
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
    obtain ⟨hsa, -, hsig⟩ := source_trust_ok h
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
    sig.evaluate_source_trust .Permissive true false false false .Unknown false true false =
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
      sig.check_unsigned_tag_target, try_branch_ok]

/-! ## 20. `signature_algorithm_no_fallback` -/

/-- `ReservedPq` and `Unknown` always fail `SignerAlgUnsupported` under every posture, and
    `ClassicalWeak` fails under `Hardened`; whenever signers are required (always under
    `Hardened`) such an algorithm never admits a source. Controls: Ed25519 is admitted under
    every posture and `ClassicalWeak` under `Permissive`. -/
theorem signature_algorithm_no_fallback (p : types.Posture) (sa rs sc sia sv it ttm : Bool) :
    sig.admit_sig_algorithm p .ReservedPq =
      ok (core.result.Result.Err types.CoreError.SignerAlgUnsupported) ∧
    sig.admit_sig_algorithm p .Unknown =
      ok (core.result.Result.Err types.CoreError.SignerAlgUnsupported) ∧
    sig.admit_sig_algorithm .Hardened .ClassicalWeak =
      ok (core.result.Result.Err types.CoreError.SignerAlgUnsupported) ∧
    ((p = types.Posture.Hardened ∨ rs = true) →
      sig.evaluate_source_trust p sa rs sc sia .ReservedPq sv it ttm ≠
        ok (core.result.Result.Ok ()) ∧
      sig.evaluate_source_trust p sa rs sc sia .Unknown sv it ttm ≠
        ok (core.result.Result.Ok ())) ∧
    sig.evaluate_source_trust .Hardened sa rs sc sia .ClassicalWeak sv it ttm ≠
      ok (core.result.Result.Ok ()) ∧
    sig.admit_sig_algorithm p .SshEd25519 = ok (core.result.Result.Ok ()) ∧
    sig.admit_sig_algorithm p .SkSshEd25519 = ok (core.result.Result.Ok ()) ∧
    sig.admit_sig_algorithm .Permissive .ClassicalWeak = ok (core.result.Result.Ok ()) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · cases p <;> simp [sig.admit_sig_algorithm]
  · cases p <;> simp [sig.admit_sig_algorithm]
  · simp [sig.admit_sig_algorithm]
  · intro hreq
    refine ⟨fun h => ?_, fun h => ?_⟩ <;>
    · have := ((source_trust_ok h).2.2 hreq).2.1
      cases p <;> simp [sig.admit_sig_algorithm] at this
  · intro h
    have := ((source_trust_ok h).2.2 (Or.inl rfl)).2.1
    simp [sig.admit_sig_algorithm] at this
  · cases p <;> simp [sig.admit_sig_algorithm]
  · cases p <;> simp [sig.admit_sig_algorithm]
  · simp [sig.admit_sig_algorithm]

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

private theorem ascending_exists (w : types.WinnerRule) (p : types.PlacementRule) :
    ∃ asc, order.emitted_ascending w p = ok asc := by
  cases w <;> cases p <;> simp [order.emitted_ascending]

/-! ## 23. `emitted_order_weight_correct` -/

/-- When the weights differ, `compare_emitted_members` orders strictly by weight in the
    direction given by `emitted_ascending winner placement`, never returns `Equal`, and ignores
    the topological indices. Witnesses cover both directions for the same pair. -/
theorem emitted_order_weight_correct (wa wb : Std.I64) (ta tb ta' tb' : Std.U32)
    (w : types.WinnerRule) (p : types.PlacementRule) :
    (∃ asc, order.emitted_ascending w p = ok asc) ∧
    (wa ≠ wb → ∀ asc, order.emitted_ascending w p = ok asc →
      order.compare_emitted_members wa ta wb tb w p =
        ok (if (asc = true ∧ wa.val < wb.val) ∨ (asc = false ∧ wb.val < wa.val)
          then types.OrderCmp.Less else types.OrderCmp.Greater)) ∧
    (wa ≠ wb → order.compare_emitted_members wa ta wb tb w p =
      order.compare_emitted_members wa ta' wb tb' w p) ∧
    order.emitted_ascending .HigherWeight .WinnerLast = ok true ∧
    order.compare_emitted_members 5#i64 0#u32 3#i64 9#u32 .HigherWeight .WinnerLast =
      ok types.OrderCmp.Greater ∧
    order.compare_emitted_members 5#i64 0#u32 3#i64 9#u32 .HigherWeight .WinnerFirst =
      ok types.OrderCmp.Less := by
  refine ⟨ascending_exists w p, ?_, ?_, ?_, ?_, ?_⟩
  · intro hne asc hasc
    have hv : wa.val ≠ wb.val := fun hh => hne (IScalar.eq_of_val_eq hh)
    unfold order.compare_emitted_members
    simp only [hne, ↓reduceIte, hasc, bind_ok]
    cases asc <;>
      simp only [Bool.true_eq_false, Bool.false_eq_true, true_and, false_and, or_false,
        false_or, ↓reduceIte, cmp_i64_eq] <;>
      split_ifs <;> first | rfl | omega
  · intro hne
    unfold order.compare_emitted_members
    simp only [hne, ↓reduceIte]
  · simp [order.emitted_ascending]
  · simp +decide [order.compare_emitted_members, order.emitted_ascending, cmp_i64_eq]
  · simp +decide [order.compare_emitted_members, order.emitted_ascending, cmp_i64_eq]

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

/-! ## 29. `publication_requires_admission_and_recovery_idempotent` -/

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
  · cases adm <;> cases pm <;> simp [homes_txn.begin_publication, eq_comm]
  · cases adm <;> cases pm <;> simp [homes_txn.begin_publication]
  · cases adm <;> cases pm <;> simp [homes_txn.begin_publication]
  · simp [homes_txn.commit_publication]
  · simp [homes_txn.commit_publication]
  · cases p <;> cases pm <;> simp [homes_txn.commit_publication]
  · cases p <;> cases pm <;> simp [homes_txn.commit_publication]
  · cases p <;> simp [homes_txn.recover_publication]
  · cases p <;> simp [homes_txn.recover_publication]
  · cases p <;> simp [homes_txn.recover_publication]
  all_goals simp [homes_txn.begin_publication, homes_txn.commit_publication,
    homes_txn.recover_publication]

end HaligwardCore.Proofs
