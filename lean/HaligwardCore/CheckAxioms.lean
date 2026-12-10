import Lean
import HaligwardCore.Proofs

/-!
Kernel hygiene gate for the `HaligwardCore` library.

The build fails unless:

1. every owned declaration — each constant named under `HaligwardCore` or `haligward_core`
   (the Aeneas extraction), or originating in an owned module, public or private, generated or
   proved — is safe and reaches only the axioms `{propext, Classical.choice, Quot.sound}`
   through its type, value, constructors and recursor rules. Any other axiom in that closure is
   rejected: a custom axiom, `sorryAx`, the auxiliary axiom this toolchain records for
   `native_decide`, and `Lean.ofReduceBool` / `Lean.trustCompiler` where a toolchain has them;
2. every obligation in `requiredTheorems` exists as a kernel theorem, and every public theorem
   of `HaligwardCore.Proofs` is registered there (two-way coverage);
3. control plants prove the audit is not vacuous: an unlisted `sorry` theorem, a private
   `sorry` theorem, a custom axiom, an `unsafe` definition, an owned theorem reaching an
   external axiom and (when present) an
   `ofReduceBool` / `trustCompiler` dependency, each added to a throw-away copy of the
   environment, must be reported.
-/

namespace HaligwardCore.CheckAxioms

open Lean

/-- The only axioms an owned declaration may reach: Lean 4's standard foundations. -/
def allowedAxioms : List Name :=
  [``propext, ``Classical.choice, ``Quot.sound]

/-- Modules whose declarations are audited whatever their names. -/
def ownedModules : List Name :=
  [`HaligwardCore.HaligwardCore, `HaligwardCore.Proofs, `HaligwardCore.CheckAxioms]

/-- Root namespaces of owned declarations: proofs and gate, and the Aeneas extraction. -/
def ownedRoots : List Name :=
  [`HaligwardCore, `haligward_core]

/-- Required safety obligations; each must be a kernel theorem. -/
def requiredTheorems : List Name :=
  [ ``HaligwardCore.Proofs.verdict_combine_assoc
  , ``HaligwardCore.Proofs.verdict_combine_idem
  , ``HaligwardCore.Proofs.verdict_admit_identity
  , ``HaligwardCore.Proofs.verdict_refuse_absorbing
  , ``HaligwardCore.Proofs.verdict_close_never_admits
  , ``HaligwardCore.Proofs.admit_requires_complete_evidence
  , ``HaligwardCore.Proofs.core_error_verdict_kind_sound
  , ``HaligwardCore.Proofs.core_error_code_pinned_and_injective
  , ``HaligwardCore.Proofs.locked_policy_dominates
  , ``HaligwardCore.Proofs.hardened_floor_no_weakening
  , ``HaligwardCore.Proofs.no_env_downgrade
  , ``HaligwardCore.Proofs.system_policy_gate_soundness
  , ``HaligwardCore.Proofs.provider_overflow_closes
  , ``HaligwardCore.Proofs.startup_verification_hardened_complete
  , ``HaligwardCore.Proofs.supported_config_schema_parse_iff
  , ``HaligwardCore.Proofs.knob_min_schema_pinned
  , ``HaligwardCore.Proofs.config_schema_monotone
  , ``HaligwardCore.Proofs.system_schema_v12_admitted
  , ``HaligwardCore.Proofs.waiver_hash_version_v11_v12_admitted
  , ``HaligwardCore.Proofs.isolation_default_star_unlocked
  , ``HaligwardCore.Proofs.dry_run_matches_apply
  , ``HaligwardCore.Proofs.knob_edit_progress
  , ``HaligwardCore.Proofs.tag_commit_binding_iff
  , ``HaligwardCore.Proofs.source_admit_authorized
  , ``HaligwardCore.Proofs.tag_signature_binds_selected_commit
  , ``HaligwardCore.Proofs.signature_algorithm_no_fallback
  , ``HaligwardCore.Proofs.same_repo_edge_iff
  , ``HaligwardCore.Proofs.closure_budget_iff
  , ``HaligwardCore.Proofs.resolve_same_repo_pin
  , ``HaligwardCore.Proofs.resolve_cycle_and_weights_refused
  , ``HaligwardCore.Proofs.emitted_order_weight_correct
  , ``HaligwardCore.Proofs.emitted_order_equal_weight_topo_stable
  , ``HaligwardCore.Proofs.ccj_bounds_sound
  , ``HaligwardCore.Proofs.path_confinement_step_safe
  , ``HaligwardCore.Proofs.skill_guards_and_inert_sound
  , ``HaligwardCore.Proofs.host_byte_admitted_iff
  , ``HaligwardCore.Proofs.component_byte_rejects_forbidden
  , ``HaligwardCore.Proofs.canonical_length_iff
  , ``HaligwardCore.Proofs.repo_rel_component_sound
  , ``HaligwardCore.Proofs.provider_timeout_bounds
  , ``HaligwardCore.Proofs.locked_override_sound
  , ``HaligwardCore.Proofs.harness_from_index_iff
  , ``HaligwardCore.Proofs.harness_mask_parse_iff
  , ``HaligwardCore.Proofs.disabled_harness_no_effect
  , ``HaligwardCore.Proofs.lock_schema_readable_iff
  , ``HaligwardCore.Proofs.marker_schema_readable_iff
  , ``HaligwardCore.Proofs.begin_staged_publication_requires_admission
  , ``HaligwardCore.Proofs.commit_staged_requires_verified_token
  , ``HaligwardCore.Proofs.publication_requires_admission_and_recovery_idempotent
  , ``HaligwardCore.Proofs.required_file_present_iff
  , ``HaligwardCore.Proofs.codex_skill_bounds_iff
  , ``HaligwardCore.Proofs.skill_capability_set_parse_iff
  , ``HaligwardCore.Proofs.skill_default_refuses_exec
  , ``HaligwardCore.Proofs.skill_admission_sound
  , ``HaligwardCore.Proofs.skill_build_requires_advertisement
  , ``HaligwardCore.Proofs.skill_capability_undeclared_enforced
  , ``HaligwardCore.Proofs.skill_exec_bounds
  , ``HaligwardCore.Proofs.inert_file_mode_sound
  ]

/-- Whether `declName` is owned: its user-facing root is an owned namespace (this also covers
    private names) or it originates in an owned module. -/
def isOwned (env : Environment) (declName : Name) : Bool :=
  let user := (privateToUserName? declName).getD declName
  ownedRoots.contains user.getRoot ||
    match env.getModuleIdxFor? declName with
    | some idx => ownedModules.contains (env.header.moduleNames[idx.toNat]!)
    | none => false

/-- Constants referenced directly by a declaration: its type, its value (definitions, theorems,
    opaques), the constructors of an inductive, the inductive of a constructor and the right-hand
    sides of recursor rules. -/
def directDeps (info : ConstantInfo) : Array Name :=
  let deps := info.type.getUsedConstants
  match info with
  | .defnInfo v => deps ++ v.value.getUsedConstants
  | .thmInfo v => deps ++ v.value.getUsedConstants
  | .opaqueInfo v => deps ++ v.value.getUsedConstants
  | .inductInfo v => deps ++ v.ctors.toArray
  | .ctorInfo v => deps.push v.induct
  | .recInfo v => v.rules.foldl (fun acc rule => acc ++ rule.rhs.getUsedConstants) deps
  | _ => deps

/-- Result of auditing an environment. -/
structure Audit where
  /-- Every owned declaration that was scanned. -/
  owned : Array Name
  /-- `(axiom, owned root that first reached it)` for every axiom outside `allowedAxioms`. -/
  forbidden : Array (Name × Name)
  /-- Owned, non-compiler-generated declarations marked `unsafe` (Lean's own
      `implemented_by` helpers such as `T.ctorIdx._impl` are internal names and invisible to
      the kernel, which never lets a safe declaration depend on an unsafe one). -/
  unsafeDecls : Array Name

/-- Audit every owned declaration of `env` with one shared traversal of its dependency closure.
    Fails on a constant that the environment does not contain. -/
def auditEnv (env : Environment) : Except String Audit := Id.run do
  let owned := env.constants.fold
    (fun acc declName _ => if isOwned env declName then acc.push declName else acc) #[]
  let mut visited : NameSet := {}
  let mut forbidden : Array (Name × Name) := #[]
  let mut unsafeDecls : Array Name := #[]
  for root in owned do
    match env.find? root with
    | some info =>
      if info.isUnsafe && !root.isInternal then unsafeDecls := unsafeDecls.push root
    | none => return .error s!"owned constant {root} has no declaration"
    let mut stack : Array Name := #[root]
    while !stack.isEmpty do
      let c := stack.back!
      stack := stack.pop
      if visited.contains c then continue
      visited := visited.insert c
      match env.find? c with
      | none => return .error s!"unknown constant {c} reached from {root}"
      | some info =>
        if info matches .axiomInfo _ then
          if !allowedAxioms.contains c then forbidden := forbidden.push (c, root)
        stack := stack ++ directDeps info
  return .ok { owned, forbidden, unsafeDecls }

/-- Audit the current environment and fail with every violation. -/
def requireClean : CoreM Audit := do
  match auditEnv (← getEnv) with
  | .error msg => throwError msg
  | .ok audit =>
    for (ax, root) in audit.forbidden do
      logError m!"FORBIDDEN AXIOM {ax} reached from owned declaration {root}"
    for decl in audit.unsafeDecls do
      logError m!"UNSAFE owned declaration {decl}"
    unless audit.forbidden.isEmpty && audit.unsafeDecls.isEmpty do
      throwError "CheckAxioms: owned namespace is not clean"
    return audit

/-- A closed theorem declaration used as a control plant. -/
def plantThm (declName : Name) (ty val : Expr) : Declaration :=
  .thmDecl ⟨⟨declName, [], ty⟩, val, [declName]⟩

/-- Add `plants` (the last named `root`) to a throw-away copy of the environment and require that the
    audit scans it and reports the forbidden axiom `expected`, or, for `expected = none`, reports
    `root` as unsafe. The clean audit has no violations, so any report comes from the plant. -/
def requireCaught (label : String) (plants : List Declaration) (root : Name)
    (expected : Option Name) :
    CoreM Unit := do
  let caught ← withoutModifyingEnv do
    -- Kernel-checked insertion without the elaborator's "declaration uses `sorry`" warning.
    for plant in plants do
      match (← getEnv).addDeclCore 0 (← read).maxRecDepth.toUSize plant none with
      | .ok env' => setEnv env'
      | .error e => throwKernelException e
    match auditEnv (← getEnv) with
    | .error msg => throwError "control {label}: audit failed to run: {msg}"
    | .ok audit =>
      unless audit.owned.contains root do
        throwError "control {label}: plant {root} was not scanned"
      return match expected with
        | some ax => audit.forbidden.any (·.1 == ax)
        | none => audit.unsafeDecls.contains root
  unless caught do
    throwError "control {label}: plant {root} was NOT reported"

#eval show CoreM Unit from do
  let env ← getEnv
  -- Required obligations exist as kernel theorems.
  for thm in requiredTheorems do
    match env.find? thm with
    | some (.thmInfo _) => pure ()
    | some _ => throwError "required obligation {thm} is not a theorem"
    | none => throwError "required obligation {thm} is missing"
  -- The whole owned namespace is clean.
  let audit ← requireClean
  -- Every public theorem of `HaligwardCore.Proofs` is a registered obligation.
  for decl in audit.owned do
    if decl.getPrefix == `HaligwardCore.Proofs && !decl.isInternal && !isPrivateName decl then
      if let some (.thmInfo _) := env.find? decl then
        unless requiredTheorems.contains decl do
          throwError "public theorem {decl} is not registered in requiredTheorems"
  -- The scan covers the extraction, the proofs and private helpers.
  unless audit.owned.contains ``haligward_core.verdict.combine_verdict &&
      audit.owned.contains ``HaligwardCore.Proofs.verdict_admit_identity &&
      audit.owned.any isPrivateName do
    throwError "audit scope is incomplete"
  -- Control plants: each known violation must be reported.
  let falseTy := mkConst ``False
  -- The elaborator's own placeholder term for an unfinished proof of `False`.
  let holeVal ← (Meta.mkSorry falseTy true).run'
  let holeAx := holeVal.getAppFn.constName!
  let hole := `HaligwardCore.Proofs.controlHole
  requireCaught "unlisted sorry theorem" [plantThm hole falseTy holeVal] hole
    (some holeAx)
  let privHole := mkPrivateName env `HaligwardCore.Proofs.controlPrivateHole
  requireCaught "private sorry theorem" [plantThm privHole falseTy holeVal]
    privHole (some holeAx)
  let customAx := `haligward_core.controlAxiom
  requireCaught "custom axiom" [.axiomDecl ⟨⟨customAx, [], falseTy⟩, false⟩]
    customAx (some customAx)
  let unsafeDef := `HaligwardCore.Proofs.controlUnsafe
  requireCaught "unsafe definition"
    [.defnDecl ⟨⟨unsafeDef, [], mkConst ``Nat⟩, mkNatLit 0, .abbrev, default, [unsafeDef]⟩]
    unsafeDef none
  -- An owned theorem that reaches an axiom declared outside the owned namespace, the shape of
  -- the auxiliary axiom this toolchain records for a compiler-evaluated proof.
  let external := `ControlExternal.compilerTrust
  let viaExternal := `HaligwardCore.Proofs.controlViaExternal
  requireCaught "external axiom via owned theorem"
    [.axiomDecl ⟨⟨external, [], mkConst ``True⟩, false⟩,
     plantThm viaExternal (mkConst ``True) (mkConst external)]
    viaExternal (some external)
  -- Compiler-trust axioms of other toolchains are covered whenever they exist.
  let mut legacy := 0
  for trusted in [`Lean.ofReduceBool, `Lean.trustCompiler] do
    if let some info := env.find? trusted then
      let plant := `HaligwardCore.Proofs.controlTrusted ++ trusted
      requireCaught s!"{trusted} dependency"
        [plantThm plant (mkConst ``True)
          (mkApp (mkLambda `h .default info.type (mkConst ``True.intro)) (mkConst trusted))]
        plant (some trusted)
      legacy := legacy + 1
  logInfo m!"CheckAxioms: {audit.owned.size} owned declarations reach only standard axioms; \
    {requiredTheorems.length} required theorems present; {(5 + legacy : Nat)} control plants caught"

end HaligwardCore.CheckAxioms
