<!-- axiloom-spec-sync: key=PROOF-001 type=proof state=accepted rev_no=1 rev_id=rev_nfcqt7putxxgzwj6o7tqw2466e -->

> **Key:** `PROOF-001` · **Type:** `proof` · **State:** `accepted` · **Support:** `unsupported` · **Revision:** `r1` (`rev_nfcqt7putxxgzwj6o7tqw2466e`)
> **Grounded On:** [FSPEC-001](./FSPEC-001.md)

# PROOF-001: Machine-Checked Lean 4 Proof Suite for `haligward-core` (`FSPEC-001`)

## 1. Scope & Extraction Pipeline
`PROOF-001` certifies all 61 pure invariants of `FSPEC-001` (`HW-FCORE-001..061`) directly over the Aeneas-extracted Lean 4 translation of `crates/haligward-core` (`--no-default-features --locked`).

- **Extracted Source:** `lean/HaligwardCore/HaligwardCore.lean` (167/167 transparent definitions, zero opaque items, zero drift verified by `rust-test 0.2.0 proof-tree` Step B).
- **Proof Module:** `lean/HaligwardCore/Proofs.lean` (58 registered public kernel theorems with full-domain `Ok`/`Err` `iff`, totality `∃ r`, boundary `parse_iff` smart-constructor theorems, and concrete witnesses).
- **Axiom & Hygiene Gate:** `lean/HaligwardCore/CheckAxioms.lean` verifying two-way registration of all 58 public theorems, `{propext, Classical.choice, Quot.sound}`-only axiom closure across all owned declarations (including private helpers and extracted definitions), zero `unsafe` declarations, and runtime negative control plants.

## 2. Anti-Vacuity & Seam Enforcement
- **Full-Domain `iff` & Refined Types:** Proofs directly constrain `SupportedConfigSchema`, `HarnessMask`, `SkillCapabilitySet`, linear `StagedPublication`, `SystemPolicyDecision`, `PathStepKind`, `FileDecision`, and `SourceTrustInput` across all valid and invalid branches.
- **Proof-Tree Manifest & Schema v3 Attestation:** `lean/proof-manifest.json` binds every `HW-FCORE-001..061` rule 1:1 to its `(rust_symbol, aeneas_def, lean_theorem)` edge and is attested on the bound secondary build host via `TOOL-007` (`rust-test 0.2.0 proof-tree --strict-fspec --strict-shell-seam`).
