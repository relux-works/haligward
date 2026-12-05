<!-- axiloom-spec-sync: key=CONF-015 type=conformance state=accepted rev_no=1 rev_id=rev_rpbhg5udbo5tgidh4e6vl2ic6i -->

> **Key:** `CONF-015` · **Type:** `conformance` · **State:** `accepted` · **Support:** `unsupported` · **Revision:** `r1` (`rev_rpbhg5udbo5tgidh4e6vl2ic6i`)
> **Grounded On:** [REG-001](./REG-001.md), [SPEC-021](./SPEC-021.md), [SPEC-023](./SPEC-023.md), [SPEC-024](./SPEC-024.md)

# CONF-015: Curator Parity Conformance, d617 Byte-Identical Compose Render, Managed-Home Seeds, Built-In MCP S4 & Black-Box E2E Suite (SPEC-024)

## 1. Abstract, Scope & Non-Goals
This executable conformance suite verifies every rule in `SPEC-024` (`HW-PARITY-001..008`) across `haligward-core`, `haligward-wire`, `haligward-shell`, `haligward-cli`, `haligward-configurator`, `haligward-conformance`, and `lean/HaligwardCore`:
1. **`P0-1` Seeds & Credential Passthrough:** Real symlink verification (never copied), `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true`, Kimi credential links, Codex Seed C stripping `[mcp_servers]`/`trust` + marker `v7`, Claude `.claude.json` trust seed + `claude-seed-repair`, marker `passthrough`/`seeds` populated, and `managed_spec` provider override.
2. **`P0-2` Compose E2 & `d617` Byte-Identity:** `validate_module_bytes` (UTF-8, CR, trailing LF), per-harness `environments` filtering, transitive `class: "system"` blocking vs `transitive_system_modules` opt-in, `"---\n\n## Context: <name> <version>\n"` chapter parts, and pinned byte-identical render vectors in `conformance/vectors/d617-meta-keeper.json`.
3. **`P0-3` Signature Format Parity:** Permissive mode with `!require_signers && signers.is_empty()` admits PGP-signed commits cleanly; hardened/signers-configured mode refuses non-SSH signatures with `unsupported_signature_format` (`Close`).
4. **`P0-4` Config Honesty & `audit.revocations`:** Unsupported active knobs fail closed in `validate_config`; `audit.revocations` blocks matching content-hash/commit packages across context/skill/MCP installs.
5. **`P1-1`..`P1-10` & `P2`:** Built-in 4-harness MCP writers + `mcp_package_allowlist` + S4 `FORBIDDEN_MCP_ENV_NAMES`; semver `range`/`latest` resolution pinned to commit; permissive `KindPath` `state_sha256` (refused hardened); permissive empty `allowed_sources` (refused hardened); all 4 weights diagnostics; marker `v3`/`v7` (never writing `v4`); provider-free `env resolve --format shell|env`; `dependencies.skills` explicit refusal; exit-code classification + sanitized git stderr; `status --check` non-zero on drift; `"commands": []` accepted; Gate 4 `prod <= 20,930`, `tests <= 14,000`, `grand_total <= 34,930`, `strip-boundary == 0`, Lean 4 `0 sorry`.

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, and `MAY` are to be interpreted as described in RFC 2119 and RFC 8174.

## 2. Terminology & Numbered Rule Inventory
- `CONF-015-01` (`decided`): `P0-1` managed-home seeds & symlink-only credential passthrough pass positive + negative E2E across all 4 harnesses (proving symlinks, never copied files, Seed C stripping, Claude trust + repair, and populated marker fields).
- `CONF-015-02` (`decided`): `P0-2` compose E2 security (blocking transitive `class: "system"` by default) and `d617` byte-identical per-harness render vectors pass 100%.
- `CONF-015-03` (`decided`): `P0-3` permissive PGP/x509 commit install passes while active-signer/hardened non-SSH fails closed with `unsupported_signature_format`.
- `CONF-015-04` (`decided`): `P0-4` active no-op config knobs fail closed and `audit.revocations` blocks revoked contexts/skills/MCP packages before publication.
- `CONF-015-05` (`decided`): `P1-1`..`P1-10` & `P2` black-box CLI E2E and `dir053-parity.json` conformance vectors pass 100% on `work-mac` alongside all 4 `rust-test` lanes (`lint`, `test`, `security`, `proof`).

## 3. State Machine & Test Layout
- `conformance/vectors/d617-meta-keeper.json`: adds pinned byte-identical `compose_render` vectors (`HW-PARITY-002`).
- `conformance/vectors/dir053-parity.json` & `crates/haligward-conformance/tests/conf015.rs`: executable vectors for `SPEC-024`.
- `crates/haligward-shell/tests/e2e_cli.rs` & `profile_homes.rs` & `crates/haligward-cli/tests/cli_contracts.rs`: real binary black-box E2E covering every P0/P1/P2 fix.

## 4. Runner Contract & Pass Criteria
- Executed by `TOOL-006` (`rust-test --remote work-mac --ssh-forward-agent --format compact lint|test|security|proof`): all 4 lanes EXIT 0, Lean 4 `0 sorry` & standard axioms only, `CONF-013` Gate 4 `prod <= 20,930`, `tests <= 14,000`, `grand_total <= 34,930`, `strip-boundary == 0`.

## 5. Honest Threat Model & Negative Controls
- Every security invariant (symlink-only creds, transitive `system` module isolation, S4 forbidden MCP env names, revocation blocking, hardened empty allowlist & unsigned local refusal, non-SSH refusal under active signers) MUST have paired positive and negative regression tests.

## 6. Conformance Traceability Matrix
| Rule | Verification Suite |
|---|---|
| `HW-PARITY-001` | `homes.rs` tests, `profile_homes.rs`, `e2e_cli.rs` |
| `HW-PARITY-002` | `d617-meta-keeper.json` (`compose_render`), `contracts.rs`, `e2e_cli.rs` |
| `HW-PARITY-003` | `profile_homes.rs`, `e2e_cli.rs` (PGP commit permissive vs hardened) |
| `HW-PARITY-004` | `contracts.rs`, `profile_homes.rs`, `e2e_cli.rs`, `dir053-parity.json` |
| `HW-PARITY-005` | `profile_homes.rs`, `e2e_cli.rs`, `dir053-parity.json` (4-harness MCP + S4) |
| `HW-PARITY-006` | `profile_homes.rs`, `e2e_cli.rs`, `dir053-parity.json` (semver, KindPath, empty allowlist, 4 weights diags, dependencies.skills) |
| `HW-PARITY-007` | `cli_contracts.rs`, `e2e_cli.rs`, `dir053-parity.json` (v3/v7, env resolve, exit codes, --check, commands:[]) |
| `HW-PARITY-008` | `conf013.rs` Gate 4 (`prod <= 20,930`, `tests <= 14,000`, `grand_total <= 34,930`, `strip-boundary == 0`) |
