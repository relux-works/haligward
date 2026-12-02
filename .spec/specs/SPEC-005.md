<!-- axiloom-spec-sync: key=SPEC-005 type=spec state=accepted rev_no=3 rev_id=rev_wbtstbzwawk7zr3ttzrp4ehhke -->

> **Key:** `SPEC-005` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_wbtstbzwawk7zr3ttzrp4ehhke`)
> **Grounded On:** [AXIOM-261126-39atr4](./AXIOM-261126-39atr4.md)
> **Supports:** [CONF-001](./CONF-001.md), [REG-001](./REG-001.md)

# SPEC-005: Skill Packaging, Two-Level Include/Exclude Filtering, 4 Security Guards, codex-quick-validate-v1 & CCJ-1 (HW-SKIL-001..010)

## 1. Abstract, Scope & Non-Goals
This specification defines Haligward's skill packaging, canonical JSON serialization (`CCJ-1`), installation/source-policy verification, two-level file filtering (`skill_files`), static security scanning (`skillcheck`), and `codex-quick-validate-v1` validation (`internal/manifest`, `internal/ccj`, `internal/skillcheck`, `internal/marker`, `internal/skillfile`, `internal/sourcepolicy`, `internal/audit`).

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, and `MAY` are to be interpreted as described in RFC 2119 and RFC 8174.

**Non-Goals & Out-of-Scope Boundaries:** Draft/future schemas absent from live `haligward` (such as `agent-skill-v10` or `tool-provisioning-v1`) are explicitly excluded. Harness-specific skill directory discovery belongs to an out-of-scope `runtime_provider` (`SPEC-007`).

## 2. Terminology & Numbered Rule Inventory
- `HW-SKIL-001` (`decided`): **Closed Skill & Install Manifest Versions:** `agent-skill.json` / `csk-skill.json` MUST accept strictly `schema_version` in `{1..9}` (v8 enables `script-worker-v1`; v9 enables `draft-sources-v2`; v10 MUST be refused). `Skillfile.json` accepts `{1, 2, 3}`, `.csk-install.json` accepts `{1..6}`, `source-policy.json` accepts `{1, 2}`, and `Skillfile.lock` accepts `{1}`.
- `HW-SKIL-002` (`decided`): **Two-Level Skill File Filtering:** Both skill manifests (`agent-skill.json`) and profile `agent-context.json` v5+ (`skill_files`) MAY specify `include` / `exclude` glob patterns. Effective installed files MUST equal the deterministic intersection of package-allowed files and profile-filtered files; symlinks and `..` paths MUST fail closed.
- `HW-SKIL-003` (`decided`): **`skillcheck` Guard 1 — Broken Relative References:** Relative Markdown links inside `SKILL.md` that fail to resolve within the packaged skill directory MUST emit `skill.broken_relative_reference` (severity `warn`).
- `HW-SKIL-004` (`decided`): **`skillcheck` Guard 2 — `SKILL.md` Size Bounds:** `SKILL.md` exceeding `8,192` bytes MUST emit a size warning; `SKILL.md` exceeding `24,576` bytes MUST fail closed with `skill.skill_md_size_exceeded` (severity `error`).
- `HW-SKIL-005` (`decided`): **`skillcheck` Guard 3 — Hidden Unicode & Secret Injection:** Any file containing bidirectional override, zero-width, or tag-block Unicode codepoints (`U+200B..U+200F`, `U+202A..U+202E`, `U+2066..U+2069`, `U+E0000..U+E007F`) MUST fail closed with `skill.hidden_unicode_injection` (severity `error`). Embedded credentials/private keys matching built-in secret patterns MUST fail closed with `skill.secret_detected` (severity `error`).
- `HW-SKIL-006` (`decided`): **`skillcheck` Guard 4 — Script Shebang & Executable Mode:** Script files under `scripts/` MUST declare a valid `#!` shebang (`skill.script_missing_shebang`) and executable permission bit (`skill.script_not_executable`).
- `HW-SKIL-007` (`decided`): **Canonical JSON (`CCJ-1`):** All content-hashed manifests, receipts, and lockfiles MUST serialize under `CCJ-1`: UTF-8 without BOM, bytewise lexicographically sorted object keys, zero insignificant whitespace, integer numbers strictly within `[-(2^53-1), 2^53-1]` (`MaxSafeInteger`), and hard refusal of floating-point decimals or exponents.
- `HW-SKIL-008` (`decided`): **`codex-quick-validate-v1` Exit Contract:** Quick validation of skill frontmatter and structure MUST return closed exit codes: `0` (valid), `1` (validation failure), `2` (usage/CLI error), `3` (internal/I/O error).
- `HW-SKIL-009` (`decided`): **Source Policy & Network-Contact Audit:** Skill sources MUST be admitted strictly against `source-policy.json` (v1/v2) and audited for declared vs undeclared network contacts (`internal/audit`), failing closed on denied origins.
- `HW-SKIL-010` (`decided`): **Script Worker Assurance Boundary:** Script commands are declared-only by default; only explicit `execution_policy: "script-worker-v1"` activates portable worker controls, and `execution.mode: verified` MUST fail closed whenever a trusted provider is absent.

## 3. State Machine, Verdict Semantics & Data Model
- **Validation Pipeline:** `Decode(schema v1..9) -> CCJ1Canonicalize -> SourcePolicyCheck -> SkillFilesFilter -> SkillCheck4Guards -> CommitInstallMarker(v1..6)`.
- **Verdicts:** `Admit` (zero `error`-severity findings); `Warn` (non-blocking findings such as `skill.broken_relative_reference` or `>8192B` `SKILL.md`); `Refuse` (any `error`-severity finding, unsupported schema v10+, CCJ-1 float/overflow, or denied source policy).

## 4. Closed Wire / CLI / Config Contract & Deterministic Refusal Codes
- **CLI Surfaces:** `haligward skill install|verify|check|audit|lock`, `haligward skill quick-validate`.
- **Diagnostic & Refusal Codes:** `skill.broken_relative_reference`, `skill.skill_md_size_exceeded`, `skill.hidden_unicode_injection`, `skill.secret_detected`, `skill.script_missing_shebang`, `skill.script_not_executable`, `ccj1_invalid_number`, `ccj1_bom_forbidden`, `unsupported_skill_schema`, `source_policy_denied`.

## 5. Honest Threat Model & Security Invariants
- **Prompt Injection via Invisible Unicode:** Hidden tag characters (`U+E0000..U+E007F`) and bidi overrides (`U+202A..U+202E`) can smuggle malicious agent instructions invisible in code review; Guard 3 rejects them unconditionally.
- **Credential Exfiltration via Packaged Skills:** Guard 3 secret regexes block accidental commit or distribution of API tokens/private keys inside skill repositories.
- **Portable Controls Honesty:** `script-worker-v1` and `manager-worker-v1` are portable best-effort controls and NOT kernel confinement; kernel isolation requires an OS seat provider (`SPEC-017`) and egress firewall (`SPEC-019`).

## 6. Conformance Matrix & Verification Gates
| Rule IDs | Verification Target | Conformance Suite |
|---|---|---|
| `HW-SKIL-001..002, 009..010` | `internal/manifest/*_test.go`, `internal/marker/*_test.go`, `internal/sourcepolicy/*_test.go`, `internal/audit/*_test.go` | `CONF-001` |
| `HW-SKIL-003..008` | `internal/skillcheck/*_test.go`, `internal/ccj/*_test.go`, `internal/crossconformance/*_test.go` | `CONF-001` |
- Gate: `go vet ./... && go test -race -count=1 ./internal/manifest/... ./internal/ccj/... ./internal/skillcheck/... ./internal/marker/... ./internal/audit/...`.
