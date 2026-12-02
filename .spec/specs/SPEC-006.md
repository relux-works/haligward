<!-- axiloom-spec-sync: key=SPEC-006 type=spec state=accepted rev_no=3 rev_id=rev_5skxyqhatszfeguen4qjh463hu -->

> **Key:** `SPEC-006` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_5skxyqhatszfeguen4qjh463hu`)
> **Grounded On:** [AXIOM-261126-39atr4](./AXIOM-261126-39atr4.md)
> **Supports:** [CONF-001](./CONF-001.md), [REG-001](./REG-001.md), [SPEC-009](./SPEC-009.md), [SPEC-017](./SPEC-017.md)

# SPEC-006: Managed-Home Isolation, .agent-environment Markers, Credential Passthrough & Snapshot Launch (HW-ENV-001..009)

## 1. Abstract, Scope & Non-Goals
This specification defines Haligward's managed-home environment isolation layer (`internal/envmarker`, `internal/envprofile`, `internal/envseed`, `internal/snapshot`, `internal/launcher`): `.agent-environment.json` markers (`schema_version` in `{1, 2, 3, 7}` including Codex Seed C), env-var and flag-home transport bindings, credential passthrough policy enforcement, and immutable managed-home snapshots (`v1`, `snapshot-launch-v1/v2`).

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, and `MAY` are to be interpreted as described in RFC 2119 and RFC 8174.

**Non-Goals & Out-of-Scope Boundaries:** Per-harness home directory conventions and seed file paths are queried from an out-of-scope `runtime_provider` (`SPEC-007`). Credential storage backends (`keychain`/`file`/`native`) are governed by `SPEC-009`, and zero-secret OS seats are governed by `SPEC-017`/`SPEC-018`.

## 2. Terminology & Numbered Rule Inventory
- `HW-ENV-001` (`decided`): **Closed Environment Marker Schemas:** `.agent-environment.json` MUST accept strictly `schema_version` in `{1, 2, 3, 7}` (v7 adds Codex Seed C structured auth/config metadata; v4..6 and v8+ MUST fail closed).
- `HW-ENV-002` (`decided`): **Dedicated Isolated Managed Home:** Each Haligward environment MUST materialize an isolated home directory tree (root context, skills, MCP settings, environment marker) distinct from the operator's default `$HOME` so concurrent sessions never collide on shared state or locks.
- `HW-ENV-003` (`decided`): **Transport Modes (Env-Var & Flag-Home):** Launch fragments MUST support closed versions `v2`, `v4` (Muse), and `v7` (flag-home transport, e.g. `--app-data-dir` / `--config-dir` where the target harness supports CLI home flags rather than `HOME` override).
- `HW-ENV-004` (`decided`): **Preflight & Seed Verification:** Before first launch or sync, Haligward MUST request home layout and seed planning from the configured `runtime_provider` (`home-plan`) and enforce seed ownership/permission checks without copying arbitrary unapproved dotfiles.
- `HW-ENV-005` (`decided`): **Explicit Credential Passthrough Policy:** Environment variables and auth files copied or linked into a managed home MUST be explicitly allowlisted by environment configuration and `SPEC-009` credential-store policy; ambient host secrets MUST NOT leak implicitly.
- `HW-ENV-006` (`decided`): **Zero-Secret Mode Compatibility:** When launched inside an OS-isolated seat with a capability proxy (`SPEC-017`/`SPEC-018`), managed-home seeding MUST inject ONLY non-secret dummy/macro placeholders and proxy CA/URL bindings while keeping real bearer tokens and private keys completely absent from the seat home.
- `HW-ENV-007` (`decided`): **Immutable Managed-Home Snapshots:** Managed-home snapshots (`v1`) and snapshot launch descriptors (`snapshot-launch-v1`, `snapshot-launch-v2`) MUST bind exact content digests and fail closed if snapshot files are mutated or missing.
- `HW-ENV-008` (`decided`): **Environment Resolution Precedence:** Active environment resolution MUST follow deterministic precedence: explicit `--env` flag > workspace binding > machine config default environment; ambiguous or missing environments MUST fail closed.
- `HW-ENV-009` (`decided`): **Atomic Sync & Drift Detection:** `haligward env sync` MUST write updated markers and materialized files atomically and report exact drift diffs rather than silently overwriting user-modified untracked files.

## 3. State Machine, Verdict Semantics & Data Model
- **Environment Lifecycle:** `Uninitialized -> Seeded -> Synced (marker v1|2|3|7) -> Launched | Drifted -> ReSynced | Removed`.
- **Verdicts:** `Admit` (valid marker schema, clean preflight, digests match); `Refuse` (`unsupported_env_marker`, `home_escape`, `preflight_failed`, `snapshot_digest_mismatch`, `credential_policy_denied`).

## 4. Closed Wire / CLI / Config Contract & Deterministic Refusal Codes
- **CLI Surfaces:** `haligward env create|install|sync|status|list|remove|snapshot|launch`.
- **Refusal Codes:** `unsupported_env_marker`, `env_not_found`, `env_drift_detected`, `preflight_failed`, `snapshot_corrupt`, `credential_passthrough_denied`.

## 5. Honest Threat Model & Security Invariants
- **Cross-Environment Lock & Token Leakage:** Isolating each environment's app-data/config directories prevents concurrent leads/workers from corrupting shared caches or exposing one environment's tokens to another.
- **Symlink Traversal in Seeding:** Seed source and destination paths MUST reject symlinks escaping allowed source/target roots.

## 6. Conformance Matrix & Verification Gates
| Rule IDs | Verification Target | Conformance Suite |
|---|---|---|
| `HW-ENV-001..005, 008..009` | `internal/envmarker/*_test.go`, `internal/envprofile/*_test.go`, `internal/envseed/*_test.go` | `CONF-001` |
| `HW-ENV-006..007` | `internal/snapshot/*_test.go`, `internal/launcher/*_test.go` | `CONF-001` |
- Gate: `go vet ./... && go test -race -count=1 ./internal/envmarker/... ./internal/envprofile/... ./internal/envseed/... ./internal/snapshot/... ./internal/launcher/...`.
