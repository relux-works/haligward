<!-- axiloom-spec-sync: key=SPEC-004 type=spec state=accepted rev_no=3 rev_id=rev_2efhelz4tcnkummji2fmpgxcaa -->

> **Key:** `SPEC-004` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_2efhelz4tcnkummji2fmpgxcaa`)
> **Grounded On:** [AXIOM-261126-39atr4](./AXIOM-261126-39atr4.md)
> **Supports:** [CONF-001](./CONF-001.md), [REG-001](./REG-001.md), [SPEC-027](./SPEC-027.md)

# SPEC-004: Context Manifests, Same-Repo Relative Composition & Deterministic Closure Graph (HW-CTX-001..008)

## 1. Abstract, Scope & Non-Goals
This specification defines Haligward's profile composition engine (`internal/contextpkg`, `internal/contextlock`, `internal/contextmaterialize`, `internal/profilegraph`, `internal/projectcontext`, `internal/mcp`): manifest parsing (`agent-context.json` v1..5, `agent-mcp.json` v1), same-repo relative `requires` resolution, deterministic dependency closure (`context.lock` v1, 2, 4, 5, 6), Kahn topological ordering with explicit precedence, and `curator-root-context-v2` root-context materialization.

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, and `MAY` are to be interpreted as described in RFC 2119 and RFC 8174.

**Non-Goals & Out-of-Scope Boundaries:** Target-harness root-context filenames and managed-home layouts are obtained from an out-of-scope `runtime_provider` (`SPEC-007`). Skill packaging and security scanning are specified in `SPEC-005`.

## 2. Terminology & Numbered Rule Inventory
- `HW-CTX-001` (`decided`): **Closed Manifest Schema Admission:** `agent-context.json` MUST accept strictly `schema_version` in `{1, 2, 3, 4, 5}` (v3 adds `startup_verification`, v4 adds `skill_capabilities`, v5 adds `skill_files` include/exclude filters); `agent-mcp.json` MUST accept strictly `schema_version = 1`. Unknown JSON fields or unsupported versions MUST fail closed.
- `HW-CTX-002` (`decided`): **Same-Repo Relative `requires` Resolution:** A member MAY reference a peer package inside the same Git repository via `source.type = "relative"` with a normalized relative `path`. The resolver MUST pin the child to the parent repository's resolved Git commit SHA and MUST reject any path escaping the repository root (`..` traversal, symlinks outside repo root).
- `HW-CTX-003` (`decided`): **Deterministic Closure & `context.lock`:** Closure resolution MUST produce a byte-deterministic `context.lock` (`schema_version` in `{1, 2, 4, 5, 6}`; v3 unused; v1 uses `hash_version: 1`, v2/4/5/6 use `hash_version: 2`, v4 adds project-context/settings, v5 adds `skill_plan`, v6 adds skill integrity digests). Cycles or conflicting version pins MUST fail closed.
- `HW-CTX-004` (`decided`): **Kahn Emission Order & Precedence:** `EmittedOrder` MUST topologically sort members via deterministic Kahn ordering (dependencies first, lexicographically smallest ready name first), stably ordered by effective weight under `winner` (`higher-weight` | `lower-weight`) and `placement` (`winner-last` | `winner-first`).
- `HW-CTX-005` (`decided`): **Deterministic `curator-root-context-v2` Header & Hash Binding:** Materialized root-context bytes MUST be a pure function of `(lock, precedence, environment, form)` emitting `HeaderTypeLine = "curator-root-context-v2"`, sorted `member:` lines, `lock: sha256:<hex>`, `generated: Haligward environments revision 1 (.spec/SPEC-COMPILED.md)`, and `NoticeLine`. Direct manual edits MUST be detected as drift.
- `HW-CTX-006` (`decided`): **Monolithic, Referenced & System-Prompt Forms:** Context materialization MUST support `monolithic`, `referenced` (chapter parts), and system-prompt emission (respecting system-module admission and zero-module pure umbrellas where `HasContext == false`).
- `HW-CTX-007` (`decided`): **MCP Declaration & Conflict Refusal (`agent-mcp.json`):** Composed MCP server declarations MUST be validated strictly against `agent-mcp` v1; conflicting server IDs across members MUST fail closed unless explicitly resolved by profile precedence rules.
- `HW-CTX-008` (`decided`): **Project Context & Settings Composition:** When `context.lock` v4+ binds project context or settings fragments, composition MUST validate deterministic merge boundaries and refuse ambient unpinned host files.

## 3. State Machine, Verdict Semantics & Data Model
- **Resolution Pipeline:** `ParseManifest(v1..5) -> ResolveRequires(git|relative) -> DetectCycles -> EmitLock(v1|2|4|5|6) -> KahnSort(precedence) -> Materialize(monolithic|referenced)`.
- **Verdicts:** `Admit` (schema valid, DAG acyclic, digests verified); `Refuse` (`ERR_SCHEMA_VERSION`, `ERR_CYCLE`, `ERR_PATH_ESCAPE`, `ERR_DIGEST_MISMATCH`, `ERR_DRIFT_DETECTED`); `Close` (lockfile and materialized bytes committed atomically).

## 4. Closed Wire / CLI / Config Contract & Deterministic Refusal Codes
- **CLI Surfaces:** `haligward env install|sync|status|diff|lock|verify`, `haligward profile install [--replace]`.
- **Supported Lock Versions:** `1, 2, 4, 5, 6` (v3 rejected).
- **Refusal Codes:** `unsupported_schema_version`, `dependency_cycle`, `relative_path_escape`, `lock_digest_mismatch`, `materialized_drift_detected`, `mcp_server_conflict`.

## 5. Honest Threat Model & Security Invariants
- **Repository Escape via Symlink or `..`:** Relative `requires` and module file paths MUST be resolved with containment checks against the pinned repository tree so untrusted profiles cannot read host files (`/etc/passwd`, `~/.ssh`).
- **Silent Drift Tampering:** Content-hash binding in `context.lock` and header comments guarantees any manual or malicious post-install modification is detected deterministically before launch.

## 6. Conformance Matrix & Verification Gates
| Rule IDs | Verification Target | Conformance Suite |
|---|---|---|
| `HW-CTX-001..003` | `internal/contextpkg/*_test.go`, `internal/contextlock/*_test.go`, `internal/profilegraph/*_test.go` | `CONF-001` |
| `HW-CTX-004..008` | `internal/contextmaterialize/*_test.go`, `internal/projectcontext/*_test.go`, `internal/mcp/*_test.go` | `CONF-001` |
- Gate: `go vet ./... && go test -race -count=1 ./internal/contextpkg/... ./internal/contextlock/... ./internal/contextmaterialize/... ./internal/profilegraph/... ./internal/projectcontext/... ./internal/mcp/...`.
