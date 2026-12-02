<!-- axiloom-spec-sync: key=SPEC-012 type=spec state=accepted rev_no=3 rev_id=rev_7vlkamukzkdghbqvonezfboiia -->

> **Key:** `SPEC-012` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_7vlkamukzkdghbqvonezfboiia`)
> **Grounded On:** [AXIOM-261126-39atr4](./AXIOM-261126-39atr4.md), [SPEC-007](./SPEC-007.md)
> **Supports:** [CONF-006](./CONF-006.md)

# SPEC-012: Standard Agent-Facing API (agentquery guide/schema/q/m) for haligward & haligward-configurator (HW-API-001..008)
## 1. Abstract, Scope & Non-Goals
This specification standardizes the Agent-Facing API (`guide`, `schema()`, `q <dsl>`, `m <dsl>`) across BOTH the everyday `haligward` CLI (`cmd/haligward`) and the dedicated machine-administration `haligward-configurator` CLI (`cmd/haligward-configurator`), using the canonical pure-Go `agentquery` engine (`internal/agentquery/`) and shared schemas (`internal/agentapi/`).

Scope:
- Vendor the zero-dependency standard `agentquery` package into `internal/agentquery/` (parsing, AST execution, field projection, presets, semicolon batching, `--format compact|json`, `schema()` introspection, progressive `guide(topic=...)`, `--dry-run`, `--confirm`, structured `MutationError` hints).
- Everyday `haligward` Agent-Facing API (`haligward guide`, `haligward schema`, `haligward q <dsl>`, `haligward m <dsl>`) exposing read-only operational entities (`runtimes()`, `tiers()`, `profiles()`, `environments()`, `sessions()`, `summary()`, `schema()`, `guide()`) and safe everyday profile mutations (`use_profile()`).
- Dedicated `haligward-configurator` Agent-Facing API (`haligward-configurator guide`, `haligward-configurator schema`, `haligward-configurator q <dsl>`, `haligward-configurator m <dsl>`) exposing machine config introspection (`status()`, `vocabularies()`, `knobs()`, `runtimes()`, `credential_stores()`, `env()`, `top()`, `validate()`, `schema()`, `guide()`) and validated mutations (`set_credential_store`, `unset_credential_store`, `set_runtime`, `enable_runtime`, `disable_runtime`, `unset_runtime`, `set_env`, `unset_env`, `set_top`, `unset_top`, `set_startup_verification`) backed by `internal/machineconfig/`.
- Full backwards compatibility for `haligward env config ...`, `haligward runtime ...`, and `haligward-configurator env|runtime|get|set|unset|show|validate`.
- Updated thin `skills/haligward-configurator/SKILL.md` (<= 45 lines) targeting `haligward-configurator guide`, `q 'schema()'`, `q`, and `m`.

Non-Goals:
- Adding MCP servers or external network dependencies.
- Removing existing backwards-compatible CLI commands (`env config`, `runtime`).
- Exposing credential/secret material (`build_ssh`, `build_https`, OAuth tokens, Keychain secrets).

## 2. Terminology & Numbered Rule Inventory
Keywords MUST, MUST NOT, REQUIRED, SHALL, SHOULD, and MAY follow RFC 2119 and RFC 8174.
- `HW-API-001` (decided): Canonical `agentquery` Engine — Both `haligward` and `haligward-configurator` MUST parse, project, batch, introspect, and execute `q` and `m` queries through `internal/agentquery.Schema[T]` rather than ad-hoc string splitters or ad-hoc `--json` formats.
- `HW-API-002` (decided): Uniform CLI Surface — Both `haligward` and `haligward-configurator` MUST expose `guide [--topic <name>] [--format compact|json]`, `schema [--format compact|json]`, `q <dsl> [--format compact|json]`, and `m <dsl> [--format compact|json] [--dry-run] [--confirm]`. Default `--format` MUST be `compact` (tabular CSV / `key:value` for `q`/`m`; rendered English Markdown via `agentquery.RenderGuideMarkdown` for `guide`), while `--format json` MUST emit canonical JSON.
- `HW-API-003` (decided): Everyday `haligward q` Discovery — `haligward q 'runtimes()'` MUST return locally enabled harnesses, binaries, availability, effective credential store, models, tiers, and notes with field projection (`{ id binary models }`) and presets (`minimal`, `overview`, `full`). `haligward q` MUST also expose `tiers()`, `profiles()`, `environments()`, `sessions()`, `summary()`, `schema()`, and `guide()`. Semicolon batching (e.g. `runtimes(); profiles()`) MUST work in a single call.
- `HW-API-004` (decided): Dedicated `haligward-configurator` DSL — `haligward-configurator q` MUST expose `schema()`, `guide()`, `status()`, `vocabularies()`, `knobs()`, `runtimes()`, `credential_stores()`, `env()`, `top()`, and `validate()`. `haligward-configurator m` MUST expose validated mutations backed by `internal/machineconfig` with Layer-1 `Enum`/`Required` checks, structured `AllowedValues`/`Hint` errors, `--dry-run` preview without disk writes, and `--confirm` enforcement on all `Destructive: true` unsets (`unset_credential_store`, `unset_runtime`, `unset_env`, `unset_top`).
- `HW-API-005` (decided): Zero-Config & Read-Only Safety — `guide`, `schema`, and `q` MUST perform zero disk writes, MUST NOT execute probed binaries, MUST NOT leak secrets (`build_ssh`/`build_https`), and `guide`/`schema`/`status`/`vocabularies`/`knobs` MUST succeed even when no machine config file exists yet.
- `HW-API-006` (decided): Zero Harness-Boundary Drift — Production files in `internal/agentquery/`, `internal/agentapi/`, `cmd/haligward-configurator/`, and `cmd/haligward/agent_api.go` MUST NOT contain hardcoded harness ID literals; all harness metadata MUST come dynamically from `envregistry`.
- `HW-API-007` (decided): Byte-Identical Mirror & Backwards Compatibility — `cmd/haligward` MUST remain byte-identical (`diff -rq cmd/haligward cmd/curator` empty). Every registered subcommand (`guide`, `schema`, `q`, `m`) MUST pass `TestRegisteredSubcommandHelpNoWrites`. Existing `haligward env config` and `haligward runtime` flows MUST remain intact.
- `HW-API-008` (decided): Thin Admin Skill — `skills/haligward-configurator/SKILL.md` MUST stay <= 45 lines, host-portable, and direct admin roles to `haligward-configurator guide`, `haligward-configurator q 'schema()'`, `q`, and `m`, and everyday agents to `haligward q 'runtimes()'`.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model
- **Admit** (exit `0`): valid `q`/`m`/`guide`/`schema` rendered in requested `OutputMode` (`LLMReadable` for `compact`/`llm`, `HumanReadable` for `json`).
- **Refuse** (exit `1` or `2`): parse error, unknown operation/field/argument, missing `--confirm` on destructive mutation, system-locked key, secret key refusal, or config write failure — emits structured error (`MutationResult{Ok: false, Errors: [...]}` or JSON error) with zero partial writes on disk.
- **Close** (exit `0`): `--dry-run` returns preview result without mutating disk; zero-config `guide`/`status` reports `exists: false` without creating files.

## 4. Wire / CLI / Config / Registry Contract
- `haligward guide [--topic <name>] [--format compact|json]`
- `haligward schema [--format compact|json]`
- `haligward q '<dsl>' [--format compact|json]` (supports `;` batching & `{ fields|preset }`)
- `haligward m '<dsl>' [--format compact|json] [--dry-run] [--confirm]`
- `haligward-configurator [--config <path>] guide [--topic <name>] [--format compact|json]`
- `haligward-configurator [--config <path>] schema [--format compact|json]`
- `haligward-configurator [--config <path>] q '<dsl>' [--format compact|json]`
- `haligward-configurator [--config <path>] m '<dsl>' [--format compact|json] [--dry-run] [--confirm]`

## 5. Honest Threat Model, Security & Access Control Invariants
- DSL parsing uses the pure-Go recursive-descent `agentquery` parser — never shell `eval` or string splitting on raw semicolons.
- Destructive mutations enforce `--confirm` via AST inspection (`IsMutationDestructive`) before executing any statement in a batch.
- `--dry-run` injects `dry_run=true` into AST statements cleanly so quoted semicolons remain payload text and zero files are touched.
- System locks (`cfg.LockedBySystem`) remain strictly enforced across every `m` mutation; `build_ssh`/`build_https` remain permanently refused on `q top()` / `m set_top()` / `m unset_top()`.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates
Verified by `CONF-006` executed via `TOOL-001` (`go test -race -count=1`) across `internal/agentquery`, `internal/agentapi`, `internal/machineconfig`, `cmd/haligward-configurator`, `cmd/haligward`,, covering `HW-API-001..008`, projection/presets, batching, compact vs JSON formatting, `--dry-run`, `--confirm` refusal, `MutationError.AllowedValues` recovery hints, zero-config discovery, zero-write help, and live verification on target host.
