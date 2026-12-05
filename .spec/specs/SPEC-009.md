<!-- axiloom-spec-sync: key=SPEC-009 type=spec state=accepted rev_no=3 rev_id=rev_jhl267lwoe7qaniqpp6quz3ruu -->

> **Key:** `SPEC-009` · **Type:** `spec` · **State:** `accepted` · **Support:** `unsupported` · **Revision:** `r3` (`rev_jhl267lwoe7qaniqpp6quz3ruu`)
> **Grounded On:** [AXIOM-261126-39atr4](./AXIOM-261126-39atr4.md), [SPEC-006](./SPEC-006.md)
> **Supports:** [CONF-002](./CONF-002.md)

# SPEC-009: Configurable Per-Harness Credential Store Policy (Keychain vs File vs Native) (HW-CRED-001..010)
## 1. Abstract, Scope & Non-Goals
This specification defines configurable per-harness credential storage policy (`native`, `keychain`, `file`) in Haligward machine configuration and managed-home resolution across all supported harnesses (`antigravity`, `claude_code`, `codex_cli`, `opencode`, `pi`, `kimi_code`, and `muse`). It eliminates forced file-token injection on macOS Antigravity managed homes while preserving explicit file-backed workflows for headless Linux or explicit file-token operators.

Non-Goals: Reading, copying, migrating, or emitting secret token bytes; bypassing system isolation locks; altering Muse's mandatory file-backend contract (`TBH_CREDENTIAL_BACKEND=file`).

## 2. Terminology & Numbered Rule Inventory
- **HW-CRED-001** (decided): Machine configuration `environments.credential_store` MUST support a wildcard machine-default slot `"*"` alongside per-profile identifiers (`identifiers.Valid(profile)`), mapping canonical environment IDs to the closed vocabulary `{"native", "file", "keychain"}`.
- **HW-CRED-002** (decided): Effective selector precedence MUST be: (1) explicit per-profile entry `credential_store[profile][env]`, (2) machine-level default `credential_store["*"][env]`, (3) implicit `"native"`. An explicit per-profile `"native"` MUST override a non-native machine default.
- **HW-CRED-003** (decided): CLI `env config set|show|unset` MUST accept both explicit wildcard syntax (`credential_store.*.<env>`) and two-segment harness shorthand (`credential_store.<env>` when `<env>` is a registered environment ID or alias and the value is not a profile map), canonicalizing aliases (`agy`->`antigravity`, `claude`->`claude_code`, `codex`->`codex_cli`, `kimi`->`kimi_code`) before persistence without breaking existing profile-named entries.
- **HW-CRED-004** (decided): `environments.credential_store` MUST remain user-owned, non-lockable, rejected in system config, and atomically fail-closed on malformed values, unknown environment IDs, or invalid profile identifiers without modifying the config file.
- **HW-CRED-005** (decided): For flag-home adapters supporting keychain + file storage (`antigravity`), effective store resolution MUST map: (a) `keychain` -> `keychain` on all platforms; (b) `file` -> `file` on all platforms; (c) `native` -> `keychain` on `darwin` and `file` on non-`darwin`.
- **HW-CRED-006** (decided): When `antigravity` resolves to effective `keychain`, Haligward MUST NOT inject `AGY_CLI_FORCE_FILE_TOKEN_STORAGE`, MUST NOT create or require a file-link passthrough to `~/.gemini/antigravity-cli/antigravity-oauth-token`, MUST emit `launch-env-fragment-v7` with `env: {}` and `credential_store: {"selection": "keychain"}`, and MUST cleanly render `config/AGENTS.md` and `config/skills/`.
- **HW-CRED-007** (decided): When `antigravity` resolves to effective `file`, Haligward MUST preserve the file-backed contract: inject `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true`, emit `launch-env-fragment-v7` with `credential_store: {"selection": "file"}`, require and symlink the native token in `shared` isolation, and omit the link in `isolated` mode.
- **HW-CRED-008** (decided): Non-Muse adapters (`claude_code`, `codex_cli`, `opencode`, `pi`, `kimi_code`) MUST admit `native`, `keychain`, and `file` without artificial refusal. Under effective `keychain`, Haligward MUST NOT create file-link passthroughs or fail on absent credential files and MUST record linkless ambient/keychain passthrough metadata (when `VerifiedRelease` is non-empty). `muse` MUST continue refusing `keychain` with `environment_credential_store_unsupported`. Malformed/unreadable native Codex `config.toml` MUST continue failing closed (`environment_seed_unreadable` / `environment_credential_unsupported`).
- **HW-CRED-009** (decided): When `--repair` transitions an existing managed home from a recorded `file-link` passthrough to effective `keychain`, Haligward MUST refuse with `environment_credential_conflict` if the path holds a regular file, directory, foreign symlink, or symlink to a live existing target (pointing at explicit `env migrate`). Only when the path is a recorded manager symlink to the declared native target AND that native target is absent (dead dangling symlink holding zero bytes) MAY `--repair` unlink the dead symlink during finalization.
- **HW-CRED-010** (decided): `envfragment.CheckBoundary` MUST enforce strict flag-home fragment invariants: `credential_store.selection == "file"` MUST carry `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true` and no other env var; `credential_store.selection == "keychain"` MUST carry empty `env: {}`; any mismatch MUST refuse with `environment_credential_store_unsupported`.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model
- **Admit**: Valid selector (`native|keychain|file`) + supported adapter trait + valid isolation + clean passthrough state -> renders managed home and launch fragment.
- **Refuse**: Malformed config/CLI selector, Muse `keychain`, unreadable/malformed native Codex config, Codex `isolated` under keyring/keychain, live/forked/foreign stale credential link on transition, or mismatched flag-home fragment env -> fail closed before writes with deterministic diagnostic code.
- **Close**: Stale home (marker passthrough differs from effective store) refuses bare `resolve` with `environment_home_stale` until `--repair` or explicit `env migrate` reconciles the marker.

## 4. Wire / CLI / Config / Registry Contract
- Config file: `manager-config` schema 5/7 `environments.credential_store["*"][canonical_env]` and `environments.credential_store[profile][canonical_env]`.
- Registry traits on `envregistry.Adapter` (zero new harness-ID branches outside exempt adapter/registry packages): `SupportsKeychainStore`, `SupportsFileStore`, `NativeDefaultStoreDarwin`.
- Fragment: `launch-env-fragment-v7` for flag-home (`credential_store.selection` in `{"keychain","file"}`, `env` strictly bound to effective store); `launch-env-fragment-v2` for env-home adapters (`claude_code`, `codex_cli`, `opencode`, `pi`, `kimi_code`); `launch-env-fragment-v4` for `muse`.

## 5. Honest Threat Model, Security & Access Control Invariants
- Never read, print, or migrate credential file bytes; never auto-unlink live native file links, regular files, directories, or foreign symlinks.
- Never allow packages, overlays, repositories, or system configs to set `credential_store`.
- Prevent ambient `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true` leakage into MCP `env_names` or keychain-mode launch fragments.
- Preserve `harnessboundary` zero-growth invariant (trait-driven policy on `Adapter`, no new harness-ID branches outside owner packages).

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates
- Governed by executable conformance suite `CONF-002` covering: config grammar & precedence (`*` vs profile vs implicit native), CLI 2-segment/3-segment/alias round-trip & atomic refusals, Antigravity `darwin`/`linux` x `native`/`keychain`/`file` x `shared`/`isolated` matrix, dangling-vs-live stale link transition safety, cross-harness (`claude_code`, `codex_cli`, `opencode`, `pi`, `kimi_code`, `muse`) admission matrix, flag-home fragment boundary negatives, and Muse narrowing mutation suite under `go test -race -count=1 ./...`.
- Maturity: `prose` -> `vectors` -> `live-verified`.
