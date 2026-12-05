<!-- axiloom-spec-sync: key=CONF-002 type=conformance state=accepted rev_no=3 rev_id=rev_yuh4udbtcfgayc7qzzwf2qswlq -->

> **Key:** `CONF-002` · **Type:** `conformance` · **State:** `accepted` · **Support:** `unsupported` · **Revision:** `r3` (`rev_yuh4udbtcfgayc7qzzwf2qswlq`)
> **Grounded On:** [SPEC-009](./SPEC-009.md)

# CONF-002: Configurable Per-Harness Credential Store Conformance Vector Suite (SPEC-009)
## Executable Conformance Vector Suite for SPEC-009 (HW-CRED-001..010)
- **Runner Tool:** `TOOL-001` (`go test -race -count=1 ./...`)
- **Vector Paths:**
  - `internal/config/credential_store_test.go` — Schema 5/7 grammar for `"*"` machine defaults + per-profile overrides, alias rejection in raw config, non-lockable/user-owned enforcement, atomic refusal.
  - `cmd/haligward/env_credential_store_test.go` (in `cmd/haligward/env_credential_store_test.go`) — CLI 2-segment shorthand (`credential_store.<harness>`), wildcard (`credential_store.*.<harness>`), per-profile override (`credential_store.<profile>.<harness>`), precedence (`profile > * > native`, explicit profile `native` overrides `*`), alias canonicalization (`agy`, `claude`, `codex`, `kimi`), profile-named collision safety (`codex`), malformed atomic refusal.
  - `internal/envprofile/antigravity_test.go` & `internal/envprofile/credential_store_conformance_test.go` — Antigravity `darwin`/`linux` x `native`/`keychain`/`file` x `shared`/`isolated` matrix, plus dangling-vs-live stale link transition safety.
  - `internal/envprofile/credential_policy_test.go` — Cross-harness matrix (`claude_code`, `codex_cli`, `opencode`, `pi`, `kimi_code`, `muse`): non-Muse adapters admit `native|keychain|file` without artificial refusal; `keychain` omits file-link passthrough; `muse` refuses `keychain` (`environment_credential_store_unsupported`); malformed/unreadable native Codex `config.toml` fails closed; Codex `isolated` under keyring/keychain refuses (`environment_isolated_unsupported`).
  - `internal/envfragment/antigravity_test.go` — Flag-home boundary accepts `keychain` + `env: {}` and `file` + `env: {"AGY_CLI_FORCE_FILE_TOKEN_STORAGE":"true"}`, refuses every mismatch.
  - `cmd/haligward/muse_credential_mutants_test.go` — All 14 Muse narrowing mutants killed.
