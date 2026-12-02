<!-- axiloom-spec-sync: key=CONF-007 type=conformance state=accepted rev_no=3 rev_id=rev_pj5xnfjf6ru3ffkvgvyd3buvxm -->

> **Key:** `CONF-007` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_pj5xnfjf6ru3ffkvgvyd3buvxm`)
> **Grounded On:** [SPEC-013](./SPEC-013.md)

# CONF-007: Haligward Zero-Downtime Legacy Compatibility & 3-Tier Fallback Conformance Suite (SPEC-013)
## Conformance Vector Suite for SPEC-013 (Haligward Brand Migration)
1. **3-Tier Manager Path & Env Fallback (`internal/config/manager_paths_test.go`, `internal/globalbins/manager_env_test.go`, `internal/shell/manager_paths_test.go`, `internal/buildrepo/trustedexec_test.go`):**
   - Precedence `HALIGWARD_CONFIG > HALIGWARD_HOME > ARCHON_CONFIG > ARCHON_HOME > CURATOR_CONFIG > CURATOR_HOME`.
   - File fallback `~/.haligward/config.json > ~/.archon/config.json > ~/.curator/config.json` with fail-closed non-`NotExist` check.
   - System config precedence `/etc/haligward/config.json > /etc/archon/config.json > /etc/curator/config.json`.
   - Protected roots include `.haligward`, `.archon`, and `.curator`.
   - POSIX & PowerShell shell hooks match exact 3-tier resolution.
2. **CLI & Agent-Facing API (`internal/agentapi/agentapi_test.go`, `cmd/haligward-configurator/main_test.go`, `cmd/haligward/agent_api_test.go`):**
   - `haligward guide`, `haligward q 'runtimes()'`, `haligward-configurator guide`, `haligward-configurator q 'schema()'`, `skills/haligward-configurator/SKILL.md` lint, Sanctuary sessions fallback (`~/.haligward/sanctuary/sessions` -> `~/.archon/sanctuary/sessions`), `diff -rq cmd/haligward cmd/curator` empty.
3. **Landing Site (`relux-works/haligward-landing`):**
   - `go vet ./...`, `go build ./tools/spec-sync`, `go test -race -count=1 ./...`, `node --check site/app.js`, zero stale `relux-works/archon` URLs or `Archon` visible copy.
4. **Live Cross-Host Parity:**
   - Identical SHA-256 for `haligward` & `haligward-configurator` on both Macs, compat symlinks verified, `haligward` + `archon` resolve live `~/.archon/config.json` cleanly.
