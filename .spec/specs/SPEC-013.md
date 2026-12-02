<!-- axiloom-spec-sync: key=SPEC-013 type=spec state=accepted rev_no=3 rev_id=rev_d2dj4ze25a73pajp6px576h3je -->

> **Key:** `SPEC-013` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_d2dj4ze25a73pajp6px576h3je`)
> **Grounded On:** [AXIOM-261126-39atr4](./AXIOM-261126-39atr4.md)
> **Supports:** [CONF-007](./CONF-007.md)

# SPEC-013: Zero-Downtime Legacy Brand Compatibility & 3-Tier Fallback Resolution (HW-MIG-001..008)
## 1. Abstract, Scope & Non-Goals
This specification governs the zero-downtime brand migration from `Archon` to `Haligward` across `relux-works/haligward` and `relux-works/haligward-landing` (DIR-005).

Scope:
- Module & package rename in `relux-works/haligward`: `github.com/relux-works/archon` -> `github.com/relux-works/haligward`, `cmd/archon` -> `cmd/haligward` (mirrored byte-identically with `cmd/curator`), `cmd/archon-configurator` -> `cmd/haligward-configurator`, `skills/archon-configurator/SKILL.md` -> `skills/haligward-configurator/SKILL.md`.
- Three-tier zero-downtime environment & home directory fallback: `HALIGWARD_*` / `~/.haligward` primary, automatic fallback to `ARCHON_*` / `~/.archon` and `CURATOR_*` / `~/.curator` when higher-priority config is absent (`os.ErrNotExist`), across `internal/config`, `internal/globalbins`, `internal/buildrepo`, `internal/shell` (POSIX + PowerShell), and `internal/agentapi` (Sanctuary sessions discovery).
- Backwards-compatible binary installation on both primary and secondary macOS hosts with identical SHA-256 checksums (`haligward`, `haligward-configurator`, plus compat symlinks `archon -> haligward`, `curator -> haligward`, `archon-configurator -> haligward-configurator`).
- Full SEO-focused rebrand of `relux-works/haligward-landing` (`go.mod`, `docker-compose.yml`, `README.md`, `docs/`, `site/index.html`, `site/app.js`, `site/data/*`).
- Public repository metadata updates via `gh repo edit`.

Non-Goals:
- Deleting, moving, or breaking existing `~/.archon/` or `~/.curator/` live operator state.
- Breaking external `github.com/relux-works/archon-pantheon` module dependency until upstream publishes its renamed Go module.
- Introducing AI attribution trailers or private host/user strings in public repositories.

## 2. Terminology & Numbered Rule Inventory
Keywords MUST, MUST NOT, REQUIRED, SHALL, SHOULD, and MAY follow RFC 2119 and RFC 8174.
- `HW-MIG-001` (decided): Module & CLI Surface — `go.mod` and all internal imports MUST use `github.com/relux-works/haligward`; primary CLI entrypoints MUST live at `cmd/haligward/` (byte-identical with `cmd/curator/`) and `cmd/haligward-configurator/`.
- `HW-MIG-002` (decided): Zero-Downtime 3-Tier Config Resolution — `config.UserPath()` and `config.UserPathSource()` MUST resolve env vars in strict precedence `HALIGWARD_CONFIG > HALIGWARD_HOME > ARCHON_CONFIG > ARCHON_HOME > CURATOR_CONFIG > CURATOR_HOME`, and default config files in strict precedence `~/.haligward/config.json > ~/.archon/config.json > ~/.curator/config.json` (falling back ONLY on `os.ErrNotExist`, never downgrading on unreadable/permission errors). System config resolution MUST follow `/etc/haligward/config.json > /etc/archon/config.json > /etc/curator/config.json` (and `%ProgramData%` equivalents on Windows) with `HALIGWARD_SYSTEM_CONFIG > ARCHON_SYSTEM_CONFIG > CURATOR_SYSTEM_CONFIG`.
- `HW-MIG-003` (decided): Shell Hook & Protected Bin Parity — `internal/shell` (POSIX & PowerShell), `internal/globalbins` (`HALIGWARD_GLOBAL_USER_BIN > ARCHON_GLOBAL_USER_BIN > CURATOR_GLOBAL_USER_BIN`, protected dirs `.haligward`, `.archon`, `.curator`), and `internal/buildrepo` MUST enforce the exact same 3-tier precedence and protection boundaries.
- `HW-MIG-004` (decided): Agent-Facing API & Skill Rebrand — `haligward` and `haligward-configurator` MUST expose `guide`, `schema`, `q`, `m` branded for Haligward (`haligward q 'runtimes()'`, `haligward-configurator guide`) while reading Sanctuary sessions from `~/.haligward/sanctuary/sessions` with fallback to `~/.archon/sanctuary/sessions`. `skills/haligward-configurator/SKILL.md` MUST stay <= 45 lines, host-portable, and note legacy `archon`/`archon-configurator` symlink compatibility.
- `HW-MIG-005` (decided): Backwards-Compatible Binary Parity — Both hosts MUST install ad-hoc codesigned `haligward` and `haligward-configurator` binaries with identical SHA-256 digests plus symlinks `archon -> haligward`, `curator -> haligward`, `archon-configurator -> haligward-configurator`.
- `HW-MIG-006` (decided): Landing Site Rebrand & SEO — `relux-works/haligward-landing` MUST rename module to `github.com/relux-works/haligward-landing`, update all visible product copy, SEO `<title>`, `<meta name="description">`, Open Graph metadata, repo URLs (`relux-works/haligward*`), terminal examples, and docs to `Haligward`, with zero stale `relux-works/archon` links or broken JS/Go builds.
- `HW-MIG-007` (decided): Zero Harness-Boundary Drift & Public Hygiene — Production code MUST NOT introduce new harness-ID literals; commits MUST be SSH-signed with zero personal paths, usernames, hostnames, secrets, or AI attribution trailers.
- `HW-MIG-008` (decided): Live Verification — Both `haligward` and `archon` symlink invocations MUST resolve existing `~/.archon/config.json` cleanly with zero downtime (`haligward q 'runtimes()'`, `haligward-configurator guide`, and `haligward env resolve antigravity --repair`).

## 3. State Machine, Three-Valued Verdict Semantics & Data Model
- **Admit** (exit `0`): `HALIGWARD_*` selected when set; otherwise falls back cleanly through `ARCHON_*` -> `CURATOR_*` and `~/.haligward/config.json` -> `~/.archon/config.json` -> `~/.curator/config.json`.
- **Refuse** (exit non-zero): unreadable primary config MUST NOT silently downgrade to legacy config; protected bin paths inside `.haligward`, `.archon`, or `.curator` MUST be rejected.
- **Close** (exit `0`): zero-config `guide` / `status()` reports `exists: false` pointing at primary `~/.haligward/config.json` when no config exists anywhere.

## 4. Wire / CLI / Config / Registry Contract
- Binaries: `haligward`, `haligward-configurator` (+ compat symlinks `archon`, `curator`, `archon-configurator`).
- Primary env vars: `HALIGWARD_CONFIG`, `HALIGWARD_HOME`, `HALIGWARD_SYSTEM_CONFIG`, `HALIGWARD_GLOBAL_USER_BIN`.
- Legacy compat env vars: `ARCHON_*`, `CURATOR_*`.
- Skill: `skills/haligward-configurator/SKILL.md`.

## 5. Honest Threat Model, Security & Access Control Invariants
- Never silently downgrade from an unreadable/corrupted `~/.haligward/config.json` to `~/.archon/config.json` (fail closed on non-`NotExist` stat errors).
- Protect `.haligward`, `.archon`, and `.curator` bin roots identically in `globalbins` and `buildrepo.SelectTrustedExecutable`.
- Never echo secrets or private paths; never touch or delete existing `~/.archon/` or `~/.curator/` data.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates
Verified by `CONF-007` executed via `TOOL-001` (`go test -race -count=1` on `work-mac`) across `haligward` and `haligward-landing`, plus cross-host binary SHA-256 parity and live verification via both `haligward` and `archon` symlinks.
