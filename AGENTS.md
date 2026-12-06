# Agent instructions for this repository

This repository is public. Everything committed here, including research notes and documentation, is visible to anyone.

## Workflow (Axiloom)

- Project tracking (`knowledge`, `taskboard`, `release`) lives in **Axiloom** (local workspace binding in gitignored `.axiloom.json`).
- Start every task with `axiloom guide --with-status` and follow the live project & dimension playbooks.
- Never commit `.axiloom.json` or local workspace state.

## Authoritative Implementation & Legacy Go Policy

- **Rust (`crates/` + `lean/`) is the authoritative production implementation** for `haligward`.
- Legacy Go packages in this repository are **frozen/retired**: do **NOT** maintain 1:1 Go parity or run legacy Go test suites on new features or bugfixes unless explicitly ordered.
- Sibling runtime provider repositories (e.g., `haligward-pantheon`) remain active Go and are governed by their own repositories.

## Verification, Acceptance & Build Offload

- **Real-Seam Acceptance Gate (Mandatory):** Before claiming any change shipped, execute the real live operator command against the real installed binaries (never stubs-only) — covering at least one positive path and one negative/refusal path — with zero shadow configs or unverified mock detours.
- **Strict Build/Test Offload:** Offload all heavy worker `cargo` / `rust-test` / `go` / Lean builds and test suites to the bound secondary build host (`work-mac`, e.g., `rust-test --remote work-mac --ssh-forward-agent`); do not run heavy builds or full test suites locally on the primary workstation.

## Rules

- Never commit secrets, credentials, personal paths or addresses, or the names of clients or employers.
- Never store another operator's private product material in this repository.
