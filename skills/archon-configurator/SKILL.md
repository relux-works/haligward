---
name: archon-configurator
description: Inspect and safely manage the local Archon machine configuration.
---

# Archon Configurator

For machine administration, start with `archon-configurator guide` or
`archon-configurator guide --json`. The live guide describes the current
machine state, accepted schema and vocabularies, lock information, and
available mutation commands.

Use `archon-configurator show --json` for the effective non-secret machine
configuration, and `archon-configurator validate --json` before diagnosing
configuration failures. The configurator supports top-level keys,
environment knobs, runtime entries, and startup verification.

Use `archon-configurator get`, `set`, and `unset` for approved
top-level machine keys. Prefix environment keys with `environments.`, or
use `archon-configurator env show|set|unset` directly. The live guide
provides the supported key names and value forms.

Use `archon-configurator runtime` to manage machine runtime entries. For
everyday read-only host discovery, use `archon runtime guide`; it reports
registered adapters, available binaries, configured models, and tier routing.

Respect system-locked keys. A refusal identifies the controlling system
configuration; request the policy change from the system administrator.
Never copy credentials or secret values into configuration reports.
