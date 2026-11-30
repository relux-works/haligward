---
name: archon-configurator
description: Inspect and safely manage the local Archon machine configuration.
---

# Archon Configurator

Start machine administration with `archon-configurator guide`. Use
`--format json` for structured guide data; `--json` remains an alias.

Discover the API with `archon-configurator q 'schema()'`. The schema lists
operations, parameters, fields, presets, vocabularies, and mutation safety.
Use `archon-configurator q '<operation>(...)'` for read-only queries. Queries
support batches separated by semicolons and field projections such as
`runtimes() { id enabled binary }`.

Use `archon-configurator m '<mutation>(...)'` for machine edits. Preview with
`--dry-run`; destructive changes require `--confirm` to apply. Check the
result and `ok` field before continuing. The query interface never performs
mutations, and the mutation interface never performs reads.

Legacy `show`, `validate`, `get`, `set`, `unset`, `env`, `runtime`, and
`startup-verification` commands remain available. Respect system-locked keys.
Secret build credential sections are not exposed through the agent API.

For everyday read-only host discovery, use `archon q 'runtimes()'` or
`archon guide`. Machine administration belongs to `archon-configurator`.
