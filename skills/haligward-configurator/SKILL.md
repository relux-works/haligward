---
name: haligward-configurator
description: Inspect and safely manage Haligward machine configuration.
---

# Haligward Configurator

Start machine administration with `haligward-configurator guide`. The guide
summarizes the live host, current configuration, and safe next steps.

Discover the API with `haligward-configurator q 'schema()'`. The schema lists
read operations, fields, projections, presets, mutations, and guide topics.

Use `haligward-configurator q` for read-only queries. Queries can be batched
with semicolons and can select compact or JSON output.

Use `haligward-configurator m` for machine edits. Preview changes with
`--dry-run`; destructive unsets require `--confirm`.

For everyday read-only host discovery, use `haligward q 'runtimes()'` or
`haligward guide`. Machine administration belongs to `haligward-configurator`.

Legacy `archon` and `archon-configurator` symlinks remain supported.
