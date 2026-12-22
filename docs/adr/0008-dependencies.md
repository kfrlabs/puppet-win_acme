# ADR 0008: Runtime dependencies limited to stdlib and archive

- Status: Accepted
- Date: 2026-12-22

## Context

Every dependency is code running on customer nodes. The module
needs Windows path types (`Stdlib::Windowspath`) and a
checksum-verifying, idempotent download/extract mechanism.
`puppet-letsencrypt` similarly depends on `stdlib` plus
platform modules, but this Windows-only module needs far fewer.

## Decision

* `puppetlabs/stdlib >= 8.0.0 < 11.0.0` — path/data types and
  helpers (`assert_private`, `to_json` via core/stdlib idioms).
* `puppet/archive >= 5.0.0 < 10.0.0` (Vox Pupuli maintained) —
  `archive` resource with SHA-256 verification and cleanup;
  extraction command is overridden explicitly with PowerShell
  `Expand-Archive` (see ADR 0004).
* Explicitly **not** depended on in 0.1.0: Chocolatey (install
  source is the upstream ZIP, ADR 0004), IIS modules (bindings
  are managed by win-acme itself, future ADR 0006 milestone),
  `puppetlabs-powershell` (tasks are plain Bolt PowerShell).
* Amended 2026-12-22 (0.2.0, ADR 0010): `puppetlabs/scheduled_task
  >= 5.0.0 < 6.0.0` — provides the `scheduled_task` resource type
  used for the managed `wacs.exe --renew` task. The type is not part
  of core Puppet/OpenVox, hence the explicit dependency (same
  pattern as `puppet/archive`).

## Consequences

* Two well-maintained dependencies; fixture clones in
  `.fixtures.yml` track their upstream `main` branches for tests
  while `metadata.json` bounds supported versions for users.
* Adding a dependency later requires updating this ADR,
  `metadata.json`, `.fixtures.yml` and the spec matrix together.
