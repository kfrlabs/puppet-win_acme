# ADR 0006: Certificate resource design (frozen API, deferred implementation)

- Status: Superseded in part by ADR 0012 (implementation landed in
  0.3.0; the frozen parameter API below was kept unchanged, additive
  parameters were added on top)
- Date: 2026-12-22

## Context

The end goal of this module is managing certificates through
win-acme, analogously to `letsencrypt::certonly` in
`puppet-letsencrypt`. win-acme's domain object is the *renewal*:
an unattended `wacs.exe` invocation combines source, validation,
order, CSR, store and installation plugins, identified by
`--friendlyname` (title) and optionally `--id`. Renewals persist
as JSON state under the configuration path
(`%programdata%\<ClientName>\<BaseUri>`), and a scheduled task
runs `wacs.exe --renew`.

The 0.1.0 milestone explicitly does **not** implement certificate
management; the architecture must be validated first.

## Decision

* Defined type `win_acme::certificate` with the title as the
  win-acme friendly name. Frozen 0.1.0 parameters: `source`
  (`Win_acme::Source`: `iis`|`manual`|`csr`, required), `ensure`,
  `hosts`, `site_id`, `common_name`, `webroot`, `validation`
  (`Win_acme::Validation`), `validation_mode`, `installations`,
  `renewal_id`, `emailaddress`, `accept_tos`.
* In 0.1.0 the body is a single `fail()` with a clear
  "not implemented yet" message. Parameter *types* are enforced
  before the fail, so the API contract is testable now
  (spec/defines) without pretending to issue certificates.
* Planned implementation mapping (next milestone, to be confirmed
  by a follow-up ADR superseding the implementation notes here):
  create/update via one unattended `wacs.exe --source ...`
  `exec` guarded by state inspection (`--list` output and/or the
  renewal JSON files); `ensure => 'absent'` via
  `wacs.exe --cancel --friendlyname <title>`; revocation stays
  out of the catalog (`--revoke` is a deliberate operator action,
  exposed via Bolt task if needed). Account registration
  (`--emailaddress`/`--accepttos`) happens only when no account
  exists yet, using `emailaddress`/`accept_tos`.

## Consequences

* Users cannot accidentally half-configure certificates in 0.1.0;
  catalog compilation fails loudly and points here.
* API stability: parameter names/types above will not be renamed
  when the implementation lands; additive parameters may follow.
* Open questions for the implementation milestone: idempotence
  source of truth (CLI `--list` parsing vs renewal JSON files),
  handling of DNS validation plugins and their secrets (never in
  plaintext manifests; reference external data), and scheduled
  task ownership (win-acme creates it; module must not churn it).
