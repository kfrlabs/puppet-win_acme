# ADR 0011: ACME server presets, account email and extended settings.json subset

- Status: Accepted
- Date: 2026-12-22
- Extends: ADR 0005 (configuration via a managed subset of settings.json)

## Context

ADR 0005 deliberately managed only client name, ACME server and
proxy. Goal 2 additionally requires: Let's Encrypt production and
staging selection, account email configuration, and global defaults
without overwriting user-managed configuration unexpectedly.
win-acme stores the ACME *account* (including its registration
email) as its own state under `%programdata%\<ClientName>\<BaseUri>`,
created by `wacs.exe` during first registration; `settings.json`
has no account-email key. The only global email slots in
`settings.json` are the notification settings
(`Notification.Email.ReceiverAddresses` in the 2.4.x schema).

## Decision

* `$acme_server` accepts presets `letsencrypt` (production),
  `letsencrypt-staging` and `zerossl`, or any explicit `https://`
  ACMEv2 URL; anything else fails compilation. The default remains
  the explicit Let's Encrypt production URL (backwards compatible).
* `$acme_server_test` (`Acme.DefaultBaseUriTest`) defaults to being
  derived: production <-> staging for Let's Encrypt, `null`
  otherwise (the win-acme 2.4.x upstream default). An explicit
  parameter always wins.
* `$account_email` (validated `Win_acme::Email`) is written as the
  single entry of `Notification.Email.ReceiverAddresses`. It is
  documented as the operator contact/notification address; the
  module never fabricates ACME account state — account registration
  remains `wacs.exe`'s job at first unattended renewal (ADR 0006
  milestone), where the same address should be passed as
  `--emailaddress`.
* Additive global defaults: `$version_check`
  (`Client.VersionCheck`, default `false` = upstream) and
  `$renewal_days` (`ScheduledTask.RenewalDays`, default 55 =
  upstream). All other keys stay at upstream defaults.
* All dynamic strings are JSON-encoded with `to_json` in Puppet code
  before reaching the template, so values containing quotes or
  backslashes cannot corrupt `settings.json`. The section name is
  rendered as upstream `Acme` (2.4.x schema; 2.2.x binds
  case-insensitively and keeps defaults for unknown nested keys).
* User-configuration protection is explicit: set
  `manage_config => false` to leave an existing `settings.json`
  completely untouched. Upgrades only replace files shipped in the
  release ZIP (never `settings.json`); hand edits to *managed* keys
  with `manage_config => true` are reverted, as usual for Puppet.

## Consequences

* One documented contact address covers notification mail now and
  ACME account registration at the certificate milestone.
* Pinning win-acme 2.2.9.1701 renders the 2.4.x notification schema;
  2.2.x ignores the nested keys and uses its flat defaults — the
  notification receiver then has no effect. Documented in README;
  the module default (2.4.1.2444) is unaffected.
* Extending the managed subset remains additive (parameter +
  template key), per ADR 0005.
