# ADR 0005: Configuration via a managed subset of settings.json

- Status: Accepted
- Date: 2026-12-22

## Context

win-acme reads `settings.json` next to `wacs.exe`; when absent it
is created from the shipped `settings_default.json` on first run.
The full upstream schema has dozens of keys (UI, ACME, execution,
proxy, cache, ...). Managing all of them in 0.1.0 would create a
large, brittle API surface.

## Decision

* `win_acme::config` renders `settings.json` from
  `templates/settings.json.epp` and manages exactly:
  `Client.ClientName` (`$client_name`), `ACME.DefaultBaseUri`
  (`$acme_server`), `Proxy.Url` (`$proxy_url`, defaulting to
  upstream's `[System]`), plus fixed upstream defaults for
  `Client.ConfigurationPath`/`LogPath`/`VersionCheck`, `UI.*`,
  `ACME.DefaultBaseUriTest`/`PostAsGet`.
* The rendered file must remain valid JSON (verified by rendering
  the EPP template in validation). `$proxy_url` is JSON-encoded
  in Puppet code (`to_json`) rather than interpolated raw.
* Unmanaged keys keep upstream defaults because the shipped
  `settings_default.json` semantics apply to missing keys.

## Consequences

* Changing `$client_name` changes win-acme's default
  configuration path (`%programdata%\<ClientName>\<BaseUri>`)
  and therefore selects a different renewal store — documented
  on the parameter.
* Extending coverage (for example `VersionCheck`, preferred
  issuer, cache path) is additive: new optional parameters plus
  template keys, no structural change.
