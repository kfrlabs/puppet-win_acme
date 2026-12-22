# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] - 2026-12-22

Goal 3 milestone: certificate lifecycle management.

### Added

- `win_acme::certificate` defined type (title = win-acme friendly
  name): manages creation, configuration and renewal of ACME
  certificates for `manual`, `iis` and `csr` sources with multiple
  hosts/SANs (incl. wildcards), HTTP-01/DNS-01/TLS-ALPN-01
  validation, per-certificate production/staging ACME servers,
  certificate-store (`LocalMachine\My`, `WebHosting`, ...) plus
  `.pfx`/`.pem`/central exports, private-key properties (CSR
  plugin, OCSP must-staple, key reuse, key ACLs, keep-existing),
  and configurable renewal freshness. `ensure => 'absent'`
  cancels the renewal via `wacs.exe --cancel` without touching
  issued certificates or bindings.
- Idempotence: a secret-free desired-state JSON per certificate
  under `<install_dir>\.puppet\certificates\` and a shipped
  PowerShell helper (`files/win-acme-certificate.ps1`) that builds
  the unattended `wacs.exe` command line, guards creation on
  applied-configuration hash + renewal existence + store/export
  freshness, and redacts export passwords from all output.
  Password parameters are `Sensitive[String]`; plain strings are
  refused and credential-shaped `validation_options` keys fail
  compilation (ADR 0012).
- Global private-key settings on the `win_acme` class:
  `rsa_key_bits`, `ec_curve`, `private_key_exportable`
  (rendered into `settings.json`).
- New data types `Win_acme::StorePlugin`, `Win_acme::CsrPlugin`,
  `Win_acme::Hostname`; `Win_acme::Validation` extended with
  DNS/HTTP provider plugins; `validation_mode` gained
  `tls-alpn-01`.
- Examples (`examples/certificate-*.pp`), ADR 0012, README and
  architecture updates; acceptance coverage for the absent flow
  plus opt-in real staging issuance.

### Changed

- `win_acme::certificate` no longer fails fast: the frozen ADR
  0006 API is implemented (additive parameters only). Certificates
  are renewed by the existing daily `wacs.exe --renew` scheduled
  task; creates pass `--notaskscheduler` so win-acme never creates
  a competing task.

## [0.2.0] - 2026-12-22

Goal 2 milestone: reliable win-acme installation and configuration.
Certificate management (`win_acme::certificate`) remains designed
but not implemented (see ADR 0006).

### Added

- Idempotent installation and upgrade/downgrade: the verified
  release ZIP is retained at `<install_dir>\.cache\win-acme.zip`;
  its SHA-256 checksum is the upgrade trigger and a
  `.win-acme-installed` marker records version/arch/source/SHA-256
  (ADR 0010). Fixes 0.1.0 re-downloading on every run.
- Previous official release `2.2.9.1701` (x64/x86/arm64, verified
  SHA-256) in the `win_acme::releases` table alongside `2.4.1.2444`.
- Managed daily scheduled task (`wacs.exe --renew`, default name
  `win-acme renewal` at 09:00) via `puppetlabs/scheduled_task`;
  parameters `manage_scheduled_task`, `scheduled_task_name`,
  `scheduled_task_time`. Removed before the install directory on
  uninstall.
- ACME server presets (`letsencrypt`, `letsencrypt-staging`,
  `zerossl`) plus explicit `https://` URLs; derived/overridable
  test server (`acme_server_test`); `account_email` notification
  contact; global defaults `version_check` and `renewal_days`
  (ADR 0011).
- Integrity hardening: `Win_acme::Checksum` (64-hex, lowercased),
  `Win_acme::DownloadUrl` (HTTPS/`puppet://` only),
  `checksum_verify`, and a hard failure when `download_url` is set
  without `checksum`.
- Tests: unit coverage for presets, email, task, custom time/name,
  manage flags, failure modes and the 2.2.9.1701 upgrade path
  (100% resource coverage); acceptance contexts for
  downgrade/upgrade, staging+email, scheduled task and uninstall;
  Windows CI smoke assertions for task/marker/cache.
- Examples (`examples/*.pp`), ADR 0010/0011, README/architecture
  updates.

### Changed

- `settings.json` strings are JSON-encoded (`to_json`); section
  rendered as upstream `Acme`. First 0.2.0 run re-downloads into
  `.cache` once, then converges idempotently.

## [0.1.0] - 2026-12-22

Initial module skeleton. Certificate management is intentionally not
implemented yet; the `win_acme::certificate` API is designed and
fails fast (see `docs/adr/0006-certificate-resource-design.md`).

### Added

- `win_acme` main class: installs win-acme `2.4.1.2444` (pluggable
  release asset, SHA-256 verified) into `C:\Program Files\win-acme`
  and manages `settings.json` (ACME server, client name, proxy).
- Parameters: `ensure`, `version`, `arch`, `install_dir`,
  `download_url`, `checksum`, `acme_server`, `client_name`,
  `proxy_url`, `manage_install`, `manage_config`.
- Known-release table (`win_acme::releases`) in Hiera data with
  download URLs and SHA-256 checksums for `x64`, `x86` and `arm64`.
- Private `win_acme::install` (archive download/extraction via
  PowerShell `Expand-Archive`) and `win_acme::config`
  (`settings.json` EPP template) classes.
- `win_acme::certificate` defined type: frozen public API, fails
  fast until the certificate management milestone.
- Data types: `Win_acme::Arch`, `Win_acme::Version`,
  `Win_acme::Source`, `Win_acme::Validation`.
- Custom facts: `win_acme_version`, `win_acme_installed`.
- Bolt tasks: `win_acme::renew`, `win_acme::list`.
- PDK/Vox-Pupuli-style tooling: Gemfile (voxpupuli-test, OpenVox),
  Rake tasks (`validate`, `lint`, `check`, `rubocop`, `spec`,
  `strings:generate:reference`), `.pdkignore`, RuboCop and
  puppet-lint configuration.
- Unit tests (rspec-puppet) for supported Windows releases
  (2016, 2019, 2022, 2025) and failure modes; beaker-style
  acceptance spec skeleton.
- GitHub Actions CI (static validation + OpenVox 8/9 unit matrix)
  and a manual-dispatch Windows acceptance smoke workflow.
- Documentation: README, generated REFERENCE, architecture
  overview and Architecture Decision Records (ADR 0001-0009).

[0.3.0]: https://github.com/kfrlabs/puppet-win_acme/releases/tag/v0.3.0
[0.2.0]: https://github.com/kfrlabs/puppet-win_acme/releases/tag/v0.2.0
[0.1.0]: https://github.com/kfrlabs/puppet-win_acme/releases/tag/v0.1.0
