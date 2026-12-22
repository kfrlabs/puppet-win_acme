# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

Goal 7 milestone: security, compatibility and integration
testing (see `docs/quality-security-review.md` and ADR 0016).

### Security

- Lock down `<install_dir>\.puppet\secrets\` (credential files,
  export passwords, DPAPI vault) to SYSTEM/Administrators only;
  it previously inherited the `%programfiles%` ACL, readable by
  every standard local user.
- Refuse `$install_dir` below a user profile, `Temp` or
  `AppData` (the SYSTEM renewal task executes from there), and
  refuse credentials embedded in `$proxy_url`.
- Add the `win_acme::revoke` Bolt task for deliberate,
  operator-triggered certificate revocation.

### Fixed

- Certificate name resolution in the shipped PowerShell helpers
  (`win-acme-certificate.ps1`, `win-acme-deploy.ps1`,
  `win-acme-facts.ps1`, `win-acme-renew.ps1`): match wacs store
  copies named `"<friendly name> @ <date>"` and SAN-only
  certificates (empty subject). Exact-match-only resolution
  made the certificate guard fail against every real
  wacs-issued certificate, re-issuing on every run (finding F11
  in `docs/quality-security-review.md`, caught by a live Pebble
  ACME test).
- `win_acme::revoke` Bolt task wording now matches upstream
  wacs semantics (revokes the most recent certificate; the
  renewal is kept).

### Changed

- Require `puppetlabs/stdlib >= 9.0.0` and use `stdlib::to_json`
  (removes stdlib 10 deprecation warnings on OpenVox 9).
- Pin test fixtures (archive v9.0.0, stdlib v10.2.0,
  scheduled_task v5.1.0) for reproducible CI/acceptance runs.
- Facts use `Facter::Core::Execution.execute` with a legacy
  fallback; the version fact escapes quotes in custom install
  paths.
- Acceptance workflow also runs on `windows-2025` (weekly
  schedule) and asserts the secrets-directory ACL and the
  certificate-absent path.

## [0.6.0] - 2026-12-22

Goal 6 milestone: automatic renewal wrapper and certificate
monitoring.

### Added

- Renewal wrapper (`win_acme::renewal`,
  `files/win-acme-renew.ps1`, ADR 0015): the managed scheduled
  task now runs the wrapper by default
  (`scheduled_task_use_wrapper`, `false` restores bare
  `wacs.exe --renew`). Single-instance lock (exit 75),
  bounded `wacs.exe --renew` retries with backoff
  (`renewal_max_attempts`, `renewal_retry_delay_minutes`),
  timestamped logs with retention
  (`renewal_log_retention_days`), and an atomic `status.json`
  (result/exit code/attempts/hook failures/per-certificate
  flags) under `<install_dir>\.puppet\renewal\`.
- Pre/post-renewal hooks: class-level `renewal_pre_hook` /
  `renewal_post_hook` (global pre failure aborts before
  wacs; post runs on success and failure) and per-certificate
  `win_acme::certificate` `$post_renewal_script` (new;
  `$pre_renewal_script` now also honoured by the wrapper).
  Wrapper per-certificate hooks run only for due (pre) or
  thumbprint-changed (post) certificates.
- Scheduled task options: `scheduled_task_random_delay`
  (ISO 8601 trigger delay, compatibility 4 when set) and
  `scheduled_task_enabled`.
- Certificate monitoring facts: structured
  `win_acme_certificates` (subject, SANs, issuer, serial,
  thumbprint, validity, days-to-expiry, status at
  `certificate_warning_days`/`certificate_critical_days`)
  via the deployed `win-acme-facts.ps1`, and
  `win_acme_renewal_status` from the wrapper status file.
  Public data only - never private keys or credentials. All
  facts honour `WIN_ACME_INSTALL_DIR`.
- `win_acme::status` Bolt task (read-only report),
  `docs/renewal-monitoring.md`, ADR 0015 and
  `examples/renewal-monitoring.pp`.

### Changed

- Default scheduled task command/arguments/description (now
  the wrapper) and the finite `win_acme::certificates`
  support directory now orders after the install directory
  when present.

## [0.5.0] - 2026-12-22

Goal 5 milestone: generic Windows certificate deployment
and service integrations.

### Added

- Generic deployment framework (`win_acme::deployment::*`,
  ADR 0014): one defined type per kind (`generic`, `iis`,
  `exchange`, `rds`, `ldaps`, `script`) over a shared
  private instance implementation and the shipped
  `win-acme-deploy.ps1` engine. Deployments copy
  certificates (with private keys) to target stores,
  write PFX/PEM exports (PBES2-encrypted PEM keys),
  set/verify private-key ACLs, and run pre/post hooks -
  only when the certificate thumbprint, configuration or
  live target state actually changed (applied-marker hash
  + per-target verification, same idempotence model as
  ADR 0012/0013).
- Service integrations: IIS HTTPS bindings via
  ServerManager (SNI, app-pool identity key ACL, optional
  recycle-on-change), Exchange service assignment via
  `Enable-ExchangeCertificate`, RDS role assignment via
  `Set-RDCertificate`, AD DS LDAPS store installation with
  ServerAuth EKU/SAN verification, and custom-script
  deployments for third-party applications with
  file-based `Sensitive` credentials. Each kind fails
  loudly when its platform cmdlets/modules are missing.
- Renewal-triggered deployment: `win_acme::certificate`
  `$deployments` reserves win-acme's script installation
  slot for the engine, so scheduled `wacs.exe --renew`
  runs redeploy with the exact new thumbprint;
  `$pre_renewal_script` runs before Puppet-driven
  creation. Example hook scripts are deployed under
  `.puppet\deployments\examples\`.
- `win_acme::deploy` Bolt task (Test/Apply/DeploySet),
  `docs/deployment.md`, ADR 0014, six
  `examples/deployment-*.pp` examples, rspec-puppet specs
  for all kinds/certificate wiring/type aliases, and
  Windows PowerShell logic tests (`run-tests.ps1` section
  5: generic apply/no-op/drift/renewal, EC DER builder,
  PBES2 import verification, key ACLs, IIS binding
  persistence, Exchange/RDS fail-loud, LDAPS gating,
  custom scripts, DeploySet, helper wiring).

## [0.4.0] - 2026-12-22

Goal 4 milestone: modular DNS-01 providers and authentication.

### Added

- `win_acme::plugin::<provider>` defined types (title = per-client
  provider account) for Cloudflare, Azure DNS (service principal
  and managed identity), RFC2136 (TSIG), OVH (shipped PowerShell
  script via win-acme's script plugin - OVH has no native
  win-acme plugin, verified against 2.4.1) and custom
  node-local DNS scripts. Each deploys/validates its mechanism
  independently; new providers need only a new defined type
  (+ plugin table entry or script).
- Secure credential handling (ADR 0013): provider secrets are
  `Sensitive`-only (Hiera-eyaml/Vault/ENC on the control side),
  written only as redacted files under
  `<install_dir>\.puppet\secrets\plugins\`, and materialized by
  the certificate helper into win-acme's DPAPI-encrypted vault;
  `wacs.exe` receives `vault://json/...` references only - no
  secrets in command lines, renewal/desired-state JSONs, logs
  or Puppet reports. Per-client credentials with
  least-privilege, zone-scoped tokens; rotation re-creates
  exactly the affected renewals.
- `win_acme::certificate` `$dns_provider` integration
  (validated type/title reference, provider-owned
  `validation_options` keys rejected, ordering against the
  provider manifest); wildcards via DNS-01; challenge-record
  cleanup by every provider.
- Native plugin deployment: separate-download win-acme plugin
  ZIPs (Cloudflare/Azure/RFC2136) resolved per `$win_acme::version`
  from the new checksum-verified `win_acme::plugin_releases`
  Hiera table, with `$plugin_download_url`/`$plugin_checksum`
  overrides.
- Global DNS propagation/timeout settings on `win_acme`:
  `dns_prevalidate`, `dns_prevalidate_retry_count`,
  `dns_prevalidate_retry_interval`, `dns_servers`,
  `script_timeout` (rendered into `settings.json`, upstream
  defaults), plus per-script-provider
  `propagation_delay_seconds`.
- `files/dns-ovh.ps1` (signed OVH API create/delete + zone
  refresh, credential-file based), provider documentation
  (`docs/dns-providers.md`), ADR 0013, five
  `examples/certificate-dns-*.pp` examples, and DNS challenge
  tests: rspec-puppet provider/certificate integration specs,
  Windows PowerShell logic tests
  (`spec/acceptance/support/`: OVH stub with signature
  verification, DPAPI vault roundtrip/rotation, argv
  separation) and opt-in real-issuance acceptance contexts.

### Changed

- `settings.json` now also pins `Security.EncryptConfig`,
  `Validation.PreValidateDns*`/`DnsServers`, `Script.Timeout`
  and `Secrets.Json.FilePath` (win-acme vault inside the install
  directory); `$dns_provider` therefore requires
  `manage_config => true`.
- `Win_acme::Validation` gained `rfc2136`; new types
  `Win_acme::DnsProvider`, `Win_acme::AzureEnvironment`,
  `Win_acme::TsigAlgorithm`, `Win_acme::OvhEndpoint`.
- Fixed a latent helper bug found by the new Windows tests:
  `@('--' + $name, $value)` joined flag+value into one argument
  (PowerShell comma binds tighter than `+`); the
  `validation_options` loop now precomputes the flag like the
  provider loop.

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

[0.4.0]: https://github.com/kfrlabs/puppet-win_acme/releases/tag/v0.4.0
[0.3.0]: https://github.com/kfrlabs/puppet-win_acme/releases/tag/v0.3.0
[0.2.0]: https://github.com/kfrlabs/puppet-win_acme/releases/tag/v0.2.0
[0.1.0]: https://github.com/kfrlabs/puppet-win_acme/releases/tag/v0.1.0
