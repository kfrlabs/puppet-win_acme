# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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

[0.1.0]: https://github.com/kfrlabs/puppet-win_acme/releases/tag/v0.1.0
