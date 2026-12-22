# win_acme

[![CI](https://github.com/kfrlabs/puppet-win_acme/actions/workflows/ci.yml/badge.svg)](https://github.com/kfrlabs/puppet-win_acme/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)

#### Table of Contents

1. [Description](#description)
2. [Setup](#setup)
   * [What win_acme affects](#what-win_acme-affects)
   * [Beginning with win_acme](#beginning-with-win_acme)
3. [Usage](#usage)
4. [Reference](#reference)
5. [Limitations](#limitations)
6. [Development](#development)
7. [License](#license)
8. [Authors](#authors)

## Description

`win_acme` installs and configures [win-acme](https://www.win-acme.com/)
(wacs), a popular ACMEv2 client for Windows used with Let's Encrypt,
ZeroSSL and other ACME certificate authorities, on Windows Server.

The module is inspired architecturally by the
[Vox Pupuli `letsencrypt` module](https://github.com/voxpupuli/puppet-letsencrypt)
(container class, `manage_*` flags, documented parameters, Hiera data)
but is written specifically for Windows and the win-acme plugin model.
Windows-specific operations (archive extraction) use PowerShell, and
Bolt tasks are provided for ad-hoc renewal operations.

**Status: 0.2.0 — installation and configuration.** This release
installs a pinned win-acme release (idempotent, checksum-verified,
upgradeable/downgradable by changing `$version`), manages
`settings.json` (ACME server incl. Let's Encrypt production/staging
presets, account/notification email, proxy and global defaults) and
the daily `wacs.exe --renew` scheduled task. Certificate and renewal
management (`win_acme::certificate`) is designed — its public API is
frozen and documented — but not yet implemented; it fails fast with a
clear message. See
[ADR 0006](docs/adr/0006-certificate-resource-design.md),
[ADR 0010](docs/adr/0010-install-idempotence-upgrade-scheduled-task.md)
and [Limitations](#limitations).

## Setup

### Supported platforms

| Operating system   | Puppet / OpenVox |
| ------------------ | ---------------- |
| Windows Server 2016 | Puppet 8 / OpenVox 8 |
| Windows Server 2019 | Puppet 8 / OpenVox 8 |
| Windows Server 2022 | Puppet 8 **or** Puppet 9 / OpenVox 9 |
| Windows Server 2025 | Puppet 8 **or** Puppet 9 / OpenVox 9 |

The maintained Puppet 8 and Puppet 9 code lines are tested as
OpenVox 8 and OpenVox 9 respectively (see
[ADR 0002](docs/adr/0002-platform-support.md)). Only the `x64`
architecture is the default; `x86` and `arm64` release assets are
supported through the `arch` parameter.

Module dependencies (see `metadata.json`):

* `puppetlabs/stdlib >= 8.0.0 < 11.0.0`
* `puppet/archive >= 5.0.0 < 10.0.0`
* `puppetlabs/scheduled_task >= 5.0.0 < 6.0.0` (provides the
  `scheduled_task` resource type)

### What win_acme affects

* Downloads the pinned win-acme release ZIP over HTTPS and extracts
  it into `install_dir` (default `C:\Program Files\win-acme`),
  verified against the release SHA-256 checksum *before* extraction.
  The verified ZIP is retained in `<install_dir>\.cache\win-acme.zip`
  — its checksum makes installs idempotent and turns a `$version`
  change (upgrade or downgrade) into a verified re-install — and a
  `.win-acme-installed` marker records version/arch/source/SHA-256.
* Manages `settings.json` in `install_dir` (ACME server + derived
  test server, client name, account/notification email, proxy,
  version check, renewal days). Set `manage_config => false` to
  leave an existing hand-maintained `settings.json` untouched;
  upgrades never overwrite `settings.json` (the release ZIP ships
  only `settings_default.json`).
* Manages the daily scheduled task `<client_name> renewal`
  (default `win-acme renewal`, 09:00) running `wacs.exe --renew`.
  Disable with `manage_scheduled_task => false`.
* With `ensure => 'absent'`, removes the scheduled task first, then
  `install_dir` recursively. win-acme state under
  `%programdata%\win-acme\...` (accounts, renewals) is preserved.

It does **not** yet create ACME accounts, request certificates, or
touch IIS bindings. Nothing else on the node is modified.

### Beginning with win_acme

The target node needs outbound HTTPS access to
`github.com` (release download) — or set `download_url`/`checksum`
to install from an internal artifact mirror. Puppet must run with
administrator privileges, as with any software installation on
Windows.

```puppet
include win_acme
```

## Usage

Install win-acme with defaults (version `2.4.1.2444`, `x64`,
Let's Encrypt production, daily renewal task):

```puppet
include win_acme
```

Pin a version, architecture and ACME server (presets `letsencrypt`,
`letsencrypt-staging`, `zerossl`, or any explicit `https://` URL):

```puppet
class { 'win_acme':
  version     => '2.4.1.2444',
  arch        => 'x64',
  acme_server => 'letsencrypt',
}
```

Use the Let's Encrypt staging server (e.g. for testing; the
production endpoint is written as the test server automatically)
and set the contact/notification email:

```puppet
class { 'win_acme':
  acme_server   => 'letsencrypt-staging',
  account_email => 'acme-admin@example.com',
}
```

Upgrade or downgrade by changing `$version`. Known releases with
verified checksums are `2.4.1.2444` (default) and `2.2.9.1701`;
any other version requires an explicit `download_url` + `checksum`.
`settings.json` and win-acme's `%programdata%` state survive the
program-file replacement:

```puppet
class { 'win_acme':
  version => '2.2.9.1701', # downgrade; omit/change back to upgrade
}
```

Install from an internal mirror (HTTPS URL + checksum both required;
never reused silently from the release table):

```puppet
class { 'win_acme':
  download_url => 'https://artifacts.example.com/win-acme/v2.4.1.2444/win-acme.v2.4.1.2444.x64.pluggable.zip',
  checksum     => '2faa095ea5264191a219b6935d56e59e2ef6153ab651d919e009ecfe72371630',
}
```

Adjust the renewal schedule/global defaults, or opt out of task /
settings management entirely:

```puppet
class { 'win_acme':
  renewal_days        => 30,
  scheduled_task_time => '03:30',
  # manage_scheduled_task => false, # do not touch the task
  # manage_config         => false, # keep hand-maintained settings.json
}
```

Remove win-acme (scheduled task first, then the install directory;
`%programdata%` state is kept):

```puppet
class { 'win_acme':
  ensure => 'absent',
}
```

See `examples/` for ready-to-use declarations.

### Bolt tasks

Ad-hoc operations that do not need a catalog run:

```shell
# Renew all due certificates (optionally: --friendlyname <pattern>, --force)
bolt task run win_acme::renew --nodes <node>
bolt task run win_acme::renew friendlyname=example.com force=true --nodes <node>

# List configured renewals
bolt task run win_acme::list --nodes <node>
```

### Certificate management (roadmap)

The planned `win_acme::certificate` defined type — one resource per
win-acme renewal, titled by friendly name — is specified in
[ADR 0006](docs/adr/0006-certificate-resource-design.md). Until that
milestone, declaring it fails fast:

```puppet
# NOT YET IMPLEMENTED — fails catalog compilation with a clear message.
win_acme::certificate { 'example.com':
  source => 'manual',
  hosts  => ['example.com'],
}
```

## Reference

* Auto-generated API reference: [REFERENCE.md](REFERENCE.md)
  (regenerate with `bundle exec rake strings:generate:reference`)
* [Architecture overview](docs/architecture.md)
* Architecture Decision Records: [docs/adr/](docs/adr/)

## Limitations

* Certificate/renewal management is designed but not implemented yet
  (see ADR 0006). Plan a follow-up milestone before relying on this
  module for issuance. ACME *account* registration likewise happens
  inside `wacs.exe` on first unattended registration; the module
  only configures the contact/notification email in `settings.json`
  (ADR 0011).
* Only the `pluggable` win-acme release edition is supported
  (upstream stopped shipping `trimmed` assets in 2.4.x; see
  [ADR 0004](docs/adr/0004-install-source.md)).
* Only known releases (with published URL + SHA-256 in
  `data/common.yaml`: `2.4.1.2444` and `2.2.9.1701`) can be installed
  unless `$download_url` and `$checksum` are set explicitly.
* `settings.json` management covers a deliberate subset of win-acme
  settings (ACME server/test server, client name, account email,
  proxy, version check, renewal days). Other settings keep upstream
  defaults from `settings_default.json`. The notification email uses
  the 2.4.x schema and has no effect on 2.2.x (ADR 0011).
* If extraction is interrupted mid-way, delete
  `<install_dir>\.cache\win-acme.zip` to force a verified
  re-download/re-extraction on the next run (ADR 0010).
* The `win_acme_version` / `win_acme_installed` facts check the
  default install directory; they do not follow a custom
  `$install_dir`.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md). In short:

```shell
bundle install
bundle exec rake validate lint check rubocop
bundle exec rake spec
```

CI runs static validation and the unit matrix (OpenVox 8 / 9) on
every pull request, and a Windows acceptance smoke test (real
`puppet apply` on a `windows-2022` runner) is available via manual
dispatch of the *Acceptance* workflow — see ADR 0009.

## License

Apache License 2.0 — see [LICENSE](LICENSE).

## Authors

* kfrlabs

Upstream software: [win-acme](https://github.com/win-acme/win-acme)
by Wouter Tinus and contributors (not affiliated with this module).
Architectural inspiration: Vox Pupuli
[`puppet-letsencrypt`](https://github.com/voxpupuli/puppet-letsencrypt).
