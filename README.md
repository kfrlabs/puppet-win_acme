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

**Status: 0.6.0 — installation, configuration, certificates, DNS providers, certificate deployment, automatic renewal and certificate monitoring.**
This release installs a pinned win-acme release (idempotent,
checksum-verified, upgradeable/downgradable by changing `$version`),
manages `settings.json` (ACME server incl. Let's Encrypt
production/staging presets, account/notification email, proxy,
global defaults, private-key settings and DNS pre-validation
settings) and the daily `wacs.exe --renew` scheduled task, manages
certificates through `win_acme::certificate` (one resource per
win-acme renewal: manual/IIS/CSR sources, multiple hosts/SANs,
HTTP-01/DNS-01/TLS-ALPN-01, production/staging, certificate
stores plus PFX/PEM export, private-key properties, renewal —
idempotently, without secrets in Puppet reports), and provides
modular DNS-01 providers as `win_acme::plugin::<provider>`
instances (Cloudflare, Azure DNS, RFC2136 native plugins;
OVH and custom PowerShell scripts) with `Sensitive`-only
credentials delivered to win-acme's DPAPI secret vault — never
in command lines, logs or reports. See
[ADR 0013](docs/adr/0013-dns-providers.md),
[ADR 0012](docs/adr/0012-certificate-resource-implementation.md),
[ADR 0010](docs/adr/0010-install-idempotence-upgrade-scheduled-task.md),
[docs/dns-providers.md](docs/dns-providers.md) and
[Limitations](#limitations). This release adds the generic
deployment framework (`win_acme::deployment::*`): store
copies, PFX/PEM exports and private-key ACLs plus modular
IIS/Exchange/RDS/LDAPS/custom-script integrations, all
change-triggered (including from scheduled renewals) -
see [ADR 0014](docs/adr/0014-certificate-deployment.md)
and [docs/deployment.md](docs/deployment.md). This release adds the
automatic-renewal wrapper and certificate monitoring
([ADR 0015](docs/adr/0015-renewal-wrapper-monitoring-facts.md),
[docs/renewal-monitoring.md](docs/renewal-monitoring.md)): the
daily scheduled task now runs `win-acme-renew.ps1` by default
(single-instance lock, bounded retries with backoff, timestamped
logs, `status.json`, global and per-certificate pre/post-renewal
hooks - due/changed certificates only), plus the structured
`win_acme_certificates` / `win_acme_renewal_status` Facter facts
(subject, SANs, issuer, expiry, thumbprint, status at
configurable warning/critical thresholds - never private keys)
and a `win_acme::status` Bolt task.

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

* `puppetlabs/stdlib >= 9.0.0 < 11.0.0`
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
  (default `win-acme renewal`, 09:00) running the renewal wrapper
  `win-acme-renew.ps1` (locking, retries with backoff, hooks,
  logs, `status.json` under `<install_dir>\.puppet\renewal\`);
  `scheduled_task_use_wrapper => false` restores a bare
  `wacs.exe --renew` task. Disable with
  `manage_scheduled_task => false`. See
  [docs/renewal-monitoring.md](docs/renewal-monitoring.md).
* With `ensure => 'absent'`, removes the scheduled task first, then
  `install_dir` recursively. win-acme state under
  `%programdata%\win-acme\...` (accounts, renewals) is preserved.
* With `win_acme::certificate` resources: creates/updates win-acme
  renewals (one unattended `wacs.exe --source` run per changed
  certificate), which issue certificates into the configured
  stores/exports and IIS bindings. Desired state is recorded under
  `<install_dir>\.puppet\certificates\`, export passwords (when
  given as `Sensitive`) under `<install_dir>\.puppet\secrets\`.
  `ensure => 'absent'` cancels the renewal (`wacs.exe --cancel`)
  and removes those artifacts; issued certificates and bindings
  are kept.
* Global private-key settings in `settings.json`
  (`rsa_key_bits`, `ec_curve`, `private_key_exportable`) apply to
  certificates issued after they change.
* With `win_acme::deployment::*` resources: delivers
  certificates to additional stores, PFX/PEM exports and
  private-key ACLs, and to IIS bindings, Exchange services,
  RDS roles, AD DS LDAPS or custom scripts - on Puppet runs
  and after every scheduled renewal (via win-acme's script
  installation plugin), but only when the certificate or
  configuration changed. Desired state, pre/post hooks and
  Sensitive export passwords live under
  `<install_dir>\.puppet\deployments\` and
  `<install_dir>\.puppet\secrets\deployments\`.
* With `win_acme::plugin::*` providers: deploys the provider's
  win-acme plugin (separate-download ZIP, checksum-verified) next
  to `wacs.exe` where a native plugin exists, writes provider
  credentials (Sensitive only) under
  `<install_dir>\.puppet\secrets\plugins\`, and materializes them
  into win-acme's DPAPI-encrypted secret vault
  (`<install_dir>\.puppet\secrets\win-acme-secrets.json`, pinned
  via `Secrets.Json.FilePath` in the managed `settings.json`) —
  certificates reference them as `vault://json/...` only. The
  whole `<install_dir>\.puppet\secrets\` tree (credential files,
  export passwords and the vault) is locked down to
  SYSTEM/Administrators only (ADR 0016) — without that it would
  inherit the `%programfiles%` ACL and be readable by every
  standard local user.

The module does **not** register ACME accounts with fabricated
state (win-acme creates the account on first unattended use), and
Puppet never revokes certificates — revocation stays a deliberate
operator action via the `win_acme::revoke` Bolt task. For the
same reason `$install_dir` inside a user profile, `Temp` or
`AppData` is refused at compile time (the renewal task runs as
SYSTEM from there), and `$proxy_url` must not embed credentials
(`settings.json` stores it in plain text). See
[docs/quality-security-review.md](docs/quality-security-review.md).

### Beginning with win_acme

The target node needs outbound HTTPS access to
`github.com` (release download) — or set `download_url`/`checksum`
to install from an internal artifact mirror — and outbound HTTPS
to the ACME server. Certificate validation additionally needs
inbound reachability depending on the plugin (port 80 for HTTP-01
self-hosting, 443 for TLS-ALPN-01, or DNS API/file-system access
for DNS-01/filesystem). Puppet must run with administrator
privileges, as with any software installation on Windows.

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

# Deploy one certificate deployment now (or only test for changes)
bolt task run win_acme::deploy manifestpath='C:\\Program Files\\win-acme\\.puppet\\deployments\\iis\\web.json' --nodes <node>
bolt task run win_acme::deploy mode=Test manifestpath=... --nodes <node>

# Report certificate expiry/status + last renewal run (read-only)
bolt task run win_acme::status --nodes <node>

# Revoke a certificate and remove its renewal (irreversible!)
bolt task run win_acme::revoke friendlyname=example.com --nodes <node>
```

### Certificates

`win_acme::certificate` declares one win-acme renewal. The title is
the win-acme friendly name. Declare the `win_acme` class first; the
daily scheduled task then renews every declared certificate before
expiry.

Certificate for an IIS site (HTTP-01 self-hosted validation, stored
in `WebHosting`/`My` and bound by the IIS installation plugin):

```puppet
include win_acme

win_acme::certificate { 'example.com':
  source => 'iis',
  hosts  => ['example.com', 'www.example.com'],
}
```

Explicit host names with SANs and a wildcard, validated by writing
challenge files into a webroot:

```puppet
win_acme::certificate { 'example.com':
  source     => 'manual',
  hosts      => ['example.com', 'www.example.com', '*.example.com'],
  webroot    => 'C:\inetpub\wwwroot',
  validation => 'filesystem',
  installations => [], # certificate store only, no IIS bindings
}
```

DNS-01 through a node-local script (the script owns the DNS
provider credentials — Puppet never sees them), and TLS-ALPN-01 is
available with `validation => 'selfhosting'`,
`validation_mode => 'tls-alpn-01'`:

```puppet
win_acme::certificate { 'example.com':
  source             => 'manual',
  hosts              => ['example.com', '*.example.com'],
  validation         => 'script',
  validation_mode    => 'dns-01',
  validation_options => { 'dnsscript' => 'C:\win-acme\dns.cmd' },
  installations      => [],
}
```

Certificate store plus `.pfx`/`.pem` export, private-key ACLs and
Sensitive export passwords:

```puppet
win_acme::certificate { 'example.com':
  source            => 'manual',
  hosts             => ['example.com', 'www.example.com'],
  stores            => ['certificatestore', 'pfxfile', 'pemfiles'],
  certificate_store => 'My', # LocalMachine\My
  pfx_path          => 'C:\certificates\pfx',
  pfx_password      => Sensitive('change-me'), # from ENC/Hiera, not literally
  pem_path          => 'C:\certificates\pem',
  pem_password      => Sensitive('change-me-too'),
  key_acl_read      => ['NT AUTHORITY\NETWORK SERVICE'],
  installations     => [],
}
```

Test against the Let's Encrypt staging environment per certificate
(or globally with the class preset), and remove a renewal without
touching the issued certificate or its bindings:

```puppet
win_acme::certificate { 'example.com':
  source      => 'manual',
  hosts       => ['example.com'],
  acme_server => 'letsencrypt-staging',
}

win_acme::certificate { 'old.example.com':
  ensure => 'absent',
  source => 'manual',
}
```

How idempotence works: each resource writes a secret-free
desired-state JSON under `<install_dir>\.puppet\certificates\` and
a PowerShell helper creates the renewal with one unattended
`wacs.exe --source` run. Before running, a guard verifies that the
previously applied configuration (hashed, including the password
files) still matches, that the renewal still exists, and that
every configured store holds a fresh certificate or the expected
export files. Steady-state runs therefore change and issue
nothing; changing a parameter, deleting the renewal or the
certificate, or approaching expiry re-creates exactly that one
renewal. Secrets: passwords are `Sensitive`, reach the node only
as redacted file content, are handed to `wacs.exe` by the helper
at runtime, and are redacted from its output — they never appear
in reports. DNS credentials likewise never go through
`win_acme::certificate` (`validation_options` credential-shaped
keys fail compilation, as before); they are declared on
`win_acme::plugin::*` providers instead (next section). See
[ADR 0012](docs/adr/0012-certificate-resource-implementation.md),
[ADR 0013](docs/adr/0013-dns-providers.md) and
`examples/certificate-*.pp`.

### DNS-01 providers

`win_acme::plugin::cloudflare`, `::azure`, `::rfc2136`, `::ovh`
and `::script` each declare one per-client DNS provider account.
Capabilities were verified against win-acme 2.4.1 first (see
[docs/dns-providers.md](docs/dns-providers.md) for the matrix):
Cloudflare/Azure/RFC2136 are native win-acme plugins shipped as
separate downloads (deployed checksum-verified by the module);
OVH has no native win-acme plugin, so it uses the shipped
PowerShell script `files/dns-ovh.ps1`; custom providers use
win-acme's script plugin with node-local PowerShell scripts.

Credentials are `Sensitive` only (from Hiera-eyaml, a Vault
Hiera backend or an ENC on the control side — never literals or
plain YAML). Puppet writes them only as redacted files; the
helper DPAPI-encrypts them into win-acme's own secret vault and
`wacs.exe` receives `vault://json/...` references only, so
secrets never appear in command lines, renewal JSONs, logs or
reports, and scheduled renewals keep working. Use one instance
per client with least-privilege, zone-scoped tokens (details
per provider in docs/dns-providers.md). Propagation waiting is
configured globally (`dns_prevalidate*` on the `win_acme`
class; script providers add `propagation_delay_seconds`), and
every provider deletes its challenge records after validation.

```puppet
include win_acme

win_acme::plugin::cloudflare { 'prod':
  api_token => Sensitive('eyaml:...'), # Zone DNS Edit + Zone Read, from ENC/Hiera
}

win_acme::certificate { 'example.com':
  source          => 'manual',
  hosts           => ['example.com', '*.example.com'],
  validation      => 'cloudflare',
  validation_mode => 'dns-01',
  dns_provider    => 'cloudflare/prod',
  installations   => [],
}
```

Azure supports service-principal or managed-identity auth,
RFC2136 takes a TSIG-signed server, and `win_acme::plugin::script`
wraps any node-local create/delete PowerShell scripts with
file-based and vault-based credential delivery. See
`examples/certificate-dns-*.pp` and
[docs/dns-providers.md](docs/dns-providers.md).

### Deployments

`win_acme::deployment::*` delivers a certificate to the
places that consume it - additional stores, PFX/PEM
exports, private-key ACLs, and service targets - only
when the certificate or configuration changed. Services
do not all consume certificates the same way, so each
kind implements its own mechanism (details in
[docs/deployment.md](docs/deployment.md)):

| Kind | Mechanism |
| --- | --- |
| `win_acme::deployment` (generic) | store copies, PFX/PEM exports, key ACLs, pre/post hooks |
| `win_acme::deployment::iis` | HTTPS binding thumbprint/store/SNI via ServerManager; app-pool key ACL; optional recycle on change |
| `win_acme::deployment::exchange` | `Enable-ExchangeCertificate` for IIS/SMTP/POP/IMAP/UM (additive) |
| `win_acme::deployment::rds` | `Set-RDCertificate` per role (RDGateway/RDWebAccess/RDRedirector/RDPublishing) |
| `win_acme::deployment::ldaps` | `LocalMachine\My` + ServerAuth EKU/SAN verification for AD DS |
| `win_acme::deployment::script` | node-local script (third-party apps) with file-based credentials |

Reference deployments from the certificate so scheduled
renewals redeploy them automatically with the exact new
thumbprint (win-acme's script installation plugin invokes
the deployment engine):

```puppet
include win_acme

win_acme::certificate { 'mail.example.com':
  source      => 'manual',
  hosts       => ['mail.example.com'],
  deployments => ['iis/web', 'exchange/mail'],
}

win_acme::deployment::iis { 'web':
  certificate_friendly_name => 'mail.example.com',
  site_name                 => 'Default Web Site',
  host_header               => 'mail.example.com',
  app_pool_name             => 'DefaultAppPool',
}

win_acme::deployment::exchange { 'mail':
  certificate_friendly_name => 'mail.example.com',
  services                  => ['IIS', 'SMTP'],
}
```

Pre/post-deployment hooks run only on actual change;
`pre_renewal_script` / `post_renewal_script` on
`win_acme::certificate` run before/after Puppet-driven
creation and (wrapper-gated: due / thumbprint-changed only)
around scheduled renewals, complemented by the class-level
`renewal_pre_hook` / `renewal_post_hook`. Export passwords are
`Sensitive` only. See `examples/deployment-*.pp` and
`examples/renewal-monitoring.pp`.

## Reference

* Auto-generated API reference: [REFERENCE.md](REFERENCE.md)
  (regenerate with `bundle exec rake strings:generate:reference`)
* [Architecture overview](docs/architecture.md)
* [DNS providers and authentication](docs/dns-providers.md)
* [Certificate deployment](docs/deployment.md)
* [Automatic renewal and certificate monitoring](docs/renewal-monitoring.md)
* [Security review, compatibility matrix and test report](docs/quality-security-review.md)
* Architecture Decision Records: [docs/adr/](docs/adr/)

## Limitations

* ACME *account* registration happens inside `wacs.exe` on first
  unattended registration; the module only configures the
  contact/notification email in `settings.json` (ADR 0011) and can
  pass `--emailaddress`/`--accepttos` on a certificate resource
  for that first run.
* DNS provider credentials are accepted only as `Sensitive`
  values on `win_acme::plugin::*` providers (ADR 0013), never
  through `win_acme::certificate` parameters or
  `validation_options` (credential-shaped keys still fail
  compilation). `$dns_provider` requires the managed
  `settings.json` (`manage_config`), which pins the win-acme
  secret-vault location/DPAPI encryption. Native plugins for
  win-acme versions not in `win_acme::plugin_releases` need
  explicit `$plugin_download_url`/`$plugin_checksum` overrides.
  The Azure KeyVault *store* plugin is likewise out of scope for
  the catalog.
* Deployment integrations fail loudly when their platform
  piece is missing (Exchange/RDS cmdlets, IIS) instead of
  silently skipping - declare them only on hosts that run
  the service. PEM private-key export needs an exportable
  key reachable via .NET Framework or PowerShell 7; where
  neither can access the key (observed for some EC CNG keys
  on Server 2025) PEM deployment fails loudly while PFX
  export keeps working. See docs/deployment.md.
* Export-file freshness (`pfxfile`/`pemfiles`/`centralssl`) is
  checked by existence; expiry-based freshness is enforced for
  certificate-store certificates. Exports are refreshed by the
  daily `wacs.exe --renew` run at the class `$renewal_days`
  window.
* Real-issuance acceptance tests need a publicly reachable host
  name for the node (HTTP-01/TLS-ALPN-01/DNS-01), so they are
  opt-in via environment variables; see
  `spec/acceptance/win_acme_spec.rb`.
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
* The `win_acme_version` / `win_acme_installed` /
  `win_acme_certificates` / `win_acme_renewal_status` facts check
  the default install directory; put a custom `$install_dir` in
  the agent's `WIN_ACME_INSTALL_DIR` environment variable so
  they follow it.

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
