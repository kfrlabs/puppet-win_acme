# Architecture overview

This document summarises how `win_acme` is put together. Design
rationale for each major choice lives in the
[Architecture Decision Records](adr/); this page is the map, the
ADRs are the reasoning.

## Component map

| Component | File(s) | Role |
| --- | --- | --- |
| Container class | `manifests/init.pp` | Public API, OS guard, `manage_*` flags, class ordering |
| Install class (private) | `manifests/install.pp` | Release resolution, verified download + extraction into `.cache`, marker file, scheduled task, removal |
| Config class (private) | `manifests/config.pp` | `settings.json` file resource |
| Certificate type | `manifests/certificate.pp` | One resource per win-acme renewal (title = friendly name); desired-state JSON + guarded exec |
| Certificate setup (private) | `manifests/certificates.pp`, `files/win-acme-certificate.ps1` | Deploys the PowerShell helper that builds `wacs.exe` arguments, materializes DNS credentials into win-acme's DPAPI vault, redacts secrets from output and guards idempotence |
| Deployments | `manifests/deployment.pp`, `manifests/deployment/*.pp`, `manifests/deployments.pp`, `files/win-acme-deploy.ps1` | One defined type per kind (`generic/iis/exchange/rds/ldaps/script`) over a private instance type: secret-free manifest + Sensitive secret files + guarded engine exec; certificate references (`$deployments`) wire win-acme renewals to the engine via its script installation plugin |
| DNS providers | `manifests/plugin/*.pp` | One defined type per provider (`win_acme::plugin::cloudflare|azure|rfc2136|ovh|script`, title = per-client account): Sensitive credential files + secret-free manifest; native plugin ZIPs via the private `win_acme::plugin::package` defined type |
| Plugin setup (private) | `manifests/plugins.pp`, `files/dns-ovh.ps1` | Provider manifest/credential/plugin-cache directories and the shipped OVH DNS script (OVH has no native win-acme plugin) |
| Data types | `types/*.pp` | `Arch`, `Version`, `Source`, `Validation`, `StorePlugin`, `CsrPlugin`, `Hostname`, `Checksum`, `DownloadUrl`, `Email`, `DnsProvider`, `AzureEnvironment`, `TsigAlgorithm`, `OvhEndpoint`, `DeploymentRef`, `DeploymentStore`, `ExchangeService`, `RdsRole` aliases |
| Hiera data | `hiera.yaml`, `data/` | `win_acme::releases` table (URL + SHA-256 per arch) |
| Template | `templates/settings.json.epp` | `settings.json` rendering (valid JSON) |
| Renewal setup (private) | `manifests/renewal.pp`, `files/win-acme-renew.ps1`, `files/win-acme-facts.ps1` | Renewal wrapper (locking, retries/backoff, global + per-certificate pre/post hooks, logs, `status.json`) run by the scheduled task, secret-free wrapper config, and the facts data source (public certificate data only) - ADR 0015 |
| Facts | `lib/facter/*.rb` | `win_acme_version`, `win_acme_installed`, `win_acme_certificates`, `win_acme_renewal_status` (read-only) |
| Bolt tasks | `tasks/*.{ps1,json}` | `win_acme::renew`, `win_acme::list`, `win_acme::deploy`, `win_acme::status` (PowerShell) |
| Examples | `examples/*.pp` | Ready-to-use declarations (defaults, staging, mirror, certificates, deployments, renewal/monitoring) |

Runtime dependencies: `puppetlabs/stdlib`, `puppet/archive`,
`puppetlabs/scheduled_task` (ADR 0008/0010). No custom
types/providers of our own (ADR 0007 stands; the one shipped
PowerShell helper is the ADR 0012 revisit)

## Catalog flow

```mermaid
flowchart TD
    H[Hiera: win_acme::releases<br/>data/common.yaml] --> I
    P[Class parameters<br/>win_acme] --> I
    P --> C
    W{os.family == Windows?} -- no --> F[fail: unsupported OS]
    W -- yes --> I[win_acme::install]
    I -->|present| A[archive .cache/win-acme.zip<br/>SHA-256 verify<br/>provider PowerShell extraction]
    A --> M[file .win-acme-installed<br/>version/arch/source/sha256]
    A --> T[scheduled_task<br/>win-acme-renew.ps1 daily<br/>(wrapper; bare wacs.exe --renew if disabled)]
    I -->|absent| R[scheduled_task absent<br/>then file install_dir absent]
    A --> C[win_acme::config]
    C --> S[file settings.json<br/>EPP template]
    S --> N[(Windows node:<br/>wacs.exe + settings.json)]
    A --> N
    T --> N
```

## Node runtime and certificate flow

```mermaid
flowchart LR
    subgraph today [0.3.0 - today]
        S1[wacs.exe] --- ST[settings.json]
        T1[Bolt: win_acme::renew / ::list] --> S1
        T2[Puppet scheduled_task<br/>win-acme-renew.ps1 daily] -->|wacs.exe --renew, retries/hooks/logs| S1
        CT[win_acme::certificate<br/>title = friendlyname] -->|state JSON + guard| H[win-acme-certificate.ps1]
        H -->|unattended wacs.exe --source ...<br/>--notaskscheduler --nocache| S1
        CT -->|absent: wacs.exe --cancel| H
        S1 --> ACME[ACME server<br/>Let's Encrypt / ZeroSSL / ...]
        S1 --> STORE[Cert store / exports / IIS bindings<br/>via win-acme plugins]
    end
```

Certificate idempotence (ADR 0012): the defined type writes a
secret-free desired-state JSON to
`<install_dir>\.puppet\certificates\<title>.json`; the helper's
applied marker next to it hashes that state plus any export
password files. The create exec's `unless` guard passes only when
the hash matches, a renewal with the title/id exists under
`%programdata%\<client_name>\*\*.renewal.json`, and every
configured store holds a fresh certificate or the expected export
files — so steady state issues nothing, changes re-create exactly
one renewal, and drift (deleted renewal/certificate, password
rotation) heals. Passwords arrive as `Sensitive` file content
under `<install_dir>\.puppet\secrets\` and are redacted from all
helper output before it can reach a Puppet report.

DNS-01 providers (ADR 0013, [dns-providers.md](dns-providers.md)):
a certificate's `$dns_provider` points at a
`win_acme::plugin::<type>` instance, which publishes a
secret-free manifest (validation plugin + wacs arguments incl.
`vault://json/...` references) and writes credentials only as
Sensitive files. The helper DPAPI-encrypts vault-backed
credentials into win-acme's own `secrets.json` (the managed
`settings.json` pins its path under `.puppet\secrets\` and
forces `EncryptConfig`), so wacs.exe — including the scheduled
renewal task — resolves references without ever seeing secret
values on a command line. The applied hash also covers the
provider manifest/credential files, and Test mode requires the
vault keys present. Script-based providers (OVH, custom) receive
only a credential-directory path and read their files
themselves. Native plugins (Cloudflare/Azure/RFC2136) are
separate-download ZIPs deployed checksum-verified from the
`win_acme::plugin_releases` Hiera table.

Certificate deployments (ADR 0014,
[deployment.md](deployment.md)): a `win_acme::deployment::*`
instance publishes a secret-free manifest (selector,
stores, exports, hooks, kind target) plus Sensitive secret
files; the engine's applied marker hashes manifest +
secrets + resolved thumbprint/serial, and `Test` also
verifies live targets (store copies, export load-back,
key ACLs, IIS binding, Exchange services, RDS roles,
LDAPS EKU/SAN). A certificate's `$deployments` reserves
win-acme's script installation slot for the engine
(`-Mode DeploySet ... -Thumbprint {CertThumbprint}`), so
scheduled renewals redeploy with the exact new
certificate; the certificate's applied hash covers the
deployment manifests and their secret files. Kinds differ
only in their target action over the shared generic
steps (store copies, PFX/PEM exports, key ACLs via icacls
on the resolved key file).

Automatic renewal and monitoring (ADR 0015,
[renewal-monitoring.md](renewal-monitoring.md)): the daily
scheduled task runs the deployed `win-acme-renew.ps1` wrapper
(unless `scheduled_task_use_wrapper => false`), which locks
against concurrent runs, runs global/per-certificate
pre-renewal hooks (due certificates only), invokes
`wacs.exe --renew` with bounded retries/backoff, runs
post-renewal hooks only for certificates whose thumbprint
changed, and writes logs + a machine-readable `status.json`
under `.puppet\renewal\`. The `win_acme_certificates` fact
(via the deployed `win-acme-facts.ps1`) reports public
per-certificate data and expiry status at the
warning/critical thresholds; `win_acme_renewal_status`
exposes the last run. Neither ever reads private keys or
credential files.

## Trust and safety notes

* Downloads are HTTPS/`puppet://`-only and SHA-256 verified
  before extraction (`checksum_verify`); custom `download_url`
  values require an explicit checksum. A mismatch fails the run
  before the previous installation is touched (ADR 0010).
* The module stores no secrets in catalogs or reports beyond
  `Sensitive` values (export passwords since ADR 0012, DNS
  provider credentials since ADR 0013), which Puppet writes as
  redacted file content and the helper redacts from wacs output.
  DNS credentials reach wacs.exe only as `vault://json/...`
  references into win-acme's DPAPI vault — never on command
  lines, in renewal JSONs, logs or reports — and are refused in
  `win_acme::certificate` parameters/`validation_options` at
  compile time. ACME account keys belong to win-acme's own
  state; `$account_email` is a contact/notification address,
  not account state (ADR 0011).
* Upgrades replace only program files from the release ZIP (which
  contains no `settings.json`); `manage_config => false` leaves an
  existing `settings.json` fully untouched.
* `ensure => 'absent'` removes the managed scheduled task, then
  `$install_dir` recursively; win-acme state under
  `%programdata%\win-acme\...` is left untouched on purpose.
* Facts and tasks only *read* or *invoke* the installed client;
  they never modify system state beyond win-acme's own effects.

## Extension path

1. **Certificate follow-ups** (possible, ADR 0012): a Bolt
   `revoke` task; per-certificate RSA bits/EC curve if win-acme
   grows per-renewal CLI for them; `keyvault` store support once a
   secret-free credential story exists.
2. **Release cadence**: adding a win-acme release = one Hiera
   table entry + spec expectations (ADR 0004).
3. **modulesync adoption** (ADR 0009): replace hand-maintained CI
   with Vox Pupuli managed templates once the skeleton is stable.
