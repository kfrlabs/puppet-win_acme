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
| Certificate setup (private) | `manifests/certificates.pp`, `files/win-acme-certificate.ps1` | Deploys the PowerShell helper that builds `wacs.exe` arguments, redacts secrets from output and guards idempotence |
| Data types | `types/*.pp` | `Arch`, `Version`, `Source`, `Validation`, `StorePlugin`, `CsrPlugin`, `Hostname`, `Checksum`, `DownloadUrl`, `Email` aliases |
| Hiera data | `hiera.yaml`, `data/` | `win_acme::releases` table (URL + SHA-256 per arch) |
| Template | `templates/settings.json.epp` | `settings.json` rendering (valid JSON) |
| Facts | `lib/facter/*.rb` | `win_acme_version`, `win_acme_installed` (read-only) |
| Bolt tasks | `tasks/*.{ps1,json}` | `win_acme::renew`, `win_acme::list` (PowerShell) |
| Examples | `examples/*.pp` | Ready-to-use declarations (defaults, staging, mirror, certificates) |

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
    A --> T[scheduled_task<br/>wacs.exe --renew daily]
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
        T2[Puppet scheduled_task<br/>wacs.exe --renew daily] --> S1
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

## Trust and safety notes

* Downloads are HTTPS/`puppet://`-only and SHA-256 verified
  before extraction (`checksum_verify`); custom `download_url`
  values require an explicit checksum. A mismatch fails the run
  before the previous installation is touched (ADR 0010).
* The module stores no secrets in catalogs or reports beyond
  `Sensitive` export passwords, which Puppet writes as redacted
  file content and the helper redacts from wacs output (ADR 0012).
  ACME account keys and DNS credentials belong to win-acme's own
  state / node-local files and must never be placed in Puppet
  manifests; `validation_options` credential-shaped keys are
  refused at compile time. `$account_email` is a
  contact/notification address, not account state (ADR 0011).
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
