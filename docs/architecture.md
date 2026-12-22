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
| Certificate type (stub) | `manifests/certificate.pp` | Frozen API for the next milestone; fails fast |
| Data types | `types/*.pp` | `Arch`, `Version`, `Source`, `Validation`, `Checksum`, `DownloadUrl`, `Email` aliases |
| Hiera data | `hiera.yaml`, `data/` | `win_acme::releases` table (URL + SHA-256 per arch) |
| Template | `templates/settings.json.epp` | `settings.json` rendering (valid JSON) |
| Facts | `lib/facter/*.rb` | `win_acme_version`, `win_acme_installed` (read-only) |
| Bolt tasks | `tasks/*.{ps1,json}` | `win_acme::renew`, `win_acme::list` (PowerShell) |
| Examples | `examples/*.pp` | Ready-to-use declarations (defaults, staging, mirror) |

Runtime dependencies: `puppetlabs/stdlib`, `puppet/archive`,
`puppetlabs/scheduled_task` (ADR 0008/0010). No custom
types/providers of our own (ADR 0007).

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

## Node runtime and planned certificate flow

```mermaid
flowchart LR
    subgraph today [0.2.0 - today]
        S1[wacs.exe] --- ST[settings.json]
        T1[Bolt: win_acme::renew / ::list] --> S1
        T2[Puppet scheduled_task<br/>wacs.exe --renew daily] --> S1
    end
    subgraph next [Next milestone - ADR 0006]
        CT[win_acme::certificate<br/>title = friendlyname] -->|unattended wacs.exe --source ...| S1
        CT -->|absent: wacs.exe --cancel| S1
        S1 --> ACME[ACME server<br/>Let's Encrypt / ZeroSSL / ...]
        S1 --> STORE[Cert store / IIS bindings<br/>via win-acme plugins]
        S1 --> TASK[Scheduled task<br/>wacs.exe --renew - created by win-acme]
    end
```

## Trust and safety notes

* Downloads are HTTPS/`puppet://`-only and SHA-256 verified
  before extraction (`checksum_verify`); custom `download_url`
  values require an explicit checksum. A mismatch fails the run
  before the previous installation is touched (ADR 0010).
* The module stores no secrets. ACME account keys and DNS
  credentials belong to win-acme's own state and must never be
  placed in Puppet manifests (ADR 0006 follow-up). `$account_email`
  is a contact/notification address, not account state (ADR 0011).
* Upgrades replace only program files from the release ZIP (which
  contains no `settings.json`); `manage_config => false` leaves an
  existing `settings.json` fully untouched.
* `ensure => 'absent'` removes the managed scheduled task, then
  `$install_dir` recursively; win-acme state under
  `%programdata%\win-acme\...` is left untouched on purpose.
* Facts and tasks only *read* or *invoke* the installed client;
  they never modify system state beyond win-acme's own effects.

## Extension path

1. **Certificate milestone** (ADR 0006 follow-up ADR): implement
   `win_acme::certificate` against the frozen API; decide the
   idempotence source of truth; add Bolt `revoke` task if needed.
2. **Release cadence**: adding a win-acme release = one Hiera
   table entry + spec expectations (ADR 0004).
3. **modulesync adoption** (ADR 0009): replace hand-maintained CI
   with Vox Pupuli managed templates once the skeleton is stable.
