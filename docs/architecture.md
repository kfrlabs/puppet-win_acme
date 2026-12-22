# Architecture overview

This document summarises how `win_acme` is put together. Design
rationale for each major choice lives in the
[Architecture Decision Records](adr/); this page is the map, the
ADRs are the reasoning.

## Component map

| Component | File(s) | Role |
| --- | --- | --- |
| Container class | `manifests/init.pp` | Public API, OS guard, `manage_*` flags, class ordering |
| Install class (private) | `manifests/install.pp` | Release resolution, verified download + extraction, removal |
| Config class (private) | `manifests/config.pp` | `settings.json` file resource |
| Certificate type (stub) | `manifests/certificate.pp` | Frozen API for the next milestone; fails fast in 0.1.0 |
| Data types | `types/*.pp` | `Arch`, `Version`, `Source`, `Validation` aliases |
| Hiera data | `hiera.yaml`, `data/` | `win_acme::releases` table (URL + SHA-256 per arch) |
| Template | `templates/settings.json.epp` | `settings.json` rendering (valid JSON) |
| Facts | `lib/facter/*.rb` | `win_acme_version`, `win_acme_installed` (read-only) |
| Bolt tasks | `tasks/*.{ps1,json}` | `win_acme::renew`, `win_acme::list` (PowerShell) |

Runtime dependencies: `puppetlabs/stdlib`, `puppet/archive`
(ADR 0008). No custom types/providers (ADR 0007).

## Catalog flow

```mermaid
flowchart TD
    H[Hiera: win_acme::releases<br/>data/common.yaml] --> I
    P[Class parameters<br/>win_acme] --> I
    P --> C
    W{os.family == Windows?} -- no --> F[fail: unsupported OS]
    W -- yes --> I[win_acme::install]
    I -->|present| A[archive resource<br/>HTTPS download + SHA-256<br/>PowerShell Expand-Archive]
    I -->|absent| R[file install_dir<br/>absent, recurse, force]
    A --> C[win_acme::config]
    C --> S[file settings.json<br/>EPP template]
    S --> N[(Windows node:<br/>wacs.exe + settings.json)]
    A --> N
```

## Node runtime and planned certificate flow

```mermaid
flowchart LR
    subgraph today [0.1.0 - today]
        S1[wacs.exe] --- ST[settings.json]
        T1[Bolt: win_acme::renew / ::list] --> S1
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

* Downloads are HTTPS-only and SHA-256 verified before
  extraction; overrides (`download_url`) still require an
  explicit checksum.
* The module stores no secrets in 0.1.0. ACME account keys and
  DNS credentials belong to win-acme's own state and must never
  be placed in Puppet manifests (ADR 0006 follow-up).
* `ensure => 'absent'` removes only `$install_dir` recursively;
  win-acme state under `%programdata%\win-acme\...` is left
  untouched on purpose.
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
