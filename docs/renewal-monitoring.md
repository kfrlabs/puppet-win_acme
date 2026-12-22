# Automatic renewal and certificate monitoring

How unattended renewals run when Puppet is not running, how
failures are retried and surfaced, and how to monitor every
managed certificate's expiry. Design rationale:
[ADR 0015](adr/0015-renewal-wrapper-monitoring-facts.md).

```mermaid
flowchart LR
    ST[scheduled_task<br/>daily, managed] -->|powershell -File| WR[win-acme-renew.ps1<br/>wrapper]
    WR -->|lock + prune logs| FS[(.puppet\renewal\status.json<br/>+ logs\)]
    WR -->|global pre hook| GP[node-local hook]
    WR -->|per-cert pre hooks<br/>(due certs only)| CP[node-local hooks]
    WR -->|wacs.exe --renew<br/>retry + backoff| W[wacs.exe]
    W -->|deployments (script plugin)| D[win-acme-deploy.ps1]
    WR -->|per-cert post hooks<br/>(thumbprint changed)| CQ[node-local hooks]
    WR -->|global post hook| GQ[node-local hook]
    FS --> FACT[win_acme_renewal_status fact]
    STORES[(certificate stores)] --> FACT2[win_acme_certificates fact<br/>via win-acme-facts.ps1]
    FACT --> PDB[(PuppetDB)]
    FACT2 --> PDB
    BOLT[win_acme::status Bolt task] --> FACT2
    BOLT --> FACT
```

## The renewal wrapper

The managed scheduled task
(`<client_name> renewal`, daily) runs
`<install_dir>\.puppet\win-acme-renew.ps1` by default
(`scheduled_task_use_wrapper`, `win_acme` class). The wrapper
is configured by Puppet through the secret-free
`.puppet\renewal\renewal-config.json` and adds what a bare
`wacs.exe --renew` task cannot:

| Property | Behaviour |
| --- | --- |
| Single instance | An exclusive lock file (`.puppet\renewal\renewal.lock`) - a second run exits `75` and leaves the previous `status.json` untouched |
| Retries | `wacs.exe --renew` up to `renewal_max_attempts` (default 3) with `renewal_retry_delay_minutes` (default 15) backoff between attempts. Renewal is idempotent (win-acme skips renewed certificates); backoff keeps failed validations clear of ACME rate limits |
| Logging | Timestamped lines to stdout and `<install_dir>\.puppet\renewal\logs\win-acme-renew-YYYYMMDD.log`; logs older than `renewal_log_retention_days` (default 90) are pruned each run |
| Status file | Atomic `.puppet\renewal\status.json`: result, exit code, attempts, duration, hook results/failures, per-certificate status/thumbprint/renewed flags (see below) |
| Hooks | Global pre/post hooks + per-certificate pre/post hooks (next section) |
| Due-only | Always plain `wacs.exe --renew` - never `--force`, so a daily run touches only certificates inside their renewal window |

Exit codes: `0` success; the `wacs.exe` exit code when renewal
failed after all attempts; `1` global pre-hook abort or any
hook failure (with successful renewal); `75` skipped because
another renewal is running.

Set `scheduled_task_use_wrapper => false` to restore the bare
`wacs.exe --renew` task (ADR 0010 behaviour: no wrapper logs,
hooks, retries or status file). `scheduled_task_enabled =>
false` disables the task without removing it.
`scheduled_task_random_delay` (ISO 8601 duration, e.g.
`'PT30M'`) spreads a fleet's renewals across a window instead
of firing at the same minute; the fixed daily start time is
the default for auditability.

### Failure semantics (exactly what fails when)

* **Global pre-renewal hook fails** → the run aborts before
  `wacs.exe` is invoked (`result: failed_pre_hook`, exit 1).
  Use it for machine-wide preconditions (network path, DNS
  reachability); it must be fast and idempotent.
* **Per-certificate pre-hook fails** → recorded for that
  certificate; other certificates and the renewal itself
  proceed; the run exits 1 (`success_with_hook_failures` if
  the renewal otherwise succeeded).
* **`wacs.exe --renew` fails** → retried with backoff; after
  the last attempt the run exits with the wacs exit code
  (`result: failed`). The global post hook still runs.
* **Post hooks fail** → recorded, run exits 1. The renewal
  itself is not repeated for a post-hook failure (fix the
  hook; the certificate is already renewed and deployed).
* **Another renewal is running** → exit 75, nothing changes.

## Hooks

Hook scripts are **node-local** (managed outside Puppet, like
deployment hooks): the module stores only the path and an
argument template. Hooks read their own credentials from
node-local files - never pass secrets in the argument
template; forwarded output is redacted for credential-shaped
arguments, and the wrapper never reads `.puppet\secrets\`.

### Global hooks (win_acme class)

```puppet
class { 'win_acme':
  renewal_pre_hook            => 'C:\win-acme\hooks\pre-renewal.ps1',
  renewal_pre_hook_arguments  => '{Date}',
  renewal_post_hook           => 'C:\win-acme\hooks\post-renewal.ps1',
  renewal_post_hook_arguments => '{WacsExitCode} {Attempts} {DurationSeconds}',
  renewal_max_attempts        => 3,
  renewal_retry_delay_minutes => 15,
}
```

| Placeholder | Available in | Value |
| --- | --- | --- |
| `{Date}` | pre + post | Run start, ISO 8601 UTC |
| `{WacsExitCode}` | post | Exit code of the (last) wacs attempt |
| `{Attempts}` | post | Attempts used |
| `{DurationSeconds}` | post | Wall-clock seconds at post-hook time |

The post hook runs on success **and** failure - it is the
notification/cleanup point
(`docs`-style examples: see `files/deploy-hook-post.example.ps1`
for the hook contract conventions).

### Per-certificate hooks (win_acme::certificate)

```puppet
win_acme::certificate { 'example.com':
  source                 => 'manual',
  hosts                  => ['example.com'],
  pre_renewal_script     => 'C:\win-acme\hooks\pre-example.ps1',
  post_renewal_script    => 'C:\win-acme\hooks\post-example.ps1',
  post_renewal_script_parameters => '{FriendlyName} {CertThumbprint}',
}
```

* `pre_renewal_script` - Puppet path: before `wacs.exe`
  (failure aborts creation). Scheduled path: before
  `wacs.exe --renew`, **only for due certificates** (missing,
  or expiring within the certificate's renewal window).
* `post_renewal_script` - Puppet path: after creation (the
  applied marker is already written, so a hook failure fails
  the run visibly without re-issuing on the next run).
  Scheduled path: after a successful renewal, **only when
  the certificate thumbprint changed** - services are never
  restarted for certificates that were not renewed.
* Placeholders: `{FriendlyName}`, `{CommonName}`,
  `{RenewalId}` everywhere; `{DaysToExpiry}` in the wrapper
  pre hook; `{CertThumbprint}`, `{CertSubject}`,
  `{CertNotAfter}` in post hooks (empty on the Puppet path
  when no store certificate resolves, e.g. PFX-only stores).
* Deployment `pre_hook`/`post_hook`
  (`win_acme::deployment::*`) remain the change-triggered
  pre/post-*deployment* steps and now complement these
  pre/post-*renewal* hooks; see [docs/deployment.md](deployment.md).

## Certificate facts

Two structured facts (plus the existing `win_acme_version` /
`win_acme_installed`):

### `win_acme_certificates`

Keyed by win-acme friendly name, one entry per
`win_acme::certificate` on the node. Example:

```json
{
  "example.com": {
    "friendly_name": "example.com",
    "common_name": "example.com",
    "subject": "CN=example.com",
    "sans": ["example.com", "www.example.com"],
    "issuer": "CN=R3, O=Let's Encrypt, C=US",
    "serial_number": "04A1B2...",
    "thumbprint": "9F3A...",
    "not_before": "2026-11-01T00:00:00Z",
    "not_after": "2027-01-30T23:59:59Z",
    "days_to_expiry": 47,
    "has_private_key": true,
    "store": "LocalMachine\\WebHosting",
    "status": "ok",
    "renewal_due": false
  }
}
```

| Field | Source |
| --- | --- |
| `subject`, `sans`, `issuer`, `serial_number`, `thumbprint`, `not_before`, `not_after` | The current store certificate (public properties only) |
| `days_to_expiry` | `not_after` minus now, whole days (UTC) |
| `status` | `expired` (< 0) → `critical` (≤ `certificate_critical_days`) → `warning` (≤ `certificate_warning_days`) → `ok`; `missing` when no certificate resolves |
| `renewal_due` | `days_to_expiry` ≤ the certificate's renewal window |
| `has_private_key` | Boolean only - key material is never read or reported |

Defaults: `certificate_warning_days = 30`,
`certificate_critical_days = 7` (validated critical ≤
warning), delivered to the facts helper through the renewal
config. With the default 55-day renewal window, a healthy
certificate renews before its status ever reaches `warning`.

The fact is `nil` until the monitoring helper is deployed,
and `{}` when no certificates are managed. All facts honour
the `WIN_ACME_INSTALL_DIR` environment variable (default:
the `win_acme` class `$install_dir` default).

### `win_acme_renewal_status`

The wrapper's `status.json` from the last unattended run:

```json
{
  "started_at": "2026-12-22T03:00:01Z",
  "finished_at": "2026-12-22T03:01:44Z",
  "duration_seconds": 103,
  "result": "success",
  "wacs_exit_code": 0,
  "attempts": 1,
  "pre_hook": "ok",
  "post_hook": "skipped",
  "hook_failures": [],
  "certificates": {
    "example.com": {
      "status": "ok", "days_to_expiry": 89, "thumbprint": "AB12...",
      "renewed": true, "renewal_due": true,
      "pre_hook": "ok", "post_hook": "skipped"
    }
  }
}
```

`result` is one of `success`, `success_with_hook_failures`,
`failed`, `failed_pre_hook`. `nil` before the first run.

### Bolt task

```shell
bolt task run win_acme::status --nodes <node>
bolt task run win_acme::status warningdays=14 criticaldays=3 --nodes <node>
```

Returns `{certificates: {...}, renewal_status: {...}|null}` -
the same public data as the facts, on demand, with optional
threshold overrides for the report only.

## Alerting recipes

With PuppetDB, alert on fact values (exact query syntax
depends on your PuppetDB version/reporting stack):

* any certificate `expired` or `missing`;
* any certificate `critical` - renewal is failing or blocked;
* any certificate `warning` persisting across runs - the
  daily renewal should have cleared it; investigate the
  wrapper log / `win_acme_renewal_status.result`;
* `win_acme_renewal_status.finished_at` older than ~26 hours
  on a node with managed certificates - the scheduled task
  is disabled, broken, or the wrapper cannot start;
* `win_acme_renewal_status.result` != `success`.

A minimal PuppetDB query shape (illustrative):

```
facts { name = "win_acme_certificates" }
  certname  # filter in your query layer for entries with status in (expired, missing, critical)
```

## Troubleshooting

| Symptom | Where to look |
| --- | --- |
| Renewal did not run | Task Scheduler history for `<client_name> renewal`; `status.json` absence/staleness; enabled? (`scheduled_task_enabled`) |
| Renewal failed | `.puppet\renewal\logs\win-acme-renew-*.log` (per-attempt wacs output, redacted), `status.json` `attempts`/`wacs_exit_code`/`hook_failures` |
| Hook failed | The same log (`<label>: hook failed...` lines); global pre-hook aborts are `failed_pre_hook` |
| Certificate still `warning`/`critical` after a "successful" run | Its renewal was not due yet by win-acme's window, or validation fails for that renewal only - check the log's per-wacs output and win-acme's own event log |
| Facts empty/`nil` | Helper not deployed (monitoring comes from `win_acme::renewal`, contained on present nodes); custom `install_dir` without `WIN_ACME_INSTALL_DIR` on the agent |
| Exit 75 in task history | Another renewal was already running; normal, the running instance owns the outcome |

Logs and `status.json` live under the (administrator-only)
install directory; the wrapper never writes secret values to
either, and hook/wacs output is passed through credential
redaction before logging.

## What renewal never does

* Never `--force` on the scheduled path (the Bolt
  `win_acme::renew` task remains the deliberate operator
  override, without global wrapper hooks).
* Never restarts/recycles a service merely because Puppet
  ran, the task fired, or a certificate was checked - only
  deployments/hooks that observe an actual change act
  (ADR 0014).
* Never exposes private keys or credentials in facts, status
  files, logs or reports.
