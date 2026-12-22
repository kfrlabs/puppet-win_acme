# ADR 0015: Renewal wrapper, hooks and certificate monitoring facts

- Status: Accepted
- Date: 2026-12-22
- Supersedes in part: ADR 0010 (the scheduled task ran
  `wacs.exe --renew` directly; direct invocation remains
  available with `scheduled_task_use_wrapper => false`)
- Supersedes in part: ADR 0012 (`pre_renewal_script` was
  Puppet-path only; the wrapper now also honours it for due
  certificates on scheduled runs)

## Context

Goal 6 requires reliable automatic renewal and monitoring:

* unattended renewals must run independently of Puppet, with
  safe failure handling and retries;
* pre-renewal and post-renewal hooks must work on the
  scheduled path, not only on Puppet-driven creation;
* expired / soon-to-expire certificates must be detectable,
  with configurable thresholds;
* managed certificates must be reportable via Facter (subject,
  SANs, issuer, expiry, thumbprint, status) without ever
  exposing private-key material or credentials;
* renewals must not interrupt services unnecessarily.

Verified facts driving the design:

* The existing daily scheduled task ran `wacs.exe --renew`
  directly (ADR 0010). Failures were visible only in Task
  Scheduler history and win-acme's own logs; there was no
  retry, no hook execution around the unattended run, and no
  machine-readable result for monitoring.
* The `puppetlabs/scheduled_task` type (the module's pinned
  dependency) exposes triggers - including `random_delay`
  with compatibility >= 2 - but no restart-on-failure,
  execution-time-limit or multiple-instance settings (checked
  against the type and both providers). Retry/backoff/locking
  therefore cannot live in the task definition; they belong
  in the invoked program.
* Win-acme has no pre-issuance hook. The only per-renewal
  extension points that fire on scheduled renewals are the
  installation plugins (used by deployments since ADR 0014)
  and whatever wraps the `wacs.exe --renew` invocation itself.
* `wacs.exe --renew` is idempotent: it renews only due
  certificates, so retrying a failed run is safe (already
  renewed certificates are skipped). The risk to manage is
  ACME failed-validation rate limits, which backoff addresses.
* Facter facts in this module read the default install
  directory (documented limitation). Certificate/fact data
  must come from somewhere on the node: the Puppet-managed
  per-certificate desired-state files
  (`.puppet\certificates\*.json`, secret-free) plus the
  Windows certificate stores (public properties only).

## Decision

### Renewal wrapper (`win_acme::renewal`, `files/win-acme-renew.ps1`)

A private `win_acme::renewal` class (contained by `win_acme`
on present nodes, backing class like `win_acme::certificates`)
deploys the wrapper to `<install_dir>\.puppet\win-acme-renew.ps1`,
the facts helper next to it, and a secret-free config
(`.puppet\renewal\renewal-config.json`). The managed scheduled
task invokes the wrapper by default
(`scheduled_task_use_wrapper => true`); `false` restores the
ADR 0010 bare `wacs.exe --renew` task for operators who manage
retry/hook behaviour themselves.

Wrapper behaviour, in order:

1. Create `.puppet\renewal\` + `logs\`, prune logs older than
   `renewal_log_retention_days` (default 90).
2. Single-instance lock file (exclusive handle). A concurrent
   run exits 75 without touching `status.json`.
3. Global pre-renewal hook (`renewal_pre_hook`); failure
   aborts before `wacs.exe` is invoked (exit 1,
   `result=failed_pre_hook`).
4. Snapshot every Puppet-managed certificate (desired-state
   files): resolve the current store certificate, classify
   due-ness, and run per-certificate `pre_renewal_script`
   **only for due certificates** (missing, or expiring within
   the certificate's renewal window).
5. `wacs.exe --renew` (due-only, never `--force`), retried up
   to `renewal_max_attempts` (default 3) with
   `renewal_retry_delay_minutes` (default 15) between attempts.
6. Per-certificate `post_renewal_script` **only when the
   thumbprint changed** during the run (and renewal succeeded).
7. Global post-renewal hook (`renewal_post_hook`) after the
   attempts, on success and failure alike.
8. Atomic `status.json` write + timestamped log line; exit
   code: 0 success, wacs exit code on renewal failure, 1 on
   hook failure / global-pre abort, 75 skipped-locked.

Per-certificate hook failures are recorded and fail the run
(`success_with_hook_failures` when wacs succeeded) but never
stop other certificates. The wrapper never reads
`.puppet\secrets\`; all forwarded output passes the generic
credential-argument redactor.

`win_acme::certificate` gains `post_renewal_script` /
`post_renewal_script_parameters`, honoured both by the wrapper
(scheduled path, thumbprint-change-gated) and by the
certificate helper (Puppet path; applied marker written first
so a failing post hook does not cause re-issuance).

### Scheduled task

`scheduled_task_time` stays a fixed daily trigger for
auditability; optional `scheduled_task_random_delay` (ISO 8601
duration) maps to the trigger's `random_delay` with
compatibility 4 pinned only then. `scheduled_task_enabled`
(default true) gates the task without removing it.

### Monitoring facts and reporting

* `win_acme_certificates` (structured): runs the deployed
  `win-acme-facts.ps1`, which enumerates managed certificates
  from the desired-state files and reports public data only
  (subject, SANs, issuer, serial, thumbprint, validity,
  days-to-expiry, has-private-key boolean, store, status,
  renewal-due). Status thresholds are class parameters
  (`certificate_warning_days` 30, `certificate_critical_days`
  7, validated critical <= warning) delivered via the renewal
  config the helper reads.
* `win_acme_renewal_status`: parses the wrapper's
  `status.json` directly in Ruby (last run result, attempts,
  hook results/failures, per-certificate flags).
* `win_acme::status` Bolt task: same data on demand.
* All facts honour `WIN_ACME_INSTALL_DIR` (defaults to the
  class `$install_dir` default), also applied to the existing
  `win_acme_version` / `win_acme_installed` facts.

### Service interruption

Renewal remains due-only (no `--force` on the scheduled path);
per-certificate hooks fire only for due (pre) / renewed
(post) certificates; deployments remain change-triggered
(ADR 0014). Nothing restarts a service merely because Puppet
ran or because the daily task fired.

## Consequences

* Operators get logs (`...\.puppet\renewal\logs\`), a status
  file, facts and a Bolt task; failed renewals are visible in
  PuppetDB (fact changes / stale `finished_at`) and Task
  Scheduler history (non-zero exit).
* The scheduled task command changes from `wacs.exe --renew`
  to powershell + wrapper by default - a deliberate,
  documented behaviour change with a `false` escape hatch.
* Retry semantics compose with the daily trigger: a failing
  certificate gets up to `max_attempts` attempts per day with
  backoff, still far below ACME rate-limit danger when the
  defaults are used; operators with many certificates may tune.
* Facts add a PowerShell invocation per Puppet run on
  win_acme nodes (bounded: stores are scanned once per managed
  certificate); nodes without deployed monitoring report nil.
