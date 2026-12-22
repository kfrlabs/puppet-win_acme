# ADR 0010: Idempotent install/upgrade via retained checksum-verified ZIP; module-managed scheduled task

- Status: Accepted
- Date: 2026-12-22
- Supersedes in part: ADR 0004 (extraction/cleanup mechanics), ADR 0008 (dependency list)

## Context

In 0.1.0 the `archive` resource used a versioned ZIP path inside the
install directory with `cleanup => true`. The puppet/archive provider
(`exists?`) reports such an archive present only while the ZIP file
exists with a matching checksum — after cleanup removed it, every run
re-downloaded and re-extracted the release: installations were never
idempotent, and the acceptance "second apply must change nothing"
check could not pass. There was also no scheduled-task management,
although unattended renewal requires `wacs.exe --renew` to run on a
schedule, and no upgrade semantics beyond "extract -Force over
everything".

## Decision

* Single retained cache ZIP at `<install_dir>\.cache\win-acme.zip`
  (`cleanup => false`). The archive resource is present exactly when
  the cached file's SHA-256 matches the catalog, so:
  * steady-state runs change nothing (idempotent);
  * changing `$version`, `$arch`, `$download_url` or `$checksum`
    changes source/checksum at the same path — the provider
    re-downloads, re-verifies, and re-extracts. Upgrades and
    downgrades use the same mechanism; rollback is just an older
    `$version`.
  * a corrupted cached ZIP heals itself (checksum mismatch triggers
    a fresh verified download).
* Download integrity is enforced at three layers: `https://`/
  `puppet://`-only `Win_acme::DownloadUrl`, 64-hex
  `Win_acme::Checksum` (normalized to lowercase — the archive type
  compares lowercase hex), and `checksum_verify => true`, which makes
  the provider verify the download *before* moving it into place and
  fail the run on mismatch, leaving the previous installation intact.
  A custom `$download_url` without an explicit `$checksum` fails
  compilation instead of silently reusing a known-release checksum.
* A `.win-acme-installed` marker file in the install directory
  records version, architecture, source URL and SHA-256 for audit
  and support; it is informational only and never drives logic.
* Extraction uses the puppet/archive provider's built-in Windows
  PowerShell extraction (per-entry overwrite into the extract path).
  A custom `extract_command` with `%SOURCE%`/`%DESTINATION%`
  placeholders was used in 0.1.0/early 0.2.0, but the provider does
  not substitute those tokens — it only supports a `%s` sprintf
  placeholder or appends the quoted source path, running with the
  extract path as working directory. The literal placeholders made
  PowerShell extract nothing while still exiting 0; this was caught
  by a real `puppet apply` on Windows Server 2025 (2026-12-22)
  before release. The release ZIP contains no `settings.json`, so
  upgrades preserve the managed or hand-maintained configuration
  and all `%programdata%` state; only program files are replaced.
* The daily renewal scheduled task (`wacs.exe --renew`) is managed by
  the module through the `scheduled_task` resource type from
  `puppetlabs/scheduled_task` (new dependency,
  `>= 5.0.0 < 6.0.0`), mirroring the existing `puppet/archive`
  type-provider dependency pattern. Default name follows win-acme's
  own convention (`<client_name> renewal`, i.e. `win-acme renewal`);
  schedule defaults to daily 09:00 and is configurable.
* Uninstall (`ensure => 'absent'`): scheduled task removed first
  (unless unmanaged), then the install directory removed recursively.
  `%programdata%` renewal/account state is preserved deliberately,
  so a reinstall can reuse existing accounts/renewals.

## Consequences

* First run of 0.2.0 on a 0.1.0 node downloads into `.cache` once
  (reported change), then converges idempotently thereafter.
* If extraction is interrupted mid-way (power loss, disk full), the
  cached ZIP still verifies, so Puppet will not re-extract on its
  own; deleting `<install_dir>\.cache\win-acme.zip` forces a verified
  re-download and re-extraction on the next run.
* If win-acme itself creates a same-named task during a future
  certificate milestone, the module-managed daily task (same command)
  remains the Puppet-owned source of truth; see ADR 0006 follow-up.
