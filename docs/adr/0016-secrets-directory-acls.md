# ADR 0016: Secrets directory ACL lockdown and compile-time guards

- Status: Accepted
- Date: 2026-12-22

## Context

All plaintext credentials the module writes (DNS provider tokens,
TSIG secrets, PFX/PEM export passwords, script credentials) and
win-acme's DPAPI secret vault live below
`<install_dir>\.puppet\secrets\`. Directories created below
`%programfiles%` inherit an ACL granting `BUILTIN\Users` read
access (verified live on Windows Server 2025: the inherited ACEs
make every secret file readable by any standard local user).
Puppet's `file` resource cannot express Windows ACLs, and adding
the `puppetlabs-acl` dependency for this one directory was
rejected (see ADR 0008 on dependency minimalism).

Two related exposures were found in the same review:

* `$install_dir` accepts any path. The renewal scheduled task
  runs as SYSTEM and executes `wacs.exe` and the `.puppet\*.ps1`
  helpers from there, so a profile/`Temp`/`AppData` location
  would let a standard user plant code that later runs as
  SYSTEM.
* `$proxy_url` accepts userinfo credentials, which land in
  plain-text `settings.json` (readable by standard users).

## Decision

* `win_acme::certificates` manages a guarded exec
  (`win_acme secrets directory ACL`) that removes inheritance on
  `.puppet\secrets` and grants full control only to SYSTEM
  (S-1-5-18) and Administrators (S-1-5-32-544), recursively, by
  SID so non-English installs work. The `unless` guard
  (PowerShell `Get-Acl` check for allow ACEs of Users /
  Authenticated Users / Everyone / Guests) makes steady-state
  runs no-ops. Plugin and deployment secret base directories
  order after the exec; certificate/deployment secret files
  order after it through their class requirements. Children
  created afterwards inherit the locked-down ACL.
* `win_acme` fails compilation when `$install_dir` is below a
  user profile, `Temp` or `AppData`, and when `$proxy_url`
  embeds userinfo credentials.
* The module pins its test fixtures (`archive` v9.0.0,
  `stdlib` v10.2.0, `scheduled_task` v5.1.0) instead of
  tracking upstream default branches, and requires
  `stdlib >= 9.0.0` (namespaced `stdlib::to_json`, no
  deprecation warnings on stdlib 10 / OpenVox 9).

## Consequences

* Standard local users can no longer read credential files or
  the DPAPI vault; only SYSTEM (agent, scheduled renewals) and
  administrators are in the trust boundary, matching who runs
  Puppet and the renewal task.
* Operators who relied on credentials in `$proxy_url` must move
  to an unauthenticated proxy or the system proxy settings.
* Operators who installed into a profile/`Temp`/`AppData`
  directory must move `$install_dir`; that layout was already
  unsafe with a SYSTEM scheduled task.
* Full review, compatibility matrix and live-test evidence:
  `docs/quality-security-review.md`.
