# ADR 0001: Module identity and public API scope

- Status: Accepted
- Date: 2026-12-22

## Context

The module packages [win-acme](https://www.win-acme.com/) (wacs), a
Windows ACMEv2 client, for Puppet. The repository is
`kfrlabs/puppet-win_acme`; the Forge module name follows the
Vox Pupuli `<author>-<name>` convention.

## Decision

* Forge name: `kfrlabs-win_acme`, module (code) name: `win_acme`,
  version `0.1.0`, license Apache-2.0 (Vox Pupuli default).
* The public API is deliberately small and stable:
  * Class `win_acme` — the only entry point most users need.
  * Defined type `win_acme::certificate` — API frozen now,
    implementation in a later milestone (ADR 0006).
  * Bolt tasks `win_acme::renew`, `win_acme::list`.
  * Facts `win_acme_version`, `win_acme_installed`.
  * Data types `Win_acme::Arch`, `Win_acme::Version`,
    `Win_acme::Source`, `Win_acme::Validation`.
* `win_acme::install` and `win_acme::config` are `@api private`;
  users must not depend on them directly.
* Naming: snake_case parameters (`install_dir`, `acme_server`),
  resource titles are win-acme friendly names. Windows paths use
  backslashes in Puppet code (`'C:\Program Files\win-acme'`).

## Consequences

* Breaking renames after 0.1.0 require a major version bump and an
  ADR superseding this one.
* The Forge/repository prefix (`kfrlabs-`) does not appear in code;
  manifests always use `win_acme::...`.
