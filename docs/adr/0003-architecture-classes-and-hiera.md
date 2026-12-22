# ADR 0003: Class architecture (container class, no params.pp)

- Status: Accepted
- Date: 2026-12-22

## Context

`puppet-letsencrypt` (Vox Pupuli) uses a container main class with
typed parameters and defaults in the manifest, private
`install`/`config` subclasses, `manage_*` feature flags, and Hiera
data under `data/` — no `params.pp`. This module follows the same
shape, adapted to a single-OS (Windows) module.

## Decision

* `win_acme` (container) owns the public parameters, the Windows
  guard, `contain`s private subclasses and the
  `install -> config` ordering edge.
* `win_acme::install` (private): release resolution, download and
  extraction (ADR 0004/0008), or recursive removal when
  `ensure => 'absent'`.
* `win_acme::config` (private): renders `settings.json` (ADR 0005).
  Only contained when `manage_config` and `ensure == 'present'`.
* Defaults live in manifest parameter defaults (self-documenting
  API for Puppet Strings). Hiera (`hiera.yaml`, version 5,
  `os/<name>/<major>` → `os/<name>` → `<family>-family` → `common`
  hierarchy) carries only data that is not API: the
  `win_acme::releases` lookup table in `data/common.yaml` and
  future OS overrides in `data/os/Windows.yaml`.
* No `params.pp`: with one OS family it would only mirror the
  manifest defaults a second time.

## Consequences

* Adding a second OS family later means adding Hiera levels and
  subclass branches, not redesigning the API.
* Users override behaviour through class parameters or their own
  Hiera `win_acme::releases` entries — never by editing module
  data files.
