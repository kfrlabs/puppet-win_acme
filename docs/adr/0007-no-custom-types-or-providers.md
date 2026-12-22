# ADR 0007: No custom types/providers in 0.1.0 — DSL, PowerShell tasks and facts

- Status: Accepted
- Date: 2026-12-22

## Context

Puppet modules for Windows tools sometimes ship custom types and
providers (Ruby code on the agent) to model application state.
Here all durable state (renewals, accounts, certificates) lives
inside win-acme's own JSON files and certificate stores, mutated
through its CLI. The goal statement allows providers "if needed".

## Decision

* No custom types or providers in 0.1.0. The module is Puppet DSL
  (`file`, `archive`) + one EPP template + PowerShell Bolt tasks
  (`tasks/*.ps1`) + read-only Facter facts (`lib/facter/`).
* Rationale: a provider for renewals would have to reverse
  engineer win-acme's private JSON store and re-implement
  `--list` parsing in Ruby; the CLI already is the supported
  interface, and PowerShell is the natural shell on the target
  platform for both tasks and (future) exec-based resources.
* Facts are deliberately defensive: they check the default
  install directory and return `nil`/`false` when `wacs.exe` is
  absent, so they are safe on every Windows node.

## Consequences

* Less agent-side Ruby to maintain and secure; PowerShell tasks
  can be reviewed and reused outside Puppet (Bolt, direct runs).
* Revisit trigger: if the certificate milestone (ADR 0006) shows
  exec-based idempotence guards are insufficient, introduce a
  `win_acme_renewal` type/provider then — with this ADR
  superseded, not silently contradicted.
