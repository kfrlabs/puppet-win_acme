# ADR 0009: Testing and CI strategy

- Status: Accepted
- Date: 2026-12-22

## Context

The module targets only Windows, but unit tests must run without
Windows machines. Vox Pupuli modules use rspec-puppet with
facterdb (`on_supported_os`), puppet-lint, RuboCop (via
`voxpupuli-test`), `metadata-json-lint`, and GitHub Actions
reusable workflows from `voxpupuli/gha-puppet`. Acceptance in
that ecosystem is beaker-based and VM-oriented.

## Decision

* Unit tests (rspec-puppet + rspec-puppet-facts): every
  `metadata.json` OS release (2016/2019/2022/2025 — facterdb
  provides facts for all four) plus parameter/failure contexts,
  defined-type fail-fast contract, type-alias specs and custom
  fact specs. Resource coverage target: 100%.
* Static checks, all must pass: `rake validate` (Ruby syntax,
  Puppet/EPP/Hiera syntax, metadata lint), `rake lint`
  (`--fail-on-warnings`), `rake check`, `rake rubocop`.
  These exact commands are what CI runs.
* CI (`.github/workflows/ci.yml`, on pull requests and pushes):
  a validate job (OpenVox 9) and a unit matrix job —
  OpenVox `~> 8.0` on Ruby 3.2 and OpenVox `~> 9.0` on Ruby 3.3,
  selected via `OPENVOX_GEM_VERSION` in the Gemfile.
  `BUNDLE_WITHOUT=development:system_tests` keeps unit jobs lean.
* Acceptance: `spec/acceptance/win_acme_spec.rb` (beaker-style,
  for VM-based beaker runs) plus
  `.github/workflows/acceptance.yml` — a **manual-dispatch**
  smoke workflow running a real `puppet apply` (twice:
  convergence + idempotence, then file assertions) on a
  GitHub-hosted `windows-2022` runner. It is dispatch-only until
  a first green manual run proves the runner path; then a weekly
  schedule can be enabled.
* Not modulesync-managed yet: `.github/workflows/*` are
  hand-maintained in 0.1.0. Adopting modulesync templates
  (including `voxpupuli/gha-puppet` reusable workflows) is a
  tracked follow-up once the skeleton is validated.

## Consequences

* Every PR proves Puppet/OpenVox 8 and 9 compilation on all four
  Windows Server releases without Windows hardware.
* Real-Windows behaviour (archive extraction, PowerShell) is
  proven by the dispatchable smoke workflow and, later, beaker
  VM runs — never by unit tests alone.
* `REFERENCE.md` drift is caught by generating docs with
  `rake strings:generate:reference` after API changes
  (CONTRIBUTING.md).
