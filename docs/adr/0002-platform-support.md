# ADR 0002: Platform support matrix (Windows Server and Puppet/OpenVox)

- Status: Accepted
- Date: 2026-12-22

## Context

The module must support Windows Server 2016, 2019, 2022 and 2025
with Puppet 8 and Puppet 9. In this timeframe the maintained
code lines are shipped as OpenVox 8 (Puppet 8 lineage, gem
`openvox` 8.x, Ruby >= 3.1) and OpenVox 9 (Puppet 9 lineage, gem
`openvox` 9.x, Ruby >= 3.2); the legacy `puppet` gem stopped at
8.10.0. Vox Pupuli modules (for example `puppet-letsencrypt`)
already target OpenVox in `metadata.json` and their Gemfile.

## Decision

* Operating systems (metadata `operatingsystem_support`):
  Windows 2016, 2019, 2022, 2025.
* Puppet requirements (metadata `requirements`): both
  `puppet >= 8.0.0 < 10.0.0` and `openvox >= 8.0.0 < 10.0.0`, so
  Forge/agent tooling accepts either implementation. Code only
  uses language APIs common to Puppet 8, Puppet 9 and OpenVox 8/9.
* Testing: CI unit matrix = OpenVox `~> 8.0` on Ruby 3.2 and
  OpenVox `~> 9.0` on Ruby 3.3 (ADR 0009). `x64` is the default
  client architecture; `x86`/`arm64` assets are supported via the
  `arch` parameter.
* Runtime guard: `win_acme` fails fast unless
  `$facts['os']['family'] == 'Windows'`. Individual Server
  releases are *not* hard-failed at runtime (Facter release
  strings for Windows are build-number based and brittle);
  release support is enforced by the spec matrix and acceptance
  tests instead.

## Consequences

* Users on the legacy `puppet` 8 agent and on OpenVox 8/9 agents
  are both supported; no code path depends on fork-specific APIs.
* Dropping a Windows release later is a metadata + test-matrix
  change, not a code change.
