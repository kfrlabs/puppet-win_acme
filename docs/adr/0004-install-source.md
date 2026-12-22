# ADR 0004: Install source — pinned GitHub release ZIP with SHA-256 verification

- Status: Accepted (extraction mechanics amended by ADR 0010)
- Date: 2026-12-22

## Context

win-acme is distributed as ZIP archives on GitHub releases
(`win-acme/win-acme`). Up to 2.2.x both `trimmed` (single binary)
and `pluggable` (all plugins) editions were published; from 2.4.x
only `pluggable` assets are published, and they carry SHA-256
digests in the GitHub API. Alternatives considered: Chocolatey
package (extra dependency, packaging lag) and .NET global tool
(requires a .NET SDK on the node).

## Decision

* Install from the `pluggable` ZIP of a pinned release, default
  `2.4.1.2444` (assets under tag `v2.4.1`). The `trimmed`
  edition is not exposed as a parameter in 0.1.0.
* URLs and SHA-256 checksums per architecture live in the
  `win_acme::releases` Hiera table (`data/common.yaml`); values
  are the digests published with the upstream release assets.
  Explicit `$download_url`/`$checksum` parameters override the
  table (internal mirrors); an unknown version without both
  parameters fails compilation with an actionable message.
  Bumping the client release = adding one table entry (and
  updating the `$version` default).
* Extraction uses `puppet/archive` with an explicit PowerShell
  `Expand-Archive` command (absolute paths may contain spaces).
* The module default ACME server is Let's Encrypt
  (`https://acme-v02.api.letsencrypt.org/`), written to
  `settings.json`. win-acme 2.4.x upstream changed its built-in
  default for *new interactive* installations to ZeroSSL; this
  module makes the endpoint explicit and stable instead of
  silently following upstream interactive defaults.

## Consequences

* Nodes need HTTPS egress to `github.com` or an internal mirror
  via `$download_url`.
* Release bumps must add verified checksums to Hiera data —
  intentional friction against unreviewed supply-chain changes.
* Revisit if upstream revives `trimmed` assets or publishes via
  a signed package feed.
