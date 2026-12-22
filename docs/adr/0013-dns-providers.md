# ADR 0013: DNS providers and authentication (`win_acme::plugin::*`)

- Status: Accepted
- Date: 2026-12-22
- Supersedes in part: ADR 0012 (DNS credentials handling; the
  certificate resource's `validation_options` credential refusal
  and Sensitive-password pattern are kept)

## Context

Goal 4 requires modular DNS-01 validation: Cloudflare, OVH,
Azure DNS, RFC2136 and manual/custom PowerShell integration under
`win_acme::plugin::<provider>`, with provider-specific
authentication, credentials kept outside manifests/module files,
`Sensitive`/Hiera-eyaml support, HashiCorp Vault/external-secret
compatibility by design, no credentials in plain-text YAML,
command lines, logs or Puppet reports, per-client
separate credentials/permissions, least-privilege tokens,
wildcards, propagation delays/timeouts, challenge-record
cleanup, and providers implementable independently of the core.

Verified against win-acme 2.4.1 (and 2.2.9.1701 where it
differs) from the upstream documentation, the GitHub release
asset list/digests, and the v2.4.1 plugin sources:

| Provider | Upstream mechanism | Separate download? | Credential argument(s) |
| --- | --- | --- | --- |
| Cloudflare | Native plugin (`--validation cloudflare`) | Yes (`plugin.validation.dns.cloudflare.v2.4.1.2444.zip`) | `--cloudflareapitoken` (ProtectedString) |
| Azure DNS | Native plugin (`--validation azure`) | Yes (`plugin.validation.dns.azure.v2.4.1.2444.zip`) | `--azuretenantid`/`--azureclientid`/`--azuresecret` (ProtectedString) or `--azureusemsi`; `--azuresubscriptionid`, optional `--azurehostedzone`; `--azureresourcegroupname` obsolete/ignored in 2.4.x |
| RFC2136 | Native plugin (`--validation rfc2136`) | Yes (`plugin.validation.dns.rfc2136.v2.4.1.2444.zip`) | `--serverhost` `[--serverport]`, `--tsigkeyname`, `--tsigkeysecret` (ProtectedString, Base64), optional `--tsigkeyalgorithm` |
| OVH | **No native plugin** (no OVH asset in the 2.4.1 release, no OVH reference page) | n/a | must use the core `script` validation plugin with a custom script |
| Manual/custom | Core `script` plugin (`--dnsscript`/`--dnscreatescript`/`--dnsdeletescript` + argument templates with `{Identifier}`/`{RecordName}`/`{Token}`/`{ZoneName}`/`{NodeName}` and `{vault://...}` substitution); `manual` plugin prompts interactively and cannot run unattended | No (core binary) | script-owned |

Further verified facts that shape the design:

* All native provider credentials are win-acme `ProtectedString`s:
  a CLI value starting with `vault://` is stored in the renewal
  JSON as that (non-secret) reference and resolved at runtime via
  `SecretServiceManager.EvaluateSecret`. The only shipped secret
  backend in 2.4.1 is the JSON file backend (`vault://json/<key>`,
  `Secrets.Json.FilePath` in `settings.json`, default
  `{ConfigurationPath}\secrets.json`); with the default
  `Security.EncryptConfig = true` values there are
  DPAPI-LocalMachine-encrypted (`enc-<base64>`), the same format
  win-acme uses for renewal-embedded secrets. There is no
  unattended CLI to populate the vault, and a HashiCorp-Vault
  backend does not exist upstream yet (the backend is a plugin
  interface, `ISecretService`).
* Native plugins delete their challenge records: Cloudflare
  `DeleteRecord`, Azure staged record sets restored on finalize,
  RFC2136 `DeleteRecordUpdate`; the script plugin runs the delete
  script. All create TXT records with TTL 60.
* Propagation waiting is global, not per-plugin:
  `Validation.PreValidateDns{,RetryCount,RetryInterval,DnsServers}`
  (upstream defaults true/10/30/`["[System]"]` in 2.4.1) plus
  `Script.Timeout` (600s) for script plugins. No per-renewal CLI
  exists for these.
* Win-acme 2.4.x split DNS plugins into separate per-version ZIPs
  (architecture-independent DLL bundles); the pluggable main
  release the module already installs is the required base.

ADR 0012 deliberately refused DNS credentials in Puppet
entirely. Goal 4 supersedes that refusal for dedicated provider
resources while keeping its core guarantees: credential-shaped
`validation_options` keys still fail compilation, and no secret
value may reach a command line, a renewal/desired-state JSON, a
log line or a Puppet report.

## Decision

* **One defined type per provider instance** under
  `win_acme::plugin::<provider>` (`cloudflare`, `azure`,
  `rfc2136`, `ovh`, `script`); the title is the per-client
  account name, so credentials/permissions are separate and
  independently rotatable/revocable per client. Each provider is
  self-contained (its own file, parameters, validation, docs):
  adding a provider means adding one defined type (+ data-table
  entry or script), touching neither the certificate resource
  nor the other providers beyond the `$dns_provider` type/map
  entries. A private `win_acme::plugins` class owns the shared
  directories and the shipped OVH script; a private
  `win_acme::plugin::package` defined type owns the
  separate-download ZIP resolution (data table
  `win_acme::plugin_releases` with verified SHA-256 digests for
  2.4.1.2444/2.2.9.1701, explicit URL+checksum overrides,
  fail-loud on unknown versions) for the three native providers.
* **Credentials are `Sensitive` in, redacted files on the node,
  vault references to wacs.** Providers accept secrets only as
  `Sensitive[String]` (plain strings are type-refused; literals
  in manifests are an operator error the docs/examples steer
  away from - values are expected from Hiera-eyaml, a Vault
  lookup in the control repository, or an ENC). Puppet writes
  each secret only as Sensitive file content under
  `<install_dir>\.puppet\secrets\plugins\<provider>\<title>\`
  (redacted in reports, removed on `ensure => 'absent'`).
  Each provider also publishes a secret-free manifest JSON under
  `<install_dir>\.puppet\plugins\<provider>\<title>.json`
  (validation plugin, non-secret wacs arguments incl.
  `vault://json/win_acme-<provider>-<title>-<credential>`
  references, vault-secret and credential-file maps).
  `win_acme::certificate` gains `$dns_provider`
  (`Win_acme::DnsProvider` = `<type>/<title>`): it validates the
  matching `validation`/`validation_mode`, rejects
  provider-owned `validation_options` keys, requires the managed
  `settings.json`, records only the provider reference in the
  desired state, and orders the create exec after the provider
  manifest (which orders after credential files/plugin package).
* **Helper materializes win-acme's vault, never CLI secrets.**
  `files/win-acme-certificate.ps1` (Create mode) reads the
  provider secret files, DPAPI-encrypts them (ProtectedData
  LocalMachine, win-acme's `enc-` format) into the vault file
  pinned by the managed `settings.json`
  (`Secrets.Json.FilePath` = `<install_dir>\.puppet\secrets\win-acme-secrets.json`,
  `Security.EncryptConfig = true`), upserting by key; wacs.exe
  only ever receives `vault://json/...` references, and
  scheduled `wacs.exe --renew` runs resolve the same references
  from the persisted vault. The applied-state hash covers the
  manifest plus credential file contents (hashed), and Test mode
  additionally requires the vault keys to be present, so
  rotation, provider changes and vault loss all re-create
  exactly the affected renewals. Provider secret values and
  generic credential-shaped arguments are redacted from all
  helper output. Script-based providers (OVH, custom scripts)
  instead receive only the credential *directory path*
  (`{CredentialDir}` substitution) and read their files
  themselves - their secrets never enter wacs arguments at all;
  generic-script credentials are additionally vault-materialized
  for `{vault://json/...}` template use.
* **OVH is script-based** (no native plugin exists): the shipped
  `files/dns-ovh.ps1` speaks the signed OVH API, resolves the
  best-matching zone, creates/deletes TXT records (TTL 60) and
  refreshes the zone; it fails closed without printing secrets.
  The generic `script` provider wraps the same win-acme script
  plugin for node-local PowerShell/`.cmd`/`.exe` scripts with a
  documented placeholder/credential-directory contract.
* **Propagation/timeouts:** new `win_acme` class parameters
  render the global `Validation.PreValidateDns*`/`DnsServers`
  and `Script.Timeout` settings (defaults = upstream 2.4.1);
  script-based providers additionally expose
  `propagation_delay_seconds` (OVH script waits after create;
  generic scripts via `{PropagationDelaySeconds}`). Total
  budgets remain bounded by the certificate `$exec_timeout`.
* **HashiCorp Vault / external secrets by design:** control-side
  sourcing is backend-agnostic (any Hiera backend/ENC producing
  a `Sensitive` value works - eyaml, Vault's Puppet backend,
  `.pp` ENC data). Node-side, provider arguments already use
  win-acme's `vault://<backend>/<key>` reference scheme; when/if
  win-acme ships a HashiCorp (or cloud KMS) `ISecretService`
  backend, only the reference prefix and vault materialization
  step change - provider manifests, certificates and the
  Sensitive-file delivery stay untouched. Until then the
  DPAPI JSON vault is the backend, with the install directory's
  administrator-only ACL as the trust boundary (same boundary
  win-acme's own encrypted renewal secrets rely on).

## Consequences

* DNS-01 (incl. wildcards) works unattended for Cloudflare,
  Azure DNS (service principal or managed identity) and RFC2136
  via native plugins, and for OVH/custom providers via shipped/
  node-local scripts - including cleanup of challenge records -
  without any credential value in manifests, catalogs-as-text,
  command lines, renewal JSONs, logs or reports (the compiled
  catalog carries Sensitive values only, as with export
  passwords since ADR 0012).
* `$dns_provider` requires `manage_config => true`: the managed
  `settings.json` pins the vault location/encryption the helper
  materializes. Hand-maintained settings users can still use
  providers the pre-0013 way (node-local scripts/plugins with
  `validation_options`) but not `$dns_provider`.
* Trust boundary is unchanged in kind: DPAPI-LocalMachine
  vault + Sensitive files under the administrators-only install
  directory. Anyone who can run code as administrator/SYSTEM on
  the node can decrypt - providers must still be
  least-privilege and revocable (documented per provider), and
  decommissioning a provider instance should revoke/rotate the
  upstream credential, not just `ensure => 'absent'` it.
* New win-acme releases need plugin ZIP entries in
  `win_acme::plugin_releases` (or explicit per-provider
  `$plugin_download_url`/`$plugin_checksum` overrides) before
  native providers converge on them; unknown versions fail
  loudly instead of silently lacking the plugin.
* Verified on a real Windows Server 2025 + Puppet 8.10 node:
  full catalog apply (win-acme + plugin ZIPs extracted, all five
  providers, settings/vault paths, redacted reports, idempotent
  second run), helper DPAPI vault materialization/decrypt and
  rotation, argv separation through the real helper, and the
  OVH script create/idempotent-create/delete/refresh cycle
  against a signature-verifying OVH API stub. A latent
  PowerShell bug was found and fixed in passing: `'--' + $name,
  $value` inside `@(...)` joins flag+value into ONE argument
  (comma binds tighter than `+`); both the new provider loop and
  the pre-existing `validation_options` loop now precompute the
  flag.
