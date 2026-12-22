# DNS providers and authentication

Modular DNS-01 validation for `win_acme::certificate` through
per-client provider accounts declared as
`win_acme::plugin::<provider>` and referenced from a certificate
with `$dns_provider => '<type>/<title>'`. Design rationale:
[ADR 0013](adr/0013-dns-providers.md). API reference:
[REFERENCE.md](../REFERENCE.md). Ready-made declarations:
[`examples/certificate-dns-*.pp`](../examples/).

## Verified win-acme capabilities

Everything below was verified against win-acme **2.4.1** (the
module default; 2.2.9.1701 behaves the same for these providers)
from the upstream plugin reference, release assets/digests and
plugin sources:

| Provider | win-acme mechanism | Separate download | Auth arguments (unattended) | Challenge cleanup |
| --- | --- | --- | --- | --- |
| Cloudflare (`win_acme::plugin::cloudflare`) | native `--validation cloudflare` | `plugin.validation.dns.cloudflare.*.zip` | `--cloudflareapitoken` | plugin deletes the TXT record |
| Azure DNS (`win_acme::plugin::azure`) | native `--validation azure` | `plugin.validation.dns.azure.*.zip` | service principal: `--azuretenantid --azureclientid --azuresecret`; or `--azureusemsi`; plus `--azuresubscriptionid`, optional `--azurehostedzone` | staged record sets restored on finalize |
| RFC2136 (`win_acme::plugin::rfc2136`) | native `--validation rfc2136` | `plugin.validation.dns.rfc2136.*.zip` | `--serverhost [--serverport] --tsigkeyname --tsigkeysecret [--tsigkeyalgorithm]` | plugin sends delete update |
| OVH (`win_acme::plugin::ovh`) | **no native plugin exists** - shipped PowerShell script via core `script` plugin | none (core) | script reads credential files itself | script deletes record + zone refresh |
| Custom (`win_acme::plugin::script`) | core `script` plugin with node-local scripts | none (core) | script-owned (files and/or `{vault://...}` args) | your delete script |

Native plugins must be deployed next to `wacs.exe` (the module
already installs the `pluggable` base release). The provider
defined types do this automatically: `win_acme::plugin::package`
resolves the ZIP for the configured `$win_acme::version` from the
`win_acme::plugin_releases` table in `data/common.yaml`
(SHA-256 verified: GitHub-published digests for 2.4.1, locally
computed for 2.2.9), caches it under
`<install_dir>\.puppet\plugins\.cache\`, and extracts it into the
install directory (retained-ZIP idempotence, like the main
install). For win-acme versions not in the table, set
`$plugin_download_url` + `$plugin_checksum` on the provider;
unknown versions otherwise fail compilation loudly. The `manual`
DNS plugin always prompts a human and is therefore not wrapped.

All native plugins create TXT records with TTL 60, support
wildcards (request `*.example.com` in `hosts` and validate
through DNS-01 like any other name), and follow CNAME-delegated
`_acme-challenge` names to the zone that actually holds them.

## Credential handling (all providers)

```
control repo (eyaml / Vault Hiera backend / ENC)
        │  Sensitive values only
        ▼
Puppet catalog ──► Sensitive files  <install_dir>\.puppet\secrets\plugins\<type>\<title>\
        │                    │
        │                    ├─► native/generic: helper DPAPI-encrypts into win-acme vault
        │                    │     (<install_dir>\.puppet\secrets\win-acme-secrets.json)
        │                    │     wacs.exe receives vault://json/win_acme-<type>-<title>-<cred>
        │                    └─► ovh/custom scripts: read the files themselves
        ▼
secret-free provider manifest  <install_dir>\.puppet\plugins\<type>\<title>.json
        │
        ▼
certificate desired-state JSON (provider reference only) ──► helper ──► wacs.exe
```

Guarantees (ADR 0013):

* Secrets are accepted **only** as `Sensitive[...]`; plain
  strings are refused at compile time. Supply them from
  Hiera-eyaml (`%{eyaml_lookup(...)}` wrapped in `Sensitive()`),
  a HashiCorp Vault Hiera backend lookup, or an ENC - never as
  literals in manifests, plain YAML, or module files.
* On the node, secrets exist only as redacted Sensitive file
  content (Puppet reports show `[redacted]`) and, for
  vault-backed credentials, DPAPI-LocalMachine-encrypted in
  win-acme's own vault (`enc-...`, `EncryptConfig` forced on by
  the managed `settings.json`). The vault file location is
  pinned by the managed settings (`Secrets.Json.FilePath`),
  which is why `$dns_provider` requires `manage_config => true`.
* `wacs.exe` command lines contain only `vault://json/<key>`
  references - never credential values - and renewal JSONs store
  only those references. Helper output and wacs output are
  redacted (secret values + credential-shaped arguments) before
  reaching Puppet logs/reports.
* Rotation = change the Sensitive source and re-apply: the
  secret file changes, the certificate guard hash (manifest +
  credential contents, hashed) changes, the helper re-materializes
  the vault entry and re-creates exactly that renewal. Scheduled
  `wacs.exe --renew` runs keep resolving the (persisted) vault
  reference in between.
* `ensure => 'absent'` on a provider deletes its credential
  files and manifest. The upstream credential should still be
  revoked/rotated at the provider when decommissioning, and
  renewals using it should be cancelled first.
* Trust boundary: the install directory's administrator-only ACL
  (same boundary as win-acme's own encrypted renewal secrets).
  DPAPI-LocalMachine protects against offline/copy exfiltration
  of the files, not against code already running as
  administrator/SYSTEM on the node - hence least-privilege,
  per-client tokens below.

HashiCorp Vault / external backends: control-side sourcing is
backend-agnostic (above). Node-side, references already use
win-acme's `vault://<backend>/<key>` scheme; win-acme 2.4.1
ships only the JSON/DPAPI backend (`ISecretService` is the
plugin interface). When an external backend (HashiCorp Vault,
cloud KMS) becomes available upstream, only the reference prefix
and the helper's materialization step change - provider
declarations, manifests and certificates stay as they are.

## Using a provider

1. Declare one provider instance per client/account (title =
   label). Separate titles = separate credentials/vault keys =
   separate revocation.
2. Reference it from each certificate with `$dns_provider`,
   the matching `$validation` plugin and
   `$validation_mode => 'dns-01'` (the module validates the
   combination and rejects provider-owned `validation_options`
   keys). Wildcards need no extra flags.
3. Propagation waiting is global (`win_acme` class
   `$dns_prevalidate`, `$dns_prevalidate_retry_count`,
   `$dns_prevalidate_retry_interval`, `$dns_servers` - upstream
   defaults true/10/30/`['[System]']`); script providers add
   `$propagation_delay_seconds`. Keep total waits below the
   certificate `$exec_timeout` and `Script.Timeout`
   (`$script_timeout` on the class).

```puppet
win_acme::plugin::cloudflare { 'prod':
  api_token => Sensitive('eyaml:...'),
}

win_acme::certificate { 'example.com':
  source          => 'manual',
  hosts           => ['example.com', '*.example.com'],
  validation      => 'cloudflare',
  validation_mode => 'dns-01',
  dns_provider    => 'cloudflare/prod',
  installations   => [],
}
```

## Per-provider notes

### Cloudflare — `win_acme::plugin::cloudflare`

Least privilege (upstream-required shape): create an **API
Token** (not the Global API Key) with `Zone / DNS / Edit` and
`Zone / Zone / Read`. The plugin lists zones to find the best
match, and zone-scoping the token to a single zone breaks that
lookup (documented upstream limitation): use *Include → All
zones* (or all zones of the account) for the Read permission,
and restrict the DNS Edit permission to the zones you actually
issue for where your account structure allows. One token per
client/title; rotate by replacing the Sensitive value.

### Azure DNS — `win_acme::plugin::azure`

Two auth modes (`$auth_mode`):

* `service_principal` (default): `$tenant_id`, `$client_id`,
  `$client_secret`. Least privilege: assign only the
  **DNS Zone Contributor** role, scoped to the hosted zone(s).
  Since win-acme 2.4.x the plugin lists zones in the
  subscription and needs no resource-group permission (the
  legacy `--azureresourcegroupname` is obsolete and not
  exposed). `$subscription_id` is always required;
  `$hosted_zone` optionally pins the zone instead of
  best-match detection.
* `managed_identity`: `--azureusemsi`, no secret parameters
  exist. Preferred on Azure VMs; the identity is node-bound, so
  use one instance per node/identity and grant that identity
  DNS Zone Contributor on the zone.

`$azure_environment` accepts `AzureCloud` (default),
`AzureChinaCloud`, `AzureGermanCloud`, `AzureUSGovernment`, or a
custom Resource Manager `https://` URI (Azure Stack).

### RFC2136 — `win_acme::plugin::rfc2136`

`$server_host` (host name or IP; names are resolved),
optional `$server_port` (plugin default 53), `$tsig_key_name`,
`$tsig_key_secret` (Base64; shape-validated), optional
`$tsig_key_algorithm` (`md5` default upstream when omitted;
`sha1`, `sha224`, `sha256`, `sha256_128`, `sha384`,
`sha384_192`, `sha512`, `sha512_256`). Least privilege: scope
the TSIG key on the authoritative server (update-policy / key
statement) to the zones - ideally only the `_acme-challenge`
names - it must update, one key per client/title. The plugin
walks up from the registerable domain to find the zone.

### OVH — `win_acme::plugin::ovh` (script-based)

No native win-acme OVH plugin exists (verified against the
2.4.1 release assets and plugin reference), so this provider
wires win-acme's core `script` validation plugin to the shipped
`files/dns-ovh.ps1` (deployed to
`<install_dir>\.puppet\plugins\ovh\dns-ovh.ps1`).

Credentials: `$application_key`, `$application_secret`,
`$consumer_key` (all Sensitive) plus `$endpoint` (`ovh-eu`
default; `ovh-ca`, `ovh-us`, EU subsidiaries - see
`Win_acme::OvhEndpoint`). Least privilege: create the OVH
application limited to the DNS endpoints it needs -
`GET|POST|DELETE /domain/zone/*` plus `GET /auth/time` access
rules - and generate the consumer key under those rules, one
application per client/title.

Script contract (also the generic-script contract):

* create: `dns-ovh.ps1 create {Identifier} {RecordName} {Token} -CredentialDir <dir> -PropagationDelaySeconds <n>`
* delete: `dns-ovh.ps1 delete {Identifier} {RecordName} {Token} -CredentialDir <dir>`

The script resolves the best-matching zone via `GET
/domain/zone`, creates the TXT record (TTL 60) idempotently,
`POST`s a zone refresh, and on delete removes exactly the
matching record(s) and refreshes again. It never prints
credential/token values; errors report only method/path/HTTP
status. Requests are OVH-SHA1-signed
(`$1$` + SHA1(secret+consumer+method+url+body+timestamp)).

### Custom scripts — `win_acme::plugin::script`

For any other provider with an API. Declare either a combined
`$script` (create+delete, `--dnsscript`) or `$create_script` +
`$delete_script` (the delete script is required so challenge
records are cleaned up). `$create_arguments`/`$delete_arguments`
default to win-acme's `create {Identifier} {RecordName} {Token}`
/ `delete ...`. Placeholders substituted by win-acme:
`{Identifier}`, `{RecordName}`, `{ZoneName}`, `{NodeName}`,
`{Token}`, and `{vault://json/<key>}` for vault entries.
Placeholders substituted by the certificate helper before
wacs runs: `{CredentialDir}` (the quoted credential directory -
scripts read `<name>.txt` files Puppet wrote from `$credentials`)
and `{PropagationDelaySeconds}`. `$credentials` is a
`Hash[String, Sensitive[String]]` (names `[a-z0-9-]`); each value
is delivered both as a credential file and as a vault entry
`win_acme-script-<title>-<name>`. Scripts must never log
credential values (win-acme/helper redaction covers known
secrets and credential-shaped arguments as a safety net, not as
a license to print them). Scripts are node-local paths managed
outside Puppet; `.ps1` scripts get token quoting from win-acme.

## Adding a new provider

1. Verify the upstream mechanism first (native plugin?
   separate download? auth arguments? vault-reference support?
   cleanup/propagation behaviour?) and record it in a comment
   in the new defined type + this file's matrix.
2. Native plugin: add its ZIP URL/checksum per win-acme version
   to `win_acme::plugin_releases` in `data/common.yaml` and
   declare it via `win_acme::plugin::package`; support
   `$plugin_download_url`/`$plugin_checksum` overrides.
   Script-based: ship the script under `files/` and deploy it
   from the private `win_acme::plugins` class (or reference a
   node-local path like the generic script provider).
3. Write `manifests/plugin/<provider>.pp` as a defined type
   titled by client label following the existing providers'
   pattern (Windows guard, title sanitization, Sensitive
   credential files, secret-free manifest with `validation`,
   `wacs_arguments`, `vault_secrets`, `credential_files`,
   `credential_dir`, `propagation_delay_seconds`), and register
   the type in `Win_acme::DnsProvider` + the
   `$dns_provider` → validation map in `manifests/certificate.pp`.
4. Add rspec-puppet coverage (compile, archive/manifest/secret
   handling, secret-free manifests, failures, absent) and an
   example under `examples/`.

## Tests

* Unit (catalog): `bundle exec rake spec` - per-provider specs
  under `spec/defines/win_acme_plugin_*_spec.rb` plus
  `$dns_provider` integration contexts in
  `spec/defines/win_acme_certificate_spec.rb` (asserting
  manifests/desired-state/exec commands never contain secrets).
* Windows logic tests (no cloud credentials needed):
  `spec/acceptance/support/{run-tests.ps1,ovh-stub.ps1,stub-wacs.cs}`
  - copy them plus `files/dns-ovh.ps1` and
  `files/win-acme-certificate.ps1` into `C:\Temp\win_acme_test\`
  on a Windows node and run
  `powershell -ExecutionPolicy Bypass -File C:\Temp\win_acme_test\run-tests.ps1`.
  Covers: script parsing (PS 5.1), OVH create/idempotent/delete/
  refresh against a signature-verifying OVH stub, DPAPI vault
  materialization/rotation roundtrip, wacs argv separation
  (flag/vault-reference as distinct elements) through the real
  helper against a compiled argv-echo stub.
* Acceptance (opt-in, real issuance vs Let's Encrypt staging):
  `spec/acceptance/win_acme_spec.rb`, context "with a DNS-01
  provider certificate (opt-in)" - enable with
  `WIN_ACME_ACCEPTANCE_DNS=1`, `WIN_ACME_ACCEPTANCE_HOST`, and
  one provider credential set (see the spec comments). Requires
  a delegated zone under your control; staging avoids
  production rate limits.
