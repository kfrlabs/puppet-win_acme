# ADR 0012: Certificate resource implementation (`win_acme::certificate`)

- Status: Accepted
- Date: 2026-12-22
- Supersedes in part: ADR 0006 (implementation notes only; the frozen
  parameter API is kept), ADR 0007 (revisit trigger hit: exec-based
  idempotence needs one shipped PowerShell helper)

## Context

ADR 0006 froze the `win_acme::certificate` API (title = win-acme
friendly name) and left the implementation open: idempotence source
of truth, DNS-plugin secrets, and scheduled-task ownership. Goal 3
requires the full lifecycle: creation for manual/IIS/CSR sources,
multiple hosts/SANs, HTTP-01/DNS-01/TLS-ALPN-01, production/staging,
certificate-store/PFX/PEM targets, private-key properties, renewal,
idempotence, and no secrets in Puppet reports.

Verified against win-acme 2.4.1 (release ZIP SHA-256 matches
`data/common.yaml`; `settings_default.json` inspected) and the
2.2.9/2.4 CLI/plugin reference:

* Renewals are created unattended with `wacs.exe --source ...`;
  re-running with the same `--friendlyname` overwrites the renewal.
* `--cancel --friendlyname/--id` removes a renewal without touching
  certificates or bindings. Revocation stays out of the catalog.
* Stores are a comma-separated plugin list (`--store`):
  `certificatestore` (LocalMachine store, default `WebHosting` or
  `My`, `--certificatestore`, `--keepexisting`, `--acl-read`,
  `--acl-fullcontrol`), `userstore`, `pfxfile` (`--pfxfilepath`,
  `--pfxfilename`, `--pfxpassword`), `pemfiles` (`--pemfilespath`,
  `--pemfilesname`, `--pempassword`) and `centralssl`
  (`--centralsslstore`, `--pfxpassword`). Multiple stores can be
  combined in one renewal.
* Key properties: `--csr rsa|ec`, `--ocsp-must-staple`,
  `--reuse-privatekey` are per-renewal CLI flags. RSA bits
  (`Csr.Rsa.KeyBits`), EC curve (`Csr.Ec.CurveName`) and private-key
  exportability (`Store.CertificateStore.PrivateKeyExportable`) are
  global `settings.json` values with no per-renewal CLI equivalent.
* `Security.EncryptConfig` defaults to `true`: win-acme encrypts
  stored export passwords in its renewal JSONs itself.
* Validation modes pair with plugins: `selfhosting` serves
  HTTP-01 and TLS-ALPN-01, `filesystem`/`ftp`/`sftp`/`webdav`/`rest`
  serve HTTP-01, DNS providers serve DNS-01.
* The renewal JSON schema (plugin property names) differs between
  win-acme releases and must not become Puppet's source of truth.

## Decision

* **Defined type** `win_acme::certificate` keeps every frozen
  ADR 0006 parameter (name and type) and adds parameters only:
  `acme_server` (per-certificate `--baseuri`, presets as in the main
  class; staging = `letsencrypt-staging`), `exclude_bindings`,
  `csr_file`/`pk_file`, `validation_options` (non-secret plugin
  arguments), `csr_plugin`, `ocsp_must_staple`, `reuse_privatekey`,
  `stores`, `certificate_store`, `keep_existing`, `key_acl_read`,
  `key_acl_fullcontrol`, `pfx_path`/`pfx_filename`/`pfx_password`,
  `centralssl_path`, `pem_path`/`pem_filename`/`pem_password`,
  `installation_site_id`, `ssl_port`, `script`/`script_parameters`,
  `renewal_days`, `exec_timeout`. `validation_mode` gains
  `tls-alpn-01`; `Win_acme::Validation` gains the DNS/HTTP provider
  plugin names. Invalid combinations fail at compile time with
  actionable messages.
* **Idempotence via desired-state JSON + applied marker.** Each
  certificate writes a canonical non-secret desired-state JSON to
  `<install_dir>\.puppet\certificates\<title>.json` (a normal `file`
  resource: Puppet reports configuration drift there and nowhere
  else). One shipped helper, `files/win-acme-certificate.ps1`
  (deployed by private class `win_acme::certificates`), builds the
  `wacs.exe` argument array in PowerShell — never by interpolating
  values into a Puppet `exec` command string. The create exec has
  an `unless` guard (`-Mode Test`) that passes only when **all** of
  these hold:
  1. the applied marker next to the state file hashes to the
     current desired state *and* secret-file contents (SHA-256 of
     the state file bytes plus each password-file content; compared
     as hashes, secrets are never read into Puppet or compared in
     plain text),
  2. a matching renewal exists in `%programdata%\<client_name>\*\*.renewal.json`
     (matched by `--id` when given, else friendly name; searched
     across ACME server directories so per-certificate `--baseuri`
     works),
  3. every configured store is satisfied: a fresh certificate
     (`NotAfter` beyond `renewal_days`) in `Cert:\LocalMachine\<store>`
     matched by friendly name, subject CN or SAN — or the expected
     `.pfx`/`.pem` export files.
  Any failure makes the guard exit non-zero and the exec re-create
  or update the renewal (`--source` with the same friendly name
  overwrites it; `--nocache` forces a fresh order instead of
  reusing a stale cached certificate). Steady state therefore
  issues nothing, a configuration change issues exactly once, and
  manual deletion of the renewal or certificate is healed.
  Expiry *within* the renewal window is deliberately left to
  `wacs.exe --renew`: the guard treats a cert expiring inside
  `renewal_days` (default: the class `$renewal_days`) as due and
  re-creates it, which converges to a fresh certificate; the daily
  scheduled task remains the normal renewal path.
* **Secrets never reach reports.** `pfx_password`/`pem_password`
  are `Optional[Sensitive[String]]`. Puppet writes each to a file
  under `<install_dir>\.puppet\secrets\` whose content is the
  Sensitive value (redacted by Puppet in reports); the desired
  state JSON carries only the file *path*. The helper reads the
  password at runtime, passes it only as a `wacs.exe` argument,
  and redacts the secret values — plus any
  `--pfxpassword`/`--pempassword` argument pattern — from every
  line of wacs output before it can reach Puppet's exec log.
  DNS-provider credentials are refused outright: `validation_options`
  keys matching password/secret/token/key patterns fail
  compilation; provider plugins and the `script` validation and
  installation hooks read their credentials from node-local files
  or scripts managed outside Puppet. The CSR private key
  (`pk_file`) is referenced by path only, never by content.
* **Renewal integration:** creates pass `--notaskscheduler`; the
  module-managed daily `wacs.exe --renew` task from the main class
  is the single renewal driver (ADR 0010), so win-acme never
  creates a competing task. `ensure => 'absent'` runs
  `wacs.exe --cancel` guarded by renewal absence, removes the
  Puppet state/secret/marker files, and leaves certificates and
  IIS bindings untouched — exactly win-acme's cancel semantics.
* **Private-key properties** are split honestly by where win-acme
  supports them: per certificate (`csr_plugin`,
  `ocsp_must_staple`, `reuse_privatekey`, `--acl-read`/
  `--acl-fullcontrol` export permissions, `--keepexisting`) and
  globally in `settings.json` (new class parameters
  `rsa_key_bits`, `ec_curve`, `private_key_exportable`).
* **No custom type/provider** is introduced (ADR 0007 stands in
  spirit): the helper is a reviewed PowerShell file in `files/`,
  the same pattern as the Bolt tasks, because win-acme's CLI and
  renewal store remain the system of record.

## Consequences

* First converge issues certificates once; steady-state runs are
  no-ops (guard passes, no exec change reported). Changing any
  desired parameter (hosts, validation, stores, passwords, ...)
  changes the state hash and re-creates exactly that renewal.
* Trust boundary: the compiled catalog contains the Sensitive
  passwords only (as Sensitive file content for the agent);
  reports and helper output are redacted. Secret files live under
  the install directory, which defaults to an administrators-only
  ACL (`C:\Program Files\win-acme`); win-acme additionally
  encrypts the passwords it persists (`EncryptConfig`).
* File-export freshness is existence-based (the scheduled
  `--renew` refreshes exports at expiry); certificate-store
  freshness is expiry-based. Documented in the README.
* The `azure`/`keyvault` plugins that need cloud credentials in
  the renewal arguments are out of scope for the catalog; the
  `script` validation/installation hooks cover those flows with
  node-local credential handling.
* Acceptance limitation: a real issuance needs a publicly
  reachable host (port 80/443 or DNS), which CI runners do not
  have. The acceptance spec therefore live-tests the absent flow
  and opt-in real staging issuance via environment variables; the
  helper's full create/test/cancel cycle is verified against a
  stub `wacs.exe` on a Windows host (see the module test notes).
