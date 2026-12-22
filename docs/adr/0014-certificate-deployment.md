# ADR 0014: Certificate deployment framework (`win_acme::deployment::*`)

- Status: Accepted
- Date: 2026-12-22
- Supersedes in part: ADR 0012 (installation hooks were the
  win-acme `iis`/`script` installation plugins only; the
  certificate resource's store/export handling is unchanged)

## Context

Goal 5 requires generic certificate deployment: Windows
Certificate Store delivery, PFX/PEM export management,
private-key permissions, certificate bindings,
service-specific deployment hooks, pre/post-renewal hooks,
PowerShell hook examples, change-triggered deployment only,
and modular optional integrations for IIS, Exchange Server,
Remote Desktop Services, LDAPS (AD DS) and third-party
applications through custom hooks - without assuming all
services consume certificates the same way.

Verified facts driving the design (win-acme 2.4.1, Windows
Server 2016-2025):

* Win-acme's own store plugins (`certificatestore`, `pfxfile`,
  `pemfiles`, `centralssl`) and installation plugins (`iis`,
  `script`) run at issuance and at every scheduled
  `wacs.exe --renew`. Anything deployed only from a Puppet
  exec would go stale at the first unattended renewal: the
  certificate in the store changes thumbprint while Exchange
  still points at the old one, an RDS role keeps the old
  thumbprint, and so on. Deployment must therefore be
  triggerable from inside win-acme's renewal, not only from
  Puppet.
* Win-acme's `script` installation plugin substitutes
  `{CertThumbprint}`, `{CertFriendlyName}`, `{CertCommonName}`,
  `{CacheFile}`, `{StorePath}` etc. and runs after the store
  plugins saved the new certificate. It is the one supported
  post-issuance extension point that fires on scheduled
  renewals. Win-acme runs a single script installation per
  renewal.
* There is no pre-issuance hook in win-acme (validation
  plugins are for challenge proof, not arbitrary scripts).
  A pre-renewal script can only run on the Puppet-driven
  creation path; the pre-switch step that works on every
  path is a deployment hook running after issuance but
  before any target is changed.
* Services consume certificates differently:
  - IIS/http.sys: certificate in a machine store, binding
    references it by thumbprint + store name + sslFlags
    (SNI/CCA). No files.
  - Exchange: `Enable-ExchangeCertificate` stores service
    assignments (metadata in AD) keyed by thumbprint;
    services are additive and cannot be un-assigned.
    Requires the cert in `LocalMachine\My` and the Exchange
    cmdlets in session.
  - RDS: `Set-RDCertificate -Role <role> -Thumbprint`
    (RDMgmt) stores one thumbprint per role.
  - AD DS LDAPS: no assignment API at all - LSASS presents a
    `LocalMachine\My` certificate with ServerAuth EKU and a
    SAN matching the DC name, if its key is readable.
  - Third-party apps: arbitrary (files, APIs, restarts) -
    only a custom script contract works.
* Private-key files for store certificates live under
  `%ProgramData%\Microsoft\Crypto\RSA\MachineKeys` (CAPI) or
  `...\Crypto\Keys` (CNG, found via the NCrypt `Unique Name`
  property). .NET Framework cannot map every CNG key created
  by modern tools on Server 2025 (`PrivateKey` getter throws
  "Invalid provider type specified"); PowerShell 7 can.
  PEM private-key bytes therefore need a managed path with a
  pwsh fallback, while PFX export is always available via
  CryptoAPI (`X509Certificate2.Export`).
* Microsoft.Web.Administration `ServerManager.CommitChanges`
  fails with 0x80070520 (no logon session) when constructed
  with the default constructor in service contexts, and
  intermittently on instances already used for reads; the
  explicit `applicationHost.config` path constructor on a
  fresh instance at write time is reliable (this is also
  what win-acme's IIS plugin effectively does). WAS
  activation itself can fail transiently (0x80070520 from
  http.sys) and strip certificate attributes from a binding
  after a successful commit - observed in multi-minute
  windows on a heavily probed test node; the deployment
  engine retries commits and its Test mode detects the
  resulting drift on the next run.

## Decision

* **One defined type per deployment kind** under
  `win_acme::deployment::<kind>` (`generic`, `iis`,
  `exchange`, `rds`, `ldaps`, `script`), mirroring the
  `win_acme::plugin::*` pattern of ADR 0013: title =
  deployment instance name, self-contained validation and
  docs per kind, all sharing the generic framework
  (certificate selector, target stores, PFX/PEM exports,
  private-key ACLs, pre/post hooks) and one private
  `win_acme::deployment::instance` implementation that
  renders the manifest and the guarded exec. Adding a
  service means adding one wrapper defined type plus one
  engine target action; existing kinds are untouched.
* **Manifest + applied marker, same idempotence model as
  ADR 0012/0013.** Each instance publishes a secret-free
  manifest under `<install_dir>\.puppet\deployments\<kind>\`
  (selector, stores, export paths, hook scripts, kind
  target; only secret *file paths* for passwords/
  credentials). The shipped engine `win-acme-deploy.ps1`
  (private `win_acme::deployments` class) resolves the
  certificate (thumbprint > friendly name > common name,
  newest expiry wins), and its `Test` mode passes only when
  the applied marker hashes to manifest + secret files +
  resolved thumbprint/serial **and** every target already
  reflects that certificate (store copies by thumbprint,
  export files load to the same thumbprint, key ACLs,
  IIS binding thumbprint/flags, Exchange service list, RDS
  role thumbprints, LDAPS EKU/SAN/store). `Apply` is a
  no-op (hooks skipped) when `Test` passes, so deployments -
  and hooks - run only on actual change, from Puppet and
  from renewals alike. `ensure => 'absent'` removes Puppet
  state only, never deployed bindings/assignments/exports.
* **Renewal integration via `$deployments` on
  `win_acme::certificate`.** Referencing deployments
  (`['iis/web', 'exchange/mail', ...]`) renders a
  per-certificate deployment set file, reserves win-acme's
  single `script` installation slot for the engine
  (`-Mode DeploySet -SetPath ... -Thumbprint
  {CertThumbprint}`), and hashes deployment manifests and
  their secret files into the certificate's applied hash.
  Scheduled renewals therefore redeploy with the exact new
  thumbprint; the legacy `$script` installation is
  compile-refused in combination (use
  `win_acme::deployment::script`). `$pre_renewal_script`
  runs before `wacs.exe` on the Puppet creation path only.
* **Engine target actions are service-faithful, not
  uniform:** IIS via ServerManager (explicit config path,
  fresh instance for writes, app-pool identity ACL +
  optional recycle-on-change, SNI flag; CCA deliberately
  unsupported because http.sys then selects by store file
  name, not thumbprint); Exchange via
  `Enable-ExchangeCertificate -Force` after a
  `Get-ExchangeCertificate` service check (additive
  services, local `My` store ensured); RDS via
  `Set-RDCertificate -Force` after `Get-RDCertificate`
  checks per role; LDAPS as store installation plus
  EKU/SAN verification refusing unsuitable certificates
  (SYSTEM key read always granted, restart opt-in);
  `script` kind runs the node-local script after generic
  steps with `{CredentialDir}` file-based credentials.
  Missing service cmdlets/modules fail loudly with an
  actionable message instead of skipping silently.
* **Exports and key material.** Store copies use
  `X509Store.Add` (with private key). PFX via CryptoAPI
  export. PEM keys are PKCS#8: managed `ExportParameters`
  (RSA -> PKCS#1 wrapped, ECDSA -> SEC1 wrapped, hand-built
  DER) with a PowerShell 7 subprocess fallback for keys
  .NET Framework cannot map; encrypted PEM is PBES2
  (PBKDF2-HMAC-SHA256, AES-256-CBC, 100k iterations).
  Chain files mirror win-acme's `pemfiles` naming.
  Private-key ACLs are set/verified with icacls on the
  resolved key file (managed CspKeyContainerInfo/UniqueName
  or NCrypt `Unique Name` / `PP_CONTAINER` via P/Invoke).
* **Secrets** follow ADR 0013 strictly: export passwords
  and script credentials are `Sensitive`-only, on-node only
  as redacted files under `.puppet\secrets\deployments\`,
  hashed (never compared in plain) for change detection,
  redacted from hook output, never in manifests, arguments,
  logs or reports. Hooks/scripts read their own credentials
  from node-local files; example hooks are deployed under
  `.puppet\deployments\examples\` for adaptation.

## Consequences

* Any declared deployment stays correct across unattended
  renewals without Puppet runs, and Puppet runs re-deploy
  only on drift or certificate change (thumbprint in the
  applied hash). Steady state issues and deploys nothing.
* Kinds are independently optional: declaring an Exchange
  deployment on a non-Exchange node fails loudly at apply
  time (by design - silent skips would hide misconfig),
  and removing it is a one-line catalog change that leaves
  Exchange assignments untouched.
* Verification (Windows Server 2025 test node, PS 5.1):
  rspec-puppet (487+ examples), PowerShell logic tests
  covering generic apply/no-op/drift/renewal, EC DER
  builder + pwsh import, PFX load-back, PBES2 import under
  pwsh 7 and OpenSSL, key ACL grant/restore, IIS binding
  create + in-place thumbprint update with persistence
  readback (in healthy WAS windows; this node's WAS SNI
  activation degraded intermittently under extensive
  probing - engine commits surface that as retryable
  failures and Test-mode drift, never as silent success),
  Exchange/RDS fail-loud without cmdlets, LDAPS EKU/SAN
  gating both ways, custom script execution with credential
  files, DeploySet renewal entry point, and certificate
  helper wiring/pre-renewal hook. EC PEM *store-key*
  export is unavailable on this node (both .NET Framework
  and pwsh 7 cannot access Framework-created EC user keys
  there - `ECDsa.Create` itself returns null); the engine
  fails loudly in that case, the DER builder is verified
  in-process, and EC PFX export works via CryptoAPI.
* The `keyvault` store plugin and central-certificate-store
  bindings remain out of scope for the same reasons as in
  ADR 0012 (cloud credentials in renewal arguments / SNI
  file-name selection instead of thumbprints).
