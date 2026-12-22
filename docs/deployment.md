# Certificate deployment (`win_acme::deployment::*`)

Deployments deliver an issued certificate to the places
that consume it - additional certificate stores,
PFX/PEM files, private-key ACLs, and service-specific
targets (IIS bindings, Exchange services, RDS roles,
AD DS LDAPS, third-party applications) - **only when the
certificate or the desired configuration actually
changed**, from Puppet runs and from unattended scheduled
renewals alike. See [ADR 0014](adr/0014-certificate-deployment.md)
for the design rationale.

```mermaid
flowchart LR
    subgraph puppet [Puppet run]
        D[win_acme::deployment&lt;kind&gt;] -->|manifest + guard| E[win-acme-deploy.ps1]
        C[win_acme::certificate] -->|deployments ref| S[deployment set file]
    end
    subgraph renewal [wacs.exe --renew (scheduled task)]
        W[wacs.exe] -->|script installation<br/>{CertThumbprint}| E
    end
    S --> E
    E -->|resolve cert by thumbprint| ST[(certificate stores)]
    E -->|copy / export / ACL| ST
    E --> EX[(PFX / PEM files)]
    E --> IIS[IIS bindings]
    E --> EXC[Exchange services]
    E --> RDS[RDS roles]
    E --> LDAP[AD DS LDAPS]
    E --> HOOK[pre/post hooks + custom scripts]
```

## Why deployments are not (only) Puppet execs

Win-acme renewals run from the daily scheduled task without
Puppet. A deployment implemented as a Puppet-only exec
would deploy the first certificate correctly and then go
stale at the first unattended renewal. Deployments
therefore hook into win-acme itself: a certificate that
declares `$deployments` reserves win-acme's `script`
installation plugin for the deployment engine, invoked
with the exact new `{CertThumbprint}` after every
renewal. Puppet-side, the same engine runs guarded by its
`Test` mode, so a Puppet run redeploys only on drift.

## Declaring deployments

One defined type per kind; the title is the deployment
instance name. All kinds share the generic parameters
(certificate selector, `stores`, `key_acl_read` /
`key_acl_fullcontrol`, `pfx_*` / `pem_*` exports with
`Sensitive` passwords, `pre_hook` / `post_hook` with
argument templates, `exec_timeout`).

```puppet
include win_acme

win_acme::certificate { 'mail.example.com':
  source      => 'manual',
  hosts       => ['mail.example.com'],
  deployments => ['iis/web', 'exchange/mail'],
}

win_acme::deployment::iis { 'web':
  certificate_friendly_name => 'mail.example.com',
  site_name                 => 'Default Web Site',
  host_header               => 'mail.example.com',
  app_pool_name             => 'DefaultAppPool',
}

win_acme::deployment::exchange { 'mail':
  certificate_friendly_name => 'mail.example.com',
  services                  => ['IIS', 'SMTP'],
}
```

Certificate resolution (engine): explicit thumbprint
(manifest or win-acme's `{CertThumbprint}`) first, then
friendly name (newest `NotAfter` wins, key-bearing copies
preferred), then common name. Searched stores:
`LocalMachine\My`, `LocalMachine\WebHosting`,
`CurrentUser\My`, plus the deployment's target stores.
A private key is required for store copies, exports and
key ACLs.

`$deployments` on `win_acme::certificate` requires a
store plugin holding the key (`certificatestore` or
`userstore`) and is mutually exclusive with the legacy
`script` installation (win-acme runs one script; express
custom scripts as `win_acme::deployment::script`).

### Generic deployments (`win_acme::deployment`)

```puppet
win_acme::deployment { 'files':
  certificate_friendly_name => 'example.com',
  stores                    => ['LocalMachine\WebHosting'],
  key_acl_read              => ['NT AUTHORITY\NETWORK SERVICE'],
  pfx_path                  => 'C:\certificates\pfx',
  pfx_password              => Sensitive('...'),
  pem_path                  => 'C:\certificates\pem',
  pre_hook                  => 'C:\win-acme\hooks\pre.ps1',
  post_hook                 => 'C:\win-acme\hooks\post.ps1',
}
```

Works for any store certificate with a private key,
including certificates Puppet did not issue. Exports use
win-acme `pemfiles` naming (`<name>-crt.pem`,
`<name>-key.pem`, `<name>-chain.pem`,
`<name>-chain-only.pem`); the file-name prefix defaults
to the common name. `pem_password` encrypts the PEM key
(PBES2, PBKDF2-HMAC-SHA256 + AES-256-CBC); without it the
key is a plain PKCS#8 `PRIVATE KEY`.

## Service integrations

Services do not consume certificates the same way; each
kind implements its service's actual mechanism:

| Kind | Mechanism on the node | Watches / verifies | Fails loudly when |
| --- | --- | --- | --- |
| `iis` | ServerManager binding `certificateHash` + store + sslFlags (explicit `applicationHost.config` path, fresh instance for writes) | binding thumbprint + sslFlags | IIS absent, site not found |
| `exchange` | `Enable-ExchangeCertificate -Force` (additive service metadata in AD) | `Get-ExchangeCertificate` service list | Exchange cmdlets missing |
| `rds` | `Set-RDCertificate -Force` per role | `Get-RDCertificate` thumbprint per role | RDMgmt missing / no RDS deployment |
| `ldaps` | install into `LocalMachine\My` (+ SYSTEM key read); AD DS SCHANNEL picks it up automatically | ServerAuth EKU + SAN DNS name + store presence | cert lacks EKU/SAN |
| `script` | node-local script after generic steps | applied marker (script effects are opaque) | script missing / non-zero exit |
| `generic` | store copies / exports / ACLs / hooks only | thumbprint in target stores, export load-back, ACLs | cert/key not found |

Kind-implied stores: IIS always ensures
`LocalMachine\WebHosting`; Exchange/RDS/LDAPS always
ensure `LocalMachine\My` (the store those services read).

### IIS (`win_acme::deployment::iis`)

One explicit binding: `$site_name` XOR `$site_id` (exactly
one required), `$host_header` (empty = catch-all),
`$port` (443), `$ip_address` (`*`), `$use_sni` (sslFlags
bit 1; the Central Certificate Store flag is deliberately
unsupported - with a central store http.sys selects by SNI
file name, not thumbprint; use win-acme's `centralssl`
store + `iis` installation for that). `$app_pool_name`
grants the pool identity (virtual account SID by name,
specific user, or well-known service account - resolved
via ServerManager) read access to the private key.
`$recycle_app_pool => 'on_change'` recycles after an
actual binding/ACL change; binding thumbprint changes
alone do not require recycling.

Use this when win-acme's own `iis` installation is not
enough (other sites, fixed ports/IPs, SNI control, pool
ACLs). Both can coexist; the deployment is authoritative
for its binding and heals drift on every run.

### Exchange (`win_acme::deployment::exchange`)

`$services` (subset of `IIS`, `SMTP`, `POP`, `IMAP`, `UM`,
`UMCallRouter`; Federation is managed via federation
trusts, never here), `$server_name` (`-Server`, default
local), `$restart_services` (restart MSExchangeTransport
after a change). Enable-ExchangeCertificate assignments
are additive and cannot be removed - Test mode only
checks that every desired service is enabled for the
thumbprint. Requires the Exchange cmdlets in the agent
session; missing cmdlets fail the run loudly.

### RDS (`win_acme::deployment::rds`)

`$roles` (`RDGateway`, `RDWebAccess`, `RDRedirector`,
`RDPublishing`), `$connection_broker` optional. The
per-host RDP listener certificate (rdp-tcp) has no
`Set-RDCertificate` role and is out of scope. Requires
RDMgmt cmdlets; on a host without an RDS deployment the
cmdlets run but report that no deployment exists - the
engine surfaces that error.

### LDAPS (`win_acme::deployment::ldaps`)

`$dns_name` (the FQDN clients use for this DC),
`$restart_ad_ds` (default false - LSASS normally picks
the new certificate up on new connections). The engine
refuses certificates without the Server Authentication
EKU or without `$dns_name` in the SAN instead of
installing a certificate AD DS would ignore.

## Hooks

Pre/post hooks run **only when a deployment actually
changes something** (certificate or configuration
changed, or target drift detected) - never on steady
state, from Puppet and from renewals alike:

* `pre_hook`: after certificate resolution, before any
  target (store copy, export, ACL, binding, assignment)
  is changed. Use for draining/stopping/snapshotting.
* `post_hook`: after all targets updated successfully,
  before the applied marker is written (a failing
  post-hook fails the deployment; the next run retries).

`win_acme::certificate`'s `$pre_renewal_script` is a
separate, narrower hook: it runs before `wacs.exe` on
the Puppet creation path only (win-acme has no
pre-issuance hook for scheduled renewals; use a
deployment `pre_hook` for the pre-switch step that runs
on every path).

Argument templates are split on whitespace (quotes
honoured) after substituting `{Thumbprint}`,
`{FriendlyName}`, `{CommonName}`, `{StorePath}` (source
store `Cert:\...` path), `{DeploymentTitle}`,
`{DeploymentKind}`, `{ManifestPath}`, `{PfxPath}`,
`{PemPath}`, `{CredentialDir}` (script kind). Default
templates pass named parameters matching the deployed
examples. Never put secrets in argument strings - hooks
load their own credentials from node-local files.
Hook output is redacted for known export/credential
secret values before reaching logs/reports; hooks must
still never print secrets they load themselves. A
non-zero hook exit aborts/fails the deployment.

Example scripts are deployed to
`<install_dir>\.puppet\deployments\examples\`
(`example-pre-deploy.ps1`, `example-post-deploy.ps1`,
`example-custom-script.ps1`) as starting points - copy,
adapt, and reference your copy.

## Custom scripts (`win_acme::deployment::script`)

For third-party applications. `$script` + 
`$script_arguments` (default
`{Thumbprint} {FriendlyName} {CommonName}`; add
`-CredentialDir {CredentialDir}` for credentials).
`$credentials` (name => `Sensitive`) are written only as
redacted files below
`.puppet\secrets\deployments\script\<title>\<name>.txt`;
the script reads them itself. PowerShell `.ps1` scripts
run via powershell.exe; other executables run directly.

## Change detection

The applied marker next to each manifest hashes the
manifest bytes + every referenced secret file's content
+ the resolved certificate thumbprint/serial. `Test`
additionally verifies live target state (see service
table). Consequences:

* steady state: no exec change, no hooks, nothing issued;
* new certificate (renewal, within or outside Puppet):
  thumbprint differs -> redeploy exactly the affected
  deployments (and from renewals, automatically);
* configuration/password change: hash differs -> redeploy;
* manual drift (deleted export, removed ACL grant,
  repointed binding): target check fails -> redeploy
  heals exactly that target;
* `ensure => 'absent'`: removes manifest, marker and
  secret files only - bindings, assignments and exports
  in place are left untouched.

## Secrets and trust boundary

Export passwords and script credentials are `Sensitive`
only (Hiera-eyaml/Vault/ENC on the control side). Puppet
writes them as redacted file content under
`<install_dir>\.puppet\secrets\deployments\`; manifests
carry file paths only. The engine hashes secret contents
for change detection (never compares in plain), uses
export passwords only for the export itself, and redacts
known secret values from all output. The install
directory's administrator-only ACL remains the trust
boundary, as since ADR 0012.

## Bolt task

```shell
bolt task run win_acme::deploy manifestpath='C:\Program Files\win-acme\.puppet\deployments\iis\web.json' --nodes <node>
bolt task run win_acme::deploy mode=Test manifestpath=... --nodes <node>
bolt task run win_acme::deploy mode=DeploySet setpath=... thumbprint=... --nodes <node>
```

## Limitations

* PEM private-key export requires the key to be
  exportable through the managed object (.NET Framework)
  or via PowerShell 7 when present (fallback subprocess).
  Keys created by modern tools on Server 2025 can be
  inaccessible to .NET Framework ("Invalid provider type")
  and, for EC user-profile keys, to pwsh 7 as well; the
  engine then fails loudly for PEM exports of that
  certificate. PFX export (CryptoAPI) is unaffected.
  Marking win-acme-issued keys exportable
  (`win_acme` class `$private_key_exportable`) and using
  machine-key stores avoids most cases.
* `userstore` certificates are only visible to the user /
  SYSTEM profile running the engine (the scheduled-task
  and Puppet-agent contexts are SYSTEM).
* The IIS Central Certificate Store (sslFlags CCA) is not
  supported by `deployment::iis` (see above).
* Exchange `Federation` service assignment and per-
  collection RDS publishing certificates are managed
  outside this framework (federation trusts / RD RemoteApp
  collection settings respectively).
* WAS activation failures (transient 0x80070520 on
  `CommitChanges`) are retried a few times by the engine;
  persistent WAS/http.sys degradation surfaces as a failed
  run and as Test-mode drift on the next run - never as
  silent success.

## Verification

Unit: rspec-puppet specs for every deployment kind,
certificate integration (`$deployments` wiring, set file,
ordering, conflicts) and the new type aliases. Windows
logic tests (`spec/acceptance/support/run-tests.ps1` §5,
run manually on a Windows node - see that file's header):
generic store copy/PFX/PEM exports (PBES2 verified by
pwsh import and OpenSSL), key ACL grant + drift restore,
hook invocation counts on change vs no-op, renewal
redeployment, EC DER builder + PFX, IIS binding
create/update with persistence readback, Exchange/RDS
fail-loud without cmdlets, LDAPS EKU/SAN gating, custom
script with credential files, DeploySet entry point, and
certificate-helper wiring including the pre-renewal hook.
