# Quality, security review, compatibility matrix and test report

Goal 7 deliverable for the 0.6.0 release line. This document
records the security review findings, what was fixed, the
supported compatibility matrix, and the evidence from unit,
logic and live Windows tests. See also ADR 0016 (secrets ACL
lockdown and compile-time guards) and the per-feature ADRs
0012–0015.

## Security review

### Findings

| ID | Severity | Finding | Status |
| --- | --- | --- | --- |
| F1 | **Critical** | All plaintext credentials (DNS tokens, TSIG secrets, PFX/PEM passwords, script credentials) and the DPAPI vault under `<install_dir>\.puppet\secrets\` inherited the `%programfiles%` ACL (`BUILTIN\Users` read). Verified live: a freshly written token file showed `BUILTIN\Users:(I)(RX)`. | **Fixed** (ADR 0016): `win_acme::certificates` locks the tree to SYSTEM + Administrators. Live-verified incl. standard-user denial (below). |
| F2 | High | `$install_dir` accepted user-writable locations (profile/`Temp`/`AppData`); the SYSTEM renewal task executes binaries/scripts from there → standard-user→SYSTEM escalation. | **Fixed**: compile-time failure. |
| F3 | Medium | `$proxy_url` userinfo credentials would be stored in plain-text `settings.json`, readable by standard users. | **Fixed**: compile-time failure. |
| F4 | Medium | PFX/PEM export passwords are passed to `wacs.exe` as process arguments during first issuance. | Accepted residual: on modern Windows another user's process command lines are not readable by standard users (administrator/SYSTEM only), and the helper redacts wacs output before it reaches Puppet reports. Subsequent renewals use win-acme's own DPAPI-encrypted store. |
| F5 | Low | RFC2136 TSIG `md5` algorithm remains selectable (legacy DNS servers; HMAC-MD5 is weak). | Accepted, documented: prefer `sha256` or stronger; the module documents the choice and validates the value strictly. |
| F6 | Low | Facter version fact embedded `WIN_ACME_INSTALL_DIR` unescaped in a PowerShell string; a quote could break out (agent-environment value, i.e. administrator-controlled). | **Fixed**: single quotes doubled; specs updated. |
| F7 | Low | `Facter::Util::Resolution.exec` deprecated (removed in a future Facter major); `to_json` deprecated in stdlib 10. | **Fixed**: `Facter::Core::Execution.execute` with legacy fallback; `stdlib::to_json`, stdlib `>= 9.0.0` required. |
| F8 | Info | Test fixtures tracked upstream default branches (non-reproducible CI/acceptance). | **Fixed**: pinned `archive` v9.0.0, `stdlib` v10.2.0, `scheduled_task` v5.1.0 in `.fixtures.yml`. |
| F9 | Info | `data/os/Windows.yaml` (comments only) triggered a Hiera "not a valid yaml hash" warning on every run. | **Fixed**: explicit `{}`. |
| F10 | Info | No `win_acme::revoke` operator path existed (revocation was interactive-only). | **Fixed**: Bolt task added; catalog behaviour unchanged (ADR 0012). |
| F11 | **High** (correctness) | Certificate resolution in all four shipped scripts required exact `FriendlyName` equality and a CN in the subject. Real wacs store copies are named `"<friendly name> @ <date>"` and Pebble/LE-style certs may be SAN-only (empty subject), so the idempotence guard never matched a real issued certificate: every Puppet run re-issued and accumulated duplicate renewals. Found by the Pebble live test (unit/logic tests used exact-named self-signed certs, so they could not catch it). | **Fixed**: suffix-aware friendly-name match (`StartsWith("<name> @ ")`) plus SAN fallback in `Get-CommonName` and the store-freshness filter, consistently in `win-acme-certificate.ps1`, `win-acme-deploy.ps1`, `win-acme-facts.ps1`, `win-acme-renew.ps1`. Live-verified (below): second apply exit 0. Also corrected the `win_acme::revoke` task wording to upstream semantics (revokes the most recent certificate; the renewal is kept). |

### F1 fix details (two live-caught bugs)

The first implementation of the ACL guard used
`$_.SecurityIdentifier.Value`, which is **null** on Windows
PowerShell 5.1 `Get-Acl` rules (the property is
`IdentityReference`; it must be translated to a SID). The guard
therefore never fired — caught by live testing, fixed to use
`IdentityReference.Translate(...SecurityIdentifier)`.

The first repair command granted only `(OI)(CI)F`, which is
inherit-only and therefore inert on files: after repair the
token file had an **empty DACL** and Puppet itself was locked
out — also caught live. The shipped command now grants both
`(OI)(CI)F` (directory inheritance for future children) and
plain `F` (effective rights on existing files/dirs), plus
`/remove:g` for the well-known principals so explicit ACEs are
stripped too, and `/inheritance:r` recursively.

Final live cycle on Windows Server 2025: grant `Users` read
explicitly → `puppet apply` fires the exec (exit 2) → ACL shows
only `NT AUTHORITY\SYSTEM` + `BUILTIN\Administrators` → token
readable by administrators → second apply exit 0 (idempotent).
A standard-user token (LogonUser impersonation as a throwaway
local user, removed afterwards) reading the token file:
**Access denied**.

### Verified-good controls (no change needed)

* Downloads: HTTPS-only (`Win_acme::DownloadUrl` rejects
  `http://`), SHA-256 verified before extraction
  (`checksum_verify`), custom URLs require an explicit
  checksum; unknown version/arch fails compilation.
* Secrets: credentials are `Sensitive`-only everywhere;
  manifests/desired-state JSONs reference vault entries
  (`vault://json/...`) or file paths only — verified live by
  grepping the deployed Cloudflare manifest (token absent,
  vault reference present); Puppet reports show `[redacted]`.
* Credential-shaped `validation_options` keys fail compilation;
  titles/selectors with quotes/`$`/backticks/line-breaks are
  rejected (file-name and command-line safety).
* Private keys: `private_key_exportable` defaults to `false`,
  RSA 3072 default; facts report only `has_private_key`
  (boolean), never key material; renewal wrapper redacts
  credential-shaped arguments and key blocks from logs.
* Renewal wrapper: single-instance lock, bounded retries,
  marker-last deployment semantics — a failing deployment
  leaves the previously deployed copy intact (verified live).
* Scheduled task runs the deployed wrapper from the
  administrator-only install directory; execution policy
  `RemoteSigned` is bounded by Puppet-managed, checksum-/TLS-
  delivered script files in that directory.

## Compatibility matrix

| Dimension | Supported | Evidence |
| --- | --- | --- |
| Puppet / OpenVox 8 | OpenVox 8.34.0 agent | Unit suite (Ruby 3.2) + live `puppet apply` on Server 2025 |
| Puppet / OpenVox 9 | OpenVox 9.5.0 agent | Unit suite (Ruby 3.3) + live `puppet apply` on Server 2025 |
| Windows Server 2016 | metadata + unit | facterdb facts in `on_supported_os` matrix |
| Windows Server 2019 | metadata + unit | facterdb facts in `on_supported_os` matrix |
| Windows Server 2022 | metadata + unit + CI | GitHub acceptance matrix (`windows-2022`) |
| Windows Server 2025 | metadata + unit + live + CI | Live test host `172.18.122.203`; GitHub acceptance matrix (`windows-2025`) |
| win-acme 2.4.1.2444 (x64/x86/arm64) | default | Live install/upgrade on Server 2025 |
| win-acme 2.2.9.1701 (x64/x86/arm64) | downgrade path | Live downgrade + re-upgrade, `settings.json` preserved |
| DNS plugins 2.4.1.2444 / 2.2.9.1701 | Cloudflare/Azure/RFC2136 native, OVH/script via shipped scripts | Live plugin ZIP deploy (checksum-verified); logic tests vs stubs |
| Dependencies | stdlib `>=9 <11`, archive `>=5 <10` (pinned v9.0.0), scheduled_task `>=5 <6` (pinned v5.1.0) | Upstream metadata requires `puppet/openvox >=8 <10`; fixtures pinned |

Notes: 2016/2019 have no GitHub-hosted runner image and no
dedicated host was available for this review, so they are
covered by the unit matrix only. Server 2025 was verified live
with **both** agent lines.

## Test report

### Unit tests (rspec-puppet)

* OpenVox 9 / Ruby 3.3: **555 examples, 0 failures**
* OpenVox 8 / Ruby 3.2: **555 examples, 0 failures**
* `rake validate lint check rubocop validate:strings`: pass
  (42 files, no RuboCop offenses). `check:git_ignore` requires
  a `.git` checkout (CI-only; not run in the container harness).

New coverage in this change: secrets-ACL exec presence on all
four OS fact sets, install-dir and proxy guards, fact
`Execution.execute` stubs.

### PowerShell logic tests (Windows, shipped support suite)

`spec/acceptance/support/run-tests.ps1` on Server 2025:
**failures=0** — script parsing, OVH create/delete against a
signature-verifying stub, DPAPI vault round-trip, argv-echo
stub proving flag/vault-reference separation, deployment
engine (store copies, PFX/PEM exports, key ACLs, hooks, drift
healing, EC PEM, IIS binding, Exchange/RDS fail-loud without
cmdlets, LDAPS EKU/SAN gating, script target, DeploySet),
renewal wrapper (lock/status/hooks), facts without secrets.

### Live integration (Windows Server 2025, OpenVox 9.5 then 8.34)

| Scenario | Result |
| --- | --- |
| Fresh install (`include win_acme`) | Converges (exit 2), wacs.exe/settings/marker/task present |
| Idempotence (2nd/3rd apply) | Exit 0, no changes |
| Downgrade 2.4.1.2444 → 2.2.9.1701 → upgrade back | Both directions converge; run 2 of each exit 0; `settings.json` byte-identical |
| Secrets ACL (F1) | Break→repair cycle above; standard-user read denied; admin read OK |
| DNS plugin deploy (Cloudflare, dummy token) | Plugin DLLs beside `wacs.exe`; token only in redacted file; manifest secret-free |
| Certificate absent (cancel path) | Exit 0 twice; state files removed |
| Generic deployment (self-signed cert → `LocalMachine\WebHosting`) | Copy created; second apply exit 0 |
| Deployment rollback (nonexistent cert) | Apply fails loudly; previous WebHosting copy intact |
| Renewal wrapper (no renewals) | Exit 0; `status.json` success; facts reflect it |
| Facts (`win_acme_installed/version/certificates`) | Correct values on OpenVox 9 and 8 (fixes need `pluginsync`/custom-dir when using `puppet apply`) |
| Bolt tasks | `task show` parses all tasks incl. new `revoke`; `list`/`status` scripts run; `revoke` with nonexistent renewal exits non-zero; no-params validation exits 1 |
| Ensure absent (class) | Covered by unit + acceptance specs; service-level removal verified in support suite cleanup paths |
| **ACME issuance (local Pebble CA, HTTP-01)** | Full cycle against a local Pebble ACME server (90-day profile, `https://localhost:14000/dir`): certificate issued into `LocalMachine\WebHosting` (SAN-only subject, wacs-suffixed friendly name), renewal created |
| **Idempotence after issuance (F11 proof)** | Before the F11 fix: 2nd apply re-issued and duplicated renewals. After the fix: 2nd and 3rd applies exit 0 (guard matches suffixed friendly name / SAN) |
| **Forced renewal (`win_acme::renew` task, `--force`)** | Succeeds (one Pebble bad-nonce retry needed — Pebble deliberately rejects 5% of nonces); thumbprint changes; subsequent Puppet apply still exit 0 |
| **Revocation (`win_acme::revoke` task)** | CA-side revocation confirmed in the Pebble log (`POST /revoke-cert`) and in the renewal history (`Revoked: true`); upstream wacs semantics keep the renewal itself (documented in the task) |

### Not verified live (environment limits, opt-in paths exist)

* **ACME issuance / renewal / revocation against a public CA**
  (Let's Encrypt production/staging) — the full protocol cycle
  is live-verified against a local Pebble ACME server (above),
  which found and fixed F11. A public-CA run still needs a
  publicly reachable hostname (HTTP-01) or real DNS-provider
  credentials (DNS-01); the opt-in acceptance contexts
  (`WIN_ACME_ACCEPTANCE_CERT` / `WIN_ACME_ACCEPTANCE_DNS`)
  exercise exactly these paths against Let's Encrypt staging
  when run on a suitable host.
* **DNS-01 validation against a real/loopback DNS server** —
  HTTP-01 is live-verified via Pebble; DNS-01 challenge
  propagation (incl. wildcard + pre-validation) remains
  stub/unit-verified only (OVH signature stub, vault wiring,
  plugin ZIPs live-deployed with dummy credentials).
* **DNS providers against real cloud/DNS APIs** — stub-verified
  (OVH signature stub, RFC2136/Azure/Cloudflare manifest and
  vault wiring unit-tested; plugin ZIPs live-deployed).
* **Exchange/RDS/IIS services** — deployment engine logic
  tests cover IIS binding creation and Exchange/RDS fail-loud
  behaviour; the lab host runs none of these services.
* **Windows Server 2016/2019/2022 live** — unit matrix for all
  four; CI acceptance for 2022/2025; live host was 2025 only.

### Reproduce

```shell
bundle install
bundle exec rake validate lint check rubocop
bundle exec rake spec            # OpenVox 8 and 9 via OPENVOX_GEM_VERSION
# Windows node: spec/acceptance/support/run-tests.ps1 (see header)
# CI: .github/workflows/ci.yml (validate + unit matrix),
#     .github/workflows/acceptance.yml (windows-2022/2025 smoke, weekly)
```
