# @summary Generic certificate deployment (stores, exports, ACLs, hooks)
#
# @description
#   The generic deployment framework: deploys a certificate that
#   already exists in a Windows store (typically issued by
#   `win_acme::certificate`) to additional stores, PFX/PEM
#   exports and private-key ACLs, and runs node-local
#   pre/post-deployment hooks - no service-specific action.
#   This is the building block the service integrations
#   (`win_acme::deployment::iis|exchange|rds|ldaps|script`)
#   compose with; use it directly for any workload that reads
#   its certificate from a store or from exported files.
#
#   How it applies: the defined type renders a secret-free
#   desired-state manifest and a guarded exec runs the
#   deployment engine (`win-acme-deploy.ps1`, see
#   docs/deployment.md). The guard passes only when the applied
#   marker matches (manifest + secret files + certificate
#   thumbprint/serial) and every target already reflects the
#   resolved certificate - so deployments run only when the
#   certificate or configuration changed, hooks included.
#   Referenced from a certificate with
#   `deployments => ['generic/<title>']`, the same engine is
#   also invoked by win-acme itself after every scheduled
#   renewal, with the exact new thumbprint.
#
#   Unlike win-acme's own store plugins, a generic deployment
#   can be applied to a certificate Puppet did not issue (any
#   store certificate with a private key), and it re-deploys
#   when a certificate is renewed outside Puppet: the next
#   Puppet run detects the thumbprint change and re-applies.
#
# @example Copy a certificate to WebHosting with PFX/PEM exports and hooks
#   win_acme::certificate { 'example.com':
#     source      => 'manual',
#     hosts       => ['example.com'],
#     deployments => ['generic/files'],
#   }
#
#   win_acme::deployment { 'files':
#     certificate_friendly_name => 'example.com',
#     stores                    => ['LocalMachine\\WebHosting'],
#     pfx_path                  => 'C:\\certificates\\pfx',
#     pfx_password              => Sensitive('change-me'),
#     pem_path                  => 'C:\\certificates\\pem',
#     key_acl_read              => ['NT AUTHORITY\\NETWORK SERVICE'],
#     pre_hook                  => 'C:\\win-acme\\hooks\\pre.ps1',
#     post_hook                 => 'C:\\win-acme\\hooks\\post.ps1',
#   }
#
# @param ensure
#   Whether the deployment exists (`present`, the default) or
#   its Puppet state (manifest, applied marker, secret files)
#   is removed (`absent`). Already-deployed certificates,
#   exports and ACLs are left untouched.
# @param certificate_friendly_name
#   Win-acme friendly name of the certificate to deploy.
#   Reference it the same way in `win_acme::certificate`
#   (`deployments => ['generic/<title>']`) to also trigger
#   this deployment from scheduled renewals.
# @param certificate_common_name
#   Common name (CN) selector alternative to
#   $certificate_friendly_name.
# @param certificate_thumbprint
#   Explicit certificate thumbprint (40 hex characters) to
#   deploy; takes precedence over friendly/common name.
# @param stores
#   Additional stores to copy the certificate (with private
#   key) into: `LocalMachine\My`, `LocalMachine\WebHosting`
#   and/or `CurrentUser\My`.
# @param key_acl_read
#   Principals granted read access to the private key in the
#   source store and every target store copy.
# @param key_acl_fullcontrol
#   Principals granted full control of the private key.
# @param pfx_path
#   Directory for the `.pfx` export. Required with
#   $pfx_filename/$pfx_password.
# @param pfx_filename
#   File name prefix for the `.pfx` export. Defaults to the
#   certificate common name.
# @param pfx_password
#   Password for the `.pfx` export. Sensitive only (from
#   Hiera-eyaml/Vault/ENC); written only as redacted file
#   content, never in the manifest or reports.
# @param pem_path
#   Directory for the `.pem` exports (`<name>-crt.pem`,
#   `<name>-key.pem`, `<name>-chain.pem`,
#   `<name>-chain-only.pem`). Required with
#   $pem_filename/$pem_password.
# @param pem_filename
#   File name prefix for the `.pem` exports. Defaults to the
#   certificate common name.
# @param pem_password
#   Password encrypting the PEM private key (PBES2). Sensitive,
#   handled like $pfx_password. Omit for an unencrypted PKCS#8
#   private key.
# @param pre_hook
#   Node-local script run before any target changes, only when
#   a deployment actually happens. See
#   `files/deploy-hook-pre.example.ps1` for the contract.
# @param pre_hook_arguments
#   Argument template for $pre_hook. Never put secrets in it;
#   hooks read their own credentials from node-local files.
# @param post_hook
#   Node-local script run after all targets were updated, only
#   when a deployment actually happens.
# @param post_hook_arguments
#   Argument template for $post_hook. Never put secrets in it.
# @param exec_timeout
#   Timeout in seconds for the deployment engine exec.
#
define win_acme::deployment (
  Enum['present', 'absent'] $ensure = 'present',
  Optional[String[1]] $certificate_friendly_name = undef,
  Optional[String[1]] $certificate_common_name = undef,
  Optional[String[1]] $certificate_thumbprint = undef,
  Array[Win_acme::DeploymentStore] $stores = [],
  Array[String[1]] $key_acl_read = [],
  Array[String[1]] $key_acl_fullcontrol = [],
  Optional[Stdlib::Windowspath] $pfx_path = undef,
  Optional[String[1]] $pfx_filename = undef,
  Optional[Sensitive[String[1]]] $pfx_password = undef,
  Optional[Stdlib::Windowspath] $pem_path = undef,
  Optional[String[1]] $pem_filename = undef,
  Optional[Sensitive[String[1]]] $pem_password = undef,
  Optional[String[1]] $pre_hook = undef,
  Optional[String[1]] $pre_hook_arguments = undef,
  Optional[String[1]] $post_hook = undef,
  Optional[String[1]] $post_hook_arguments = undef,
  Integer[1] $exec_timeout = 900,
) {
  win_acme::deployment::instance { $title:
    ensure                    => $ensure,
    kind                      => 'generic',
    certificate_friendly_name => $certificate_friendly_name,
    certificate_common_name   => $certificate_common_name,
    certificate_thumbprint    => $certificate_thumbprint,
    stores                    => $stores,
    key_acl_read              => $key_acl_read,
    key_acl_fullcontrol       => $key_acl_fullcontrol,
    pfx_path                  => $pfx_path,
    pfx_filename              => $pfx_filename,
    pfx_password              => $pfx_password,
    pem_path                  => $pem_path,
    pem_filename              => $pem_filename,
    pem_password              => $pem_password,
    pre_hook                  => $pre_hook,
    pre_hook_arguments        => $pre_hook_arguments,
    post_hook                 => $post_hook,
    post_hook_arguments       => $post_hook_arguments,
    exec_timeout              => $exec_timeout,
  }
}
