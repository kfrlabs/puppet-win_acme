# @summary Custom-script certificate deployment (third-party apps)
#
# @description
#   The escape hatch for third-party Windows applications
#   that consume certificates neither via the Windows store
#   nor via a supported service API: after the generic
#   deployment steps (store copies, exports, key ACLs), the
#   engine runs a node-local custom script (PowerShell
#   `.ps1`, `.exe`, `.cmd`, ...) with substituted placeholders
#   - only when the certificate or configuration changed,
#   and (when referenced from a certificate via
#   `deployments => ['script/<title>']`) after every
#   scheduled renewal as well.
#
#   Credentials `$credentials` (name => Sensitive) are
#   written only as redacted files under
#   `<install_dir>\.puppet\secrets\deployments\script\<title>\`
#   and handed to the script by directory path via the
#   `{CredentialDir}` placeholder; the script reads its own
#   files. Secret values never appear in arguments,
#   manifests, logs or reports (the engine redacts known
#   credential values from script output). See
#   `files/deploy-script.example.ps1` for the full contract
#   and docs/deployment.md.
#
# @example Import a PFX into a third-party application
#   win_acme::certificate { 'app.example.com':
#     source      => 'manual',
#     hosts       => ['app.example.com'],
#     deployments => ['script/app'],
#   }
#
#   win_acme::deployment::script { 'app':
#     certificate_friendly_name => 'app.example.com',
#     script                    => 'C:\\apps\\app\\import-cert.ps1',
#     script_arguments          => '-Thumbprint {Thumbprint} -Pfx {PfxPath} -CredentialDir {CredentialDir}',
#     pfx_path                  => 'C:\\apps\\app\\certs',
#     pfx_password              => Sensitive('change-me'),
#     credentials               => {
#       'api-token' => Sensitive('eyaml:...'),
#     },
#   }
#
# @param ensure
#   Whether the deployment exists (`present`, the default) or
#   its Puppet state (manifest, marker, secret/credential
#   files) is removed (`absent`). The target application is
#   left untouched on removal.
# @param certificate_friendly_name
#   Win-acme friendly name of the certificate to deploy.
# @param certificate_common_name
#   Common name (CN) selector alternative.
# @param certificate_thumbprint
#   Explicit certificate thumbprint (40 hex characters).
# @param script
#   Node-local deployment script to run after the generic
#   steps (PowerShell `.ps1` run via powershell.exe, anything
#   else executed directly). Managed outside Puppet (path
#   only) unless deployed by another part of the catalog.
# @param script_arguments
#   Argument template for $script, split on whitespace
#   (quotes honoured) after placeholder substitution:
#   `{Thumbprint}`, `{FriendlyName}`, `{CommonName}`,
#   `{StorePath}`, `{DeploymentTitle}`, `{DeploymentKind}`,
#   `{ManifestPath}`, `{PfxPath}`, `{PemPath}`,
#   `{CredentialDir}`. Never put secrets in this string.
# @param credentials
#   Named credentials for the script, name => Sensitive
#   value. Names must be usable file names (`[a-z0-9-]`).
#   Values are never accepted as plain strings.
# @param stores
#   Stores to copy the certificate into before the script
#   runs.
# @param key_acl_read
#   Principals granted read access to the private key.
# @param key_acl_fullcontrol
#   Principals granted full control of the private key.
# @param pfx_path
#   Directory for a `.pfx` export (handed to the script via
#   `{PfxPath}`). Required with $pfx_filename/$pfx_password.
# @param pfx_filename
#   File name prefix for the `.pfx` export.
# @param pfx_password
#   Password for the `.pfx` export. Sensitive only.
# @param pem_path
#   Directory for `.pem` exports (`{PemPath}` directory).
#   Required with $pem_filename/$pem_password.
# @param pem_filename
#   File name prefix for the `.pem` exports.
# @param pem_password
#   Password encrypting the PEM private key. Sensitive only.
# @param pre_hook
#   Node-local script run before any change.
# @param pre_hook_arguments
#   Argument template for $pre_hook.
# @param post_hook
#   Node-local script run after the script target succeeded.
# @param post_hook_arguments
#   Argument template for $post_hook.
# @param exec_timeout
#   Timeout in seconds for the deployment engine exec.
#
define win_acme::deployment::script (
  String[1] $script,
  Enum['present', 'absent'] $ensure = 'present',
  Optional[String[1]] $certificate_friendly_name = undef,
  Optional[String[1]] $certificate_common_name = undef,
  Optional[String[1]] $certificate_thumbprint = undef,
  String[1] $script_arguments = '{Thumbprint} {FriendlyName} {CommonName}',
  Hash[String[1], Sensitive[String[1]]] $credentials = {},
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
    kind                      => 'script',
    certificate_friendly_name => $certificate_friendly_name,
    certificate_common_name   => $certificate_common_name,
    certificate_thumbprint    => $certificate_thumbprint,
    script                    => $script,
    script_arguments          => $script_arguments,
    credentials               => $credentials,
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
