# @summary Remote Desktop Services certificate deployment
#
# @description
#   Assigns a certificate to RDS roles with
#   `Set-RDCertificate -Role <role> -Thumbprint <t> -Force`
#   (RDMgmt module) and verifies with `Get-RDCertificate`.
#   RDS roles each consume exactly one certificate by
#   thumbprint (stored in the deployment's configuration),
#   independent of IIS bindings or file exports; there is no
#   shared "binding" to update. The engine ensures the
#   certificate (with private key) in `LocalMachine\My`,
#   checks every configured role's current thumbprint, and
#   only calls Set-RDCertificate for the deployment when at
#   least one role differs. Referenced from a certificate
#   with `deployments => ['rds/<title>']`, scheduled renewals
#   reassign the roles to the new certificate automatically.
#
#   Scope note: the RDMgmt roles are RDGateway, RDWebAccess,
#   RDRedirector (RD Web Access sign-in page redirect) and
#   RDPublishing (per-collection publishing certificates are
#   set per collection elsewhere). The per-host RDP listener
#   certificate of a Session Host (rdp-tcp, self-signed by
#   default) has no Set-RDCertificate role and is deliberately
#   out of scope - it is not how RDS farm certificates are
#   consumed. Requires the RDMgmt cmdlets in the agent
#   session; the engine fails loudly when they are missing.
#
# @example Assign the gateway and web access roles
#   win_acme::certificate { 'rds.example.com':
#     source      => 'manual',
#     hosts       => ['rds.example.com'],
#     deployments => ['rds/farm'],
#   }
#
#   win_acme::deployment::rds { 'farm':
#     certificate_friendly_name => 'rds.example.com',
#     roles                     => ['RDGateway', 'RDWebAccess'],
#   }
#
# @param ensure
#   Whether the deployment exists (`present`, the default) or
#   its Puppet state is removed (`absent`). Role assignments
#   are left untouched on removal.
# @param certificate_friendly_name
#   Win-acme friendly name of the certificate to assign.
# @param certificate_common_name
#   Common name (CN) selector alternative.
# @param certificate_thumbprint
#   Explicit certificate thumbprint (40 hex characters).
# @param roles
#   RDS roles to assign the certificate to:
#   `RDGateway`, `RDWebAccess`, `RDRedirector`,
#   `RDPublishing`.
# @param connection_broker
#   RD Connection Broker server FQDN (`-ConnectionBroker`)
#   when the cmdlets run against a remote broker. `undef`
#   (the default) uses the local computer.
# @param stores
#   Additional stores to copy the certificate into. Remember
#   the engine always ensures `LocalMachine\My`.
# @param key_acl_read
#   Extra principals granted read access to the private key.
# @param key_acl_fullcontrol
#   Principals granted full control of the private key.
# @param pfx_path
#   Directory for an additional `.pfx` export. Required with
#   $pfx_filename/$pfx_password.
# @param pfx_filename
#   File name prefix for the `.pfx` export.
# @param pfx_password
#   Password for the `.pfx` export. Sensitive only.
# @param pem_path
#   Directory for additional `.pem` exports. Required with
#   $pem_filename/$pem_password.
# @param pem_filename
#   File name prefix for the `.pem` exports.
# @param pem_password
#   Password encrypting the PEM private key. Sensitive only.
# @param pre_hook
#   Node-local script run before any change (see generic
#   deployment docs).
# @param pre_hook_arguments
#   Argument template for $pre_hook.
# @param post_hook
#   Node-local script run after a successful deployment.
# @param post_hook_arguments
#   Argument template for $post_hook.
# @param exec_timeout
#   Timeout in seconds for the deployment engine exec.
#
define win_acme::deployment::rds (
  Array[Win_acme::RdsRole, 1] $roles,
  Enum['present', 'absent'] $ensure = 'present',
  Optional[String[1]] $certificate_friendly_name = undef,
  Optional[String[1]] $certificate_common_name = undef,
  Optional[String[1]] $certificate_thumbprint = undef,
  Optional[String[1]] $connection_broker = undef,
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
    kind                      => 'rds',
    target                    => {
      'roles'             => $roles,
      'connection_broker' => $connection_broker,
    },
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
