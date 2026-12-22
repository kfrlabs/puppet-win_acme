# @summary LDAPS (AD DS) certificate deployment
#
# @description
#   Deploys a certificate for Active Directory Domain
#   Services LDAPS. AD DS has no assignment cmdlet or
#   binding: LSASS/Schannel automatically presents, for
#   LDAPS, a certificate found in `LocalMachine\My` whose
#   private key is accessible, that carries the Server
#   Authentication EKU (OID 1.3.6.1.5.5.7.3.1) and whose
#   subject/SAN names the domain controller. This deployment
#   therefore: ensures the certificate (with private key) in
#   `LocalMachine\My`, grants SYSTEM read on the key (added
#   automatically), and verifies the EKU and the SAN DNS name
#   - refusing loudly when the certificate cannot serve
#   LDAPS instead of installing it pointlessly. Referenced
#   from a certificate with
#   `deployments => ['ldaps/<title>']`, scheduled renewals
#   install each new certificate the same way; AD DS
#   normally picks it up with no restart (event permitting),
#   so $restart_ad_ds defaults to false.
#
# @example LDAPS certificate for a domain controller
#   win_acme::certificate { 'dc01.example.com':
#     source      => 'manual',
#     hosts       => ['dc01.example.com'],
#     deployments => ['ldaps/dc01'],
#   }
#
#   win_acme::deployment::ldaps { 'dc01':
#     certificate_friendly_name => 'dc01.example.com',
#     dns_name                  => 'dc01.example.com',
#   }
#
# @param ensure
#   Whether the deployment exists (`present`, the default) or
#   its Puppet state is removed (`absent`). The installed
#   certificate is left in the store on removal.
# @param certificate_friendly_name
#   Win-acme friendly name of the certificate to install.
# @param certificate_common_name
#   Common name (CN) selector alternative.
# @param certificate_thumbprint
#   Explicit certificate thumbprint (40 hex characters).
# @param dns_name
#   DNS name AD DS clients will use to reach this domain
#   controller (typically its FQDN). The certificate must
#   carry it as a SAN dNSName (and the CN should match it as
#   well for older clients).
# @param restart_ad_ds
#   Restart the Active Directory Domain Services (NTDS)
#   service after installing a changed certificate (default
#   false - normally unnecessary; LSASS re-reads the store
#   certificate on new connections).
# @param stores
#   Additional stores to copy the certificate into. Remember
#   the engine always ensures `LocalMachine\My` (the only
#   store AD DS reads for LDAPS).
# @param key_acl_read
#   Extra principals granted read access to the private key
#   (SYSTEM is always added by the engine for LDAPS).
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
define win_acme::deployment::ldaps (
  String[1] $dns_name,
  Enum['present', 'absent'] $ensure = 'present',
  Optional[String[1]] $certificate_friendly_name = undef,
  Optional[String[1]] $certificate_common_name = undef,
  Optional[String[1]] $certificate_thumbprint = undef,
  Boolean $restart_ad_ds = false,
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
  if $dns_name !~ /\A[A-Za-z0-9._-]+\z/ {
    fail("win_acme::deployment::ldaps[${title}]: \$dns_name '${dns_name}' is not a usable DNS name (letters, digits, dot, hyphen, underscore).")
  }

  win_acme::deployment::instance { $title:
    ensure                    => $ensure,
    kind                      => 'ldaps',
    target                    => {
      'dns_name'      => $dns_name,
      'restart_ad_ds' => $restart_ad_ds,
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
