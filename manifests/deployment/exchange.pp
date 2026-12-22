# @summary Exchange Server certificate deployment
#
# @description
#   Assigns a certificate to Exchange services with
#   `Enable-ExchangeCertificate -Thumbprint <t> -Services
#   <list> -Force -Confirm:$false` (Exchange Management
#   Shell cmdlets). Exchange does not consume certificates
#   from a binding like IIS: assignment is metadata stored
#   against the certificate in Active Directory, keyed by
#   thumbprint, and each service (IIS, SMTP, POP3, IMAP4, UM)
#   independently keeps using its previously assigned
#   certificate until reassigned. The engine therefore:
#   ensures the certificate (with private key) in
#   `LocalMachine\My`, checks current service assignments
#   with `Get-ExchangeCertificate`, and only calls
#   Enable-ExchangeCertificate when a desired service is not
#   yet enabled for this thumbprint (services are additive in
#   Exchange and cannot be un-assigned). Referenced from a
#   certificate with `deployments => ['exchange/<title>']`,
#   scheduled renewals reassign services to the new
#   certificate automatically.
#
#   Requires the Exchange cmdlets in the agent session
#   (Exchange Server with EMS snap-in available to the
#   SYSTEM/agent context); the engine fails loudly when they
#   are missing instead of silently skipping. Federation is
#   deliberately not a `$services` value: it is managed
#   through federation trusts, not Enable-ExchangeCertificate.
#
# @example Enable a renewed certificate for IIS and SMTP
#   win_acme::certificate { 'mail.example.com':
#     source      => 'manual',
#     hosts       => ['mail.example.com'],
#     deployments => ['exchange/mail'],
#   }
#
#   win_acme::deployment::exchange { 'mail':
#     certificate_friendly_name => 'mail.example.com',
#     services                  => ['IIS', 'SMTP'],
#   }
#
# @param ensure
#   Whether the deployment exists (`present`, the default) or
#   its Puppet state is removed (`absent`). Exchange service
#   assignments are left untouched on removal.
# @param certificate_friendly_name
#   Win-acme friendly name of the certificate to assign.
# @param certificate_common_name
#   Common name (CN) selector alternative.
# @param certificate_thumbprint
#   Explicit certificate thumbprint (40 hex characters).
# @param services
#   Exchange services to enable the certificate for
#   (additive): `IIS`, `SMTP`, `POP`, `IMAP`, `UM`,
#   `UMCallRouter`. Default `['IIS', 'SMTP']`.
# @param server_name
#   Exchange server to target (`-Server`). `undef` (the
#   default) uses the local server the cmdlets run on.
# @param restart_services
#   Restart the MSExchangeTransport service after a change
#   (default false). Enable-ExchangeCertificate for IIS
#   already recycles what it must; enable this when SMTP
#   must pick the certificate up immediately.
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
define win_acme::deployment::exchange (
  Enum['present', 'absent'] $ensure = 'present',
  Optional[String[1]] $certificate_friendly_name = undef,
  Optional[String[1]] $certificate_common_name = undef,
  Optional[String[1]] $certificate_thumbprint = undef,
  Array[Win_acme::ExchangeService, 1] $services = ['IIS', 'SMTP'],
  Optional[String[1]] $server_name = undef,
  Boolean $restart_services = false,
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
    kind                      => 'exchange',
    target                    => {
      'services'         => $services,
      'server_name'      => $server_name,
      'restart_services' => $restart_services,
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
