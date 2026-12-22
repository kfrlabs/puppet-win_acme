# @summary IIS HTTPS binding deployment
#
# @description
#   Deploys a certificate to one explicit IIS HTTPS binding:
#   ensures the certificate (with private key) is present in
#   `LocalMachine\WebHosting`, points the binding's
#   certificateHash/certificateStoreName/sslFlags at it via
#   Microsoft.Web.Administration (ServerManager opened on the
#   explicit applicationHost.config path, which also works
#   under SYSTEM/service contexts), optionally grants the
#   application pool identity read access to the private key,
#   and optionally recycles the pool after a change.
#
#   Use this when win-acme's own `iis` installation plugin is
#   not sufficient: bindings on sites win-acme did not source
#   the certificate from, non-default ports/IPs, SNI control,
#   or app-pool key ACLs. Certificates renewed by the daily
#   scheduled task re-trigger the binding update when the
#   certificate declares `deployments => ['iis/<title>']`
#   (win-acme invokes the deployment engine with the exact new
#   thumbprint after each renewal). Binding changes are
#   in-place (no remove/re-add): http.sys picks the new
#   certificate up without recycling the site.
#
#   Certificate format/mechanism note: IIS (http.sys) consumes
#   certificates from the machine store by thumbprint - no
#   file export is involved; the optional PFX/PEM exports and
#   hooks of the generic framework remain available.
#
# @example Bind example.com:443 on the Default Web Site with SNI
#   win_acme::certificate { 'example.com':
#     source      => 'manual',
#     hosts       => ['example.com', 'www.example.com'],
#     deployments => ['iis/web'],
#   }
#
#   win_acme::deployment::iis { 'web':
#     certificate_friendly_name => 'example.com',
#     site_name                 => 'Default Web Site',
#     host_header               => 'example.com',
#     app_pool_name             => 'DefaultAppPool',
#   }
#
# @param ensure
#   Whether the deployment exists (`present`, the default) or
#   its Puppet state is removed (`absent`). The IIS binding
#   itself is left untouched on removal.
# @param certificate_friendly_name
#   Win-acme friendly name of the certificate to bind.
# @param certificate_common_name
#   Common name (CN) selector alternative.
# @param certificate_thumbprint
#   Explicit certificate thumbprint (40 hex characters).
# @param site_name
#   IIS site name owning the binding. Mutually exclusive with
#   $site_id; exactly one of the two is required.
# @param site_id
#   IIS site identifier (numeric Id). Mutually exclusive with
#   $site_name.
# @param host_header
#   Host header (SNI host name) of the binding; empty (the
#   default) creates a catch-all binding for ip:port.
# @param port
#   HTTPS port of the binding. Default 443.
# @param ip_address
#   IP address part of the binding information (`*` = all,
#   the default - the usual choice with SNI).
# @param use_sni
#   Whether to set sslFlags bit 1 (SNI). Default true. The
#   Central Certificate Store flag (2) is deliberately not
#   offered: with a central store http.sys selects by SNI
#   store file name, not by thumbprint, so this deployment
#   cannot express it (use win-acme's `centralssl` store and
#   `iis` installation plugin instead).
# @param app_pool_name
#   Application pool whose identity additionally receives read
#   access to the private key (resolved from the pool's
#   processModel: virtual account SID for
#   ApplicationPoolIdentity, configured user for SpecificUser,
#   well-known service accounts otherwise).
# @param recycle_app_pool
#   `on_change` recycles the app pool after the binding or key
#   ACL actually changed; `never` (the default) leaves it
#   running - binding thumbprint changes alone do not require
#   a recycle.
# @param stores
#   Additional stores to copy the certificate into. Remember
#   the engine always ensures `LocalMachine\WebHosting`.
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
define win_acme::deployment::iis (
  Enum['present', 'absent'] $ensure = 'present',
  Optional[String[1]] $certificate_friendly_name = undef,
  Optional[String[1]] $certificate_common_name = undef,
  Optional[String[1]] $certificate_thumbprint = undef,
  Optional[String[1]] $site_name = undef,
  Optional[Integer[1]] $site_id = undef,
  # lint:ignore:params_empty_string_assignment
  String $host_header = '',
  # lint:endignore:params_empty_string_assignment
  Integer[1, 65535] $port = 443,
  String[1] $ip_address = '*',
  Boolean $use_sni = true,
  Optional[String[1]] $app_pool_name = undef,
  Enum['never', 'on_change'] $recycle_app_pool = 'never',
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
  if $site_name and $site_id {
    fail("win_acme::deployment::iis[${title}]: \$site_name and \$site_id are mutually exclusive; set exactly one.")
  }
  if !$site_name and !$site_id {
    fail("win_acme::deployment::iis[${title}]: set either \$site_name or \$site_id; without one the engine cannot tell which site owns the binding.")
  }
  if $host_header =~ /[\s:"\/\\]/ {
    fail("win_acme::deployment::iis[${title}]: \$host_header '${host_header}' is not a usable IIS host header (no whitespace, quotes, slashes or colons).")
  }
  if $ip_address !~ /\A(\*|\d{1,3}(\.\d{1,3}){3}|[0-9A-Fa-f:]+)\z/ {
    fail("win_acme::deployment::iis[${title}]: \$ip_address '${ip_address}' must be '*', an IPv4 address or an IPv6 address.")
  }
  if $recycle_app_pool == 'on_change' and !$app_pool_name {
    fail("win_acme::deployment::iis[${title}]: \$app_pool_name is required with recycle_app_pool => 'on_change' (there would be no pool to recycle).")
  }

  win_acme::deployment::instance { $title:
    ensure                    => $ensure,
    kind                      => 'iis',
    target                    => {
      'site_name'        => $site_name,
      'site_id'          => $site_id,
      'host_header'      => $host_header,
      'port'             => $port,
      'ip_address'       => $ip_address,
      'ssl_flags'        => if $use_sni { 1 } else { 0 },
      'app_pool_name'    => $app_pool_name,
      'recycle_app_pool' => $recycle_app_pool,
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
