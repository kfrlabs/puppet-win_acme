# @summary Azure DNS provider account for win-acme
#
# @description
#   Registers one Azure DNS provider account for DNS-01
#   validation through win-acme's native Azure plugin, and
#   deploys that plugin (a separate download in win-acme's
#   pluggable model, checksum-verified from
#   `win_acme::plugin_releases`).
#
#   Verified against win-acme 2.4.1 (see
#   docs/adr/0013-dns-providers.md): the plugin authenticates
#   either with a service principal (`--azuretenantid`,
#   `--azureclientid`, `--azuresecret`; the secret accepts a
#   `vault://json/<key>` reference) or with a managed identity
#   (`--azureusemsi`, no secret at all - preferred on Azure VMs).
#   It lists DNS zones in the subscription and picks the best
#   match (or `$hosted_zone` when set); the legacy
#   `--azureresourcegroupname` argument is obsolete in 2.4.x and
#   deliberately not exposed. TXT records are staged in memory,
#   committed together (TTL 60) and removed again after
#   validation, restoring any pre-existing record values.
#
#   Credential handling is identical to the Cloudflare provider:
#   `$client_secret` is `Sensitive`, reaches the node only as
#   redacted file content, is materialized by the certificate
#   helper into win-acme's DPAPI-encrypted vault, and wacs.exe
#   receives only the vault reference - never a command-line
#   secret, and nothing secret-shaped in manifests or reports.
#   With `auth_mode => 'managed_identity'` there is no secret
#   parameter at all.
#
#   Referenced from a certificate with
#   `dns_provider => 'azure/<title>'`, `validation => 'azure'`,
#   `validation_mode => 'dns-01'` (wildcards supported via
#   `hosts`). Propagation waiting is win-acme's global
#   pre-validation (see the `win_acme` class `$dns_prevalidate*`
#   parameters).
#
# @example Azure DNS-01 with a service principal
#   win_acme::plugin::azure { 'prod':
#     subscription_id => '11111111-2222-3333-4444-555555555555',
#     tenant_id       => 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
#     client_id       => '99999999-8888-7777-6666-555555555555',
#     client_secret   => Sensitive('eyaml:...'), # from ENC/Hiera
#     hosted_zone     => 'example.com',
#   }
#
# @example Azure DNS-01 with managed identity (no secret)
#   win_acme::plugin::azure { 'prod':
#     auth_mode       => 'managed_identity',
#     subscription_id => '11111111-2222-3333-4444-555555555555',
#   }
#
# @param ensure
#   Whether this provider account exists (`present`, the
#   default) or is removed (`absent`: credential files and the
#   provider manifest are deleted; plugin DLLs, renewals and
#   certificates are left untouched).
# @param auth_mode
#   Authentication mechanism: `service_principal` (tenant/client
#   ids plus a Sensitive client secret) or `managed_identity`
#   (the node's managed identity; tenant/client/secret are then
#   rejected).
# @param subscription_id
#   Azure subscription GUID hosting the DNS zones. Always
#   required (win-acme needs it to list zones).
# @param tenant_id
#   Entra directory (tenant) GUID. Required for
#   `service_principal`, rejected for `managed_identity`.
# @param client_id
#   Service principal application (client) GUID. Required for
#   `service_principal`, rejected for `managed_identity`.
# @param client_secret
#   Service principal client secret. Sensitive; required for
#   `service_principal`, rejected for `managed_identity`.
#   Least privilege: assign only the `DNS Zone Contributor` role
#   scoped to the hosted zone(s) - since win-acme 2.4 the plugin
#   no longer needs any resource-group permission (see
#   docs/dns-providers.md).
# @param hosted_zone
#   DNS zone name to use (`--azurehostedzone`). When `undef`
#   win-acme picks the best-matching zone in the subscription.
# @param azure_environment
#   Azure environment: `AzureCloud` (default), `AzureChinaCloud`,
#   `AzureGermanCloud`, `AzureUSGovernment`, or a custom
#   Resource Manager `https://` URI (Azure Stack).
# @param plugin_download_url
#   Optional override for the Azure plugin ZIP URL (for win-acme
#   versions not in `win_acme::plugin_releases`). Requires
#   $plugin_checksum.
# @param plugin_checksum
#   Optional SHA-256 checksum of the plugin ZIP. Required with
#   $plugin_download_url; normalized to lowercase.
#
define win_acme::plugin::azure (
  Enum['present', 'absent'] $ensure = 'present',
  Enum['service_principal', 'managed_identity'] $auth_mode = 'service_principal',
  Optional[String[1]] $subscription_id = undef,
  Optional[String[1]] $tenant_id = undef,
  Optional[String[1]] $client_id = undef,
  Optional[Sensitive[String[1]]] $client_secret = undef,
  Optional[Win_acme::Hostname] $hosted_zone = undef,
  Win_acme::AzureEnvironment $azure_environment = 'AzureCloud',
  Optional[Win_acme::DownloadUrl] $plugin_download_url = undef,
  Optional[Win_acme::Checksum] $plugin_checksum = undef,
) {
  if $facts['os']['family'] != 'Windows' {
    fail("win_acme::plugin::azure only supports Windows (got os.family=${facts['os']['family']})")
  }

  if $title =~ /[\r\n"\\$`\/]/ or $title != strip($title) {
    fail("win_acme::plugin::azure: title '${title}' is not a usable provider instance name (no leading/trailing whitespace, quotes, dollar, backtick, slash or line breaks).")
  }

  $sanitized_title = regsubst(downcase($title), '[^a-z0-9._-]', '_', 'G')
  if $sanitized_title in ['', '.', '..'] {
    fail("win_acme::plugin::azure: title '${title}' does not produce a usable directory name.")
  }

  if !$subscription_id {
    fail("win_acme::plugin::azure[${title}]: \$subscription_id is required (the Azure subscription hosting the DNS zones).")
  }
  if $subscription_id !~ /\A[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\z/ {
    fail("win_acme::plugin::azure[${title}]: \$subscription_id '${subscription_id}' is not an Azure subscription GUID.")
  }

  if $auth_mode == 'service_principal' {
    if !$tenant_id {
      fail("win_acme::plugin::azure[${title}]: \$tenant_id is required with auth_mode => 'service_principal'.")
    }
    if !$client_id {
      fail("win_acme::plugin::azure[${title}]: \$client_id is required with auth_mode => 'service_principal'.")
    }
    if $ensure == 'present' and !$client_secret {
      fail("win_acme::plugin::azure[${title}]: \$client_secret is required with auth_mode => 'service_principal'. Provide it as Sensitive(...) from Hiera-eyaml, a Vault lookup or an ENC - never as a literal.")
    }
  } else {
    if $tenant_id or $client_id or $client_secret {
      fail("win_acme::plugin::azure[${title}]: \$tenant_id/\$client_id/\$client_secret are only used with auth_mode => 'service_principal'; managed identity needs no credential parameters (the identity is node-bound, so use one instance per node/identity).")
    }
  }

  contain win_acme::plugins # lint:ignore:relative_classname_inclusion

  $provider_dir = "${win_acme::plugins::plugins_dir}\\azure"
  $secret_base_dir = "${win_acme::plugins::plugin_secret_dir}\\azure"
  $secret_dir = "${secret_base_dir}\\${sanitized_title}"
  $manifest_path = "${provider_dir}\\${sanitized_title}.json"
  $secret_file = "${secret_dir}\\client-secret.txt"
  $vault_key = "win_acme-azure-${sanitized_title}-client-secret"

  $archive_path = "${win_acme::plugins::plugin_cache_dir}\\azure.zip"

  if $ensure == 'present' {
    win_acme::plugin::package { 'azure':
      plugin_download_url => $plugin_download_url,
      plugin_checksum     => $plugin_checksum,
    }
  }

  file { $secret_dir:
    ensure  => if $ensure == 'present' { 'directory' } else { 'absent' },
    require => File[$secret_base_dir],
  }

  # Only the client secret is Sensitive. Managed-identity
  # instances write no secret file at all.
  file { $secret_file:
    ensure  => if $client_secret and $ensure == 'present' { 'file' } else { 'absent' },
    content => $client_secret,
    require => File[$secret_dir],
  }

  $provider_arguments = {
    'azuresubscriptionid' => $subscription_id,
    'azureenvironment'    => $azure_environment,
  } + ($hosted_zone ? {
    undef   => {},
    default => { 'azurehostedzone' => $hosted_zone },
  }) + ($auth_mode ? {
    'managed_identity' => { 'azureusemsi' => true },
    default            => {
      'azuretenantid' => $tenant_id,
      'azureclientid' => $client_id,
      'azuresecret'   => "vault://json/${vault_key}",
    },
  })
  $vault_secrets = $auth_mode ? {
    'managed_identity' => [],
    default            => [
      { 'key' => $vault_key, 'file' => $secret_file },
    ],
  }

  $manifest = {
    'provider'                  => 'azure',
    'title'                     => $title,
    'validation'                => 'azure',
    'wacs_arguments'            => $provider_arguments,
    'vault_secrets'             => $vault_secrets,
    'credential_files'          => {},
    'credential_dir'            => undef,
    'propagation_delay_seconds' => 0,
  }

  file { $manifest_path:
    ensure  => if $ensure == 'present' { 'file' } else { 'absent' },
    content => stdlib::to_json($manifest),
    require => if $ensure == 'present' {
      [File[$secret_file], Archive[$archive_path]]
    } else {
      File[$secret_file]
    },
  }
}
