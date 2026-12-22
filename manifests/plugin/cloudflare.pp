# @summary Cloudflare DNS-01 provider account for win-acme
#
# @description
#   Registers one Cloudflare provider account (one API token =
#   one client, independently revocable and rotatable per
#   instance) for DNS-01 validation through win-acme's native
#   Cloudflare plugin, and deploys that plugin (a separate
#   download in win-acme's pluggable model, checksum-verified
#   from `win_acme::plugin_releases`).
#
#   Verified against win-acme 2.4.1 (see
#   docs/adr/0013-dns-providers.md): the plugin takes a single
#   credential, `--cloudflareapitoken`, accepts a
#   `vault://json/<key>` reference there, creates the TXT record
#   with TTL 60 in the best-matching zone and deletes it again
#   after validation.
#
#   Credential handling: `$api_token` must be `Sensitive`
#   (typically from Hiera-eyaml or a Vault lookup in the control
#   repository - never a literal in a manifest). Puppet writes it
#   only as redacted `Sensitive` file content under
#   `<install_dir>\.puppet\secrets\plugins\cloudflare\<title>\`;
#   the certificate helper materializes it into win-acme's own
#   DPAPI-encrypted secret vault and passes wacs.exe nothing but
#   the `vault://json/win_acme-cloudflare-<title>-api-token`
#   reference. The token therefore never appears in command lines,
#   desired-state/manifest JSON, logs or Puppet reports, and
#   renewals by the scheduled task keep working because the vault
#   reference and vault file persist on the node.
#
#   Referenced from a certificate with
#   `dns_provider => 'cloudflare/<title>'`,
#   `validation => 'cloudflare'`, `validation_mode => 'dns-01'`
#   (wildcards supported via `hosts`). DNS propagation waiting is
#   win-acme's global pre-validation (see the `win_acme` class
#   `$dns_prevalidate*` parameters); challenge records are deleted
#   by the plugin after validation.
#
# @example Cloudflare DNS-01 with a least-privilege token
#   win_acme::plugin::cloudflare { 'prod':
#     api_token => Sensitive('eyaml:...'), # from ENC/Hiera, not literally
#   }
#
#   win_acme::certificate { 'example.com':
#     source          => 'manual',
#     hosts           => ['example.com', '*.example.com'],
#     validation      => 'cloudflare',
#     validation_mode => 'dns-01',
#     dns_provider    => 'cloudflare/prod',
#     installations   => [],
#   }
#
# @param ensure
#   Whether this provider account exists (`present`, the
#   default) or is removed (`absent`: credential files and the
#   provider manifest are deleted; the shared plugin DLLs and any
#   issued certificates/renewals are left untouched - cancel
#   renewals first or they will fail validation).
# @param api_token
#   Cloudflare API token (`Zone:DNS:Edit` plus `Zone:Zone:Read`;
#   see docs/dns-providers.md for least-privilege guidance).
#   Sensitive; required when present. API *tokens* only - the
#   plugin needs Zone Read on all zones to list them, and the
#   legacy Global API Key is not accepted by the plugin.
# @param plugin_download_url
#   Optional override for the Cloudflare plugin ZIP URL (for
#   win-acme versions not in `win_acme::plugin_releases`). Must be
#   HTTPS/`puppet://` and requires $plugin_checksum.
# @param plugin_checksum
#   Optional SHA-256 checksum of the plugin ZIP. Required with
#   $plugin_download_url; normalized to lowercase.
#
define win_acme::plugin::cloudflare (
  Enum['present', 'absent'] $ensure = 'present',
  Optional[Sensitive[String[1]]] $api_token = undef,
  Optional[Win_acme::DownloadUrl] $plugin_download_url = undef,
  Optional[Win_acme::Checksum] $plugin_checksum = undef,
) {
  if $facts['os']['family'] != 'Windows' {
    fail("win_acme::plugin::cloudflare only supports Windows (got os.family=${facts['os']['family']})")
  }

  # The title becomes a directory name and a vault key fragment;
  # reject anything unsafe in either place (same rule as
  # win_acme::certificate friendly names).
  if $title =~ /[\r\n"\\$`\/]/ or $title != strip($title) {
    fail("win_acme::plugin::cloudflare: title '${title}' is not a usable provider instance name (no leading/trailing whitespace, quotes, dollar, backtick, slash or line breaks).")
  }

  $sanitized_title = regsubst(downcase($title), '[^a-z0-9._-]', '_', 'G')
  if $sanitized_title in ['', '.', '..'] {
    fail("win_acme::plugin::cloudflare: title '${title}' does not produce a usable directory name.")
  }

  if $ensure == 'present' and !$api_token {
    fail("win_acme::plugin::cloudflare[${title}]: \$api_token is required when ensure => 'present'. Provide it as Sensitive(...) from Hiera-eyaml, a Vault lookup or an ENC - never as a literal.")
  }

  contain win_acme::plugins # lint:ignore:relative_classname_inclusion

  $provider_dir = "${win_acme::plugins::plugins_dir}\\cloudflare"
  $secret_base_dir = "${win_acme::plugins::plugin_secret_dir}\\cloudflare"
  $secret_dir = "${secret_base_dir}\\${sanitized_title}"
  $manifest_path = "${provider_dir}\\${sanitized_title}.json"
  $secret_file = "${secret_dir}\\api-token.txt"
  $vault_key = "win_acme-cloudflare-${sanitized_title}-api-token"

  $archive_path = "${win_acme::plugins::plugin_cache_dir}\\cloudflare.zip"

  if $ensure == 'present' {
    win_acme::plugin::package { 'cloudflare':
      plugin_download_url => $plugin_download_url,
      plugin_checksum     => $plugin_checksum,
    }
  }

  file { $secret_dir:
    ensure  => if $ensure == 'present' { 'directory' } else { 'absent' },
    require => File[$secret_base_dir],
  }

  # Sensitive content: Puppet redacts it in reports. The file is
  # removed again when the provider is absent, so no stale token
  # lingers on the node (the win-acme vault entry becomes inert
  # once no renewal references it and should be rotated/revoked at
  # Cloudflare as part of decommissioning).
  file { $secret_file:
    ensure  => if $api_token and $ensure == 'present' { 'file' } else { 'absent' },
    content => $api_token,
    require => File[$secret_dir],
  }

  $manifest = {
    'provider'                 => 'cloudflare',
    'title'                    => $title,
    'validation'               => 'cloudflare',
    'wacs_arguments'           => {
      'cloudflareapitoken' => "vault://json/${vault_key}",
    },
    'vault_secrets'            => [
      { 'key' => $vault_key, 'file' => $secret_file },
    ],
    'credential_files'         => {},
    'credential_dir'           => undef,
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
