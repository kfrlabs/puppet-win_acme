# @summary RFC2136 (dynamic DNS update) provider account for win-acme
#
# @description
#   Registers one RFC2136 dynamic-DNS-update provider account
#   (one TSIG key = one client) for DNS-01 validation through
#   win-acme's native RFC2136 plugin, and deploys that plugin (a
#   separate download in win-acme's pluggable model,
#   checksum-verified from `win_acme::plugin_releases`).
#
#   Verified against win-acme 2.4.1 (see
#   docs/adr/0013-dns-providers.md): the plugin sends TSIG-signed
#   dynamic updates (`--serverhost` host name or IP, optional
#   `--serverport`, `--tsigkeyname`, `--tsigkeysecret` accepting a
#   `vault://json/<key>` reference, optional
#   `--tsigkeyalgorithm`). It walks up from the registerable
#   domain to find the authoritative zone, creates the TXT record
#   with TTL 60 and deletes exactly that record after validation.
#
#   Credential handling is identical to the Cloudflare provider:
#   `$tsig_key_secret` is `Sensitive` (Base64), reaches the node
#   only as redacted file content, is materialized by the
#   certificate helper into win-acme's DPAPI-encrypted vault, and
#   wacs.exe receives only the vault reference.
#
#   Referenced from a certificate with
#   `dns_provider => 'rfc2136/<title>'`,
#   `validation => 'rfc2136'`, `validation_mode => 'dns-01'`
#   (wildcards supported via `hosts`). Propagation waiting is
#   win-acme's global pre-validation (see the `win_acme` class
#   `$dns_prevalidate*` parameters).
#
# @example RFC2136 DNS-01 against an internal authoritative server
#   win_acme::plugin::rfc2136 { 'internal-dns':
#     server_host     => 'ns1.internal.example.com',
#     tsig_key_name   => 'win-acme-prod',
#     tsig_key_secret => Sensitive('eyaml:...'), # Base64, from ENC/Hiera
#     tsig_key_algorithm => 'sha256',
#   }
#
# @param ensure
#   Whether this provider account exists (`present`, the
#   default) or is removed (`absent`: credential files and the
#   provider manifest are deleted; plugin DLLs, renewals and
#   certificates are left untouched).
# @param server_host
#   DNS server host name or IP address accepting dynamic updates
#   (`--serverhost`). Host names are resolved by the plugin.
# @param server_port
#   DNS server port (`--serverport`). `undef` uses the plugin
#   default (53, omitted from the renewal).
# @param tsig_key_name
#   TSIG key name (`--tsigkeyname`).
# @param tsig_key_secret
#   TSIG key secret, Base64 encoded (`--tsigkeysecret`).
#   Sensitive; required when present. Least privilege: scope the
#   key on the server to the zones (and the
#   `_acme-challenge` names) it must update - see
#   docs/dns-providers.md.
# @param tsig_key_algorithm
#   TSIG HMAC algorithm (`--tsigkeyalgorithm`). `undef` omits the
#   argument and win-acme falls back to md5.
# @param plugin_download_url
#   Optional override for the RFC2136 plugin ZIP URL (for
#   win-acme versions not in `win_acme::plugin_releases`).
#   Requires $plugin_checksum.
# @param plugin_checksum
#   Optional SHA-256 checksum of the plugin ZIP. Required with
#   $plugin_download_url; normalized to lowercase.
#
define win_acme::plugin::rfc2136 (
  String[1] $server_host,
  String[1] $tsig_key_name,
  Enum['present', 'absent'] $ensure = 'present',
  Optional[Integer[1, 65535]] $server_port = undef,
  Optional[Sensitive[String[1]]] $tsig_key_secret = undef,
  Optional[Win_acme::TsigAlgorithm] $tsig_key_algorithm = undef,
  Optional[Win_acme::DownloadUrl] $plugin_download_url = undef,
  Optional[Win_acme::Checksum] $plugin_checksum = undef,
) {
  if $facts['os']['family'] != 'Windows' {
    fail("win_acme::plugin::rfc2136 only supports Windows (got os.family=${facts['os']['family']})")
  }

  if $title =~ /[\r\n"\\$`\/]/ or $title != strip($title) {
    fail("win_acme::plugin::rfc2136: title '${title}' is not a usable provider instance name (no leading/trailing whitespace, quotes, dollar, backtick, slash or line breaks).")
  }

  $sanitized_title = regsubst(downcase($title), '[^a-z0-9._-]', '_', 'G')
  if $sanitized_title in ['', '.', '..'] {
    fail("win_acme::plugin::rfc2136: title '${title}' does not produce a usable directory name.")
  }

  if $ensure == 'present' and !$tsig_key_secret {
    fail("win_acme::plugin::rfc2136[${title}]: \$tsig_key_secret is required when ensure => 'present'. Provide it as Sensitive(...) from Hiera-eyaml, a Vault lookup or an ENC - never as a literal.")
  }

  # The plugin Base64-decodes the secret at runtime and fails
  # cryptically otherwise; validate the shape here (the value
  # itself stays Sensitive and is never interpolated into the
  # failure message).
  if $tsig_key_secret and $tsig_key_secret.unwrap !~ /\A[A-Za-z0-9+\/]+={0,2}\z/ {
    fail("win_acme::plugin::rfc2136[${title}]: \$tsig_key_secret does not look like Base64 (letters/digits/'+'/'/' with optional '=' padding); the RFC2136 plugin requires the TSIG secret Base64-encoded.")
  }

  contain win_acme::plugins # lint:ignore:relative_classname_inclusion

  $provider_dir = "${win_acme::plugins::plugins_dir}\\rfc2136"
  $secret_base_dir = "${win_acme::plugins::plugin_secret_dir}\\rfc2136"
  $secret_dir = "${secret_base_dir}\\${sanitized_title}"
  $manifest_path = "${provider_dir}\\${sanitized_title}.json"
  $secret_file = "${secret_dir}\\tsig-key-secret.txt"
  $vault_key = "win_acme-rfc2136-${sanitized_title}-tsig-secret"

  $archive_path = "${win_acme::plugins::plugin_cache_dir}\\rfc2136.zip"

  if $ensure == 'present' {
    win_acme::plugin::package { 'rfc2136':
      plugin_download_url => $plugin_download_url,
      plugin_checksum     => $plugin_checksum,
    }
  }

  file { $secret_dir:
    ensure  => if $ensure == 'present' { 'directory' } else { 'absent' },
    require => File[$secret_base_dir],
  }

  file { $secret_file:
    ensure  => if $tsig_key_secret and $ensure == 'present' { 'file' } else { 'absent' },
    content => $tsig_key_secret,
    require => File[$secret_dir],
  }

  $provider_arguments = {
    'serverhost'    => $server_host,
    'tsigkeyname'   => $tsig_key_name,
    'tsigkeysecret' => "vault://json/${vault_key}",
  } + ($server_port ? {
    undef   => {},
    default => { 'serverport' => $server_port },
  }) + ($tsig_key_algorithm ? {
    undef   => {},
    default => { 'tsigkeyalgorithm' => $tsig_key_algorithm },
  })

  $manifest = {
    'provider'                  => 'rfc2136',
    'title'                     => $title,
    'validation'                => 'rfc2136',
    'wacs_arguments'            => $provider_arguments,
    'vault_secrets'             => [
      { 'key' => $vault_key, 'file' => $secret_file },
    ],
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
