# @summary OVH DNS-01 provider account for win-acme (script based)
#
# @description
#   Registers one OVH provider account (one OVH application +
#   consumer key = one client) for DNS-01 validation.
#
#   Verified against win-acme 2.4.1 (see
#   docs/adr/0013-dns-providers.md): win-acme ships **no** native
#   OVH plugin (no OVH asset in the 2.4.1 release, no OVH page in
#   the plugin reference), so this provider uses win-acme's
#   built-in `script` validation plugin with the shipped
#   PowerShell script `files/dns-ovh.ps1` (deployed by
#   `win_acme::plugins` to
#   `<install_dir>\.puppet\plugins\ovh\dns-ovh.ps1`). The script
#   speaks the OVH API directly (SHA1-signed requests), finds the
#   best-matching hosted zone via `GET /domain/zone`, creates the
#   TXT record (TTL 60), refreshes the zone, and on delete removes
#   exactly the matching record and refreshes again - so challenge
#   records are cleaned up after validation.
#
#   Credential handling: the three OVH credentials are
#   `Sensitive` and are written only as redacted file content
#   under `<install_dir>\.puppet\secrets\plugins\ovh\<title>\`.
#   The script receives only the credential *directory path* (and
#   the usual `{Identifier}`/`{RecordName}`/`{Token}` challenge
#   values) as arguments; it reads the credential files itself.
#   Nothing secret-shaped ever reaches a wacs.exe command line, a
#   renewal JSON, a manifest or a Puppet report through this
#   provider, and the scheduled `wacs.exe --renew` task works
#   because the script and credential files persist on the node.
#
#   Referenced from a certificate with
#   `dns_provider => 'ovh/<title>'`, `validation => 'script'`,
#   `validation_mode => 'dns-01'` (wildcards supported via
#   `hosts`). `$propagation_delay_seconds` is passed to the script,
#   which waits after creating the record before returning (in
#   addition to win-acme's global pre-validation; keep the sum
#   below the certificate's `$exec_timeout` and the `Script.Timeout`
#   setting).
#
# @example OVH DNS-01 with least-privilege API credentials
#   win_acme::plugin::ovh { 'prod':
#     application_key    => Sensitive('eyaml:...'),
#     application_secret => Sensitive('eyaml:...'),
#     consumer_key       => Sensitive('eyaml:...'),
#   }
#
# @param ensure
#   Whether this provider account exists (`present`, the
#   default) or is removed (`absent`: credential files and the
#   provider manifest are deleted; the shared OVH script, renewals
#   and certificates are left untouched).
# @param endpoint
#   OVH API region (`ovh-eu` default, `ovh-ca`, `ovh-us`, ...).
#   Must match the region the application was created in.
# @param application_key
#   OVH application key. Sensitive; required when present.
# @param application_secret
#   OVH application secret. Sensitive; required when present.
# @param consumer_key
#   OVH consumer key bound to the application for the account.
#   Sensitive; required when present. Least privilege: create the
#   application/consumer key with access rules limited to the DNS
#   zone endpoints (`GET|POST|DELETE /domain/zone/*` plus
#   `GET /auth/time`) - see docs/dns-providers.md.
# @param propagation_delay_seconds
#   Seconds the OVH script waits after creating a challenge
#   record before returning to win-acme (0 = no extra wait;
#   win-acme pre-validation still polls authoritative nameservers).
#
define win_acme::plugin::ovh (
  Enum['present', 'absent'] $ensure = 'present',
  Win_acme::OvhEndpoint $endpoint = 'ovh-eu',
  Optional[Sensitive[String[1]]] $application_key = undef,
  Optional[Sensitive[String[1]]] $application_secret = undef,
  Optional[Sensitive[String[1]]] $consumer_key = undef,
  Integer[0, 3600] $propagation_delay_seconds = 0,
) {
  if $facts['os']['family'] != 'Windows' {
    fail("win_acme::plugin::ovh only supports Windows (got os.family=${facts['os']['family']})")
  }

  if $title =~ /[\r\n"\\$`\/]/ or $title != strip($title) {
    fail("win_acme::plugin::ovh: title '${title}' is not a usable provider instance name (no leading/trailing whitespace, quotes, dollar, backtick, slash or line breaks).")
  }

  $sanitized_title = regsubst(downcase($title), '[^a-z0-9._-]', '_', 'G')
  if $sanitized_title in ['', '.', '..'] {
    fail("win_acme::plugin::ovh: title '${title}' does not produce a usable directory name.")
  }

  if $ensure == 'present' {
    if !$application_key {
      fail("win_acme::plugin::ovh[${title}]: \$application_key is required when ensure => 'present'. Provide it as Sensitive(...) from Hiera-eyaml, a Vault lookup or an ENC - never as a literal.")
    }
    if !$application_secret {
      fail("win_acme::plugin::ovh[${title}]: \$application_secret is required when ensure => 'present'. Provide it as Sensitive(...) from Hiera-eyaml, a Vault lookup or an ENC - never as a literal.")
    }
    if !$consumer_key {
      fail("win_acme::plugin::ovh[${title}]: \$consumer_key is required when ensure => 'present'. Provide it as Sensitive(...) from Hiera-eyaml, a Vault lookup or an ENC - never as a literal.")
    }
  }

  contain win_acme::plugins # lint:ignore:relative_classname_inclusion

  $provider_dir = "${win_acme::plugins::plugins_dir}\\ovh"
  $secret_base_dir = "${win_acme::plugins::plugin_secret_dir}\\ovh"
  $secret_dir = "${secret_base_dir}\\${sanitized_title}"
  $manifest_path = "${provider_dir}\\${sanitized_title}.json"

  $endpoint_file = "${secret_dir}\\endpoint.txt"
  $application_key_file = "${secret_dir}\\application-key.txt"
  $application_secret_file = "${secret_dir}\\application-secret.txt"
  $consumer_key_file = "${secret_dir}\\consumer-key.txt"

  file { $secret_dir:
    ensure  => if $ensure == 'present' { 'directory' } else { 'absent' },
    require => File[$secret_base_dir],
  }

  # The endpoint is configuration, not a secret; the credential
  # files are Sensitive content (redacted in reports) and are
  # removed again when the provider is absent.
  file { $endpoint_file:
    ensure  => if $ensure == 'present' { 'file' } else { 'absent' },
    content => $endpoint,
    require => File[$secret_dir],
  }

  file { $application_key_file:
    ensure  => if $application_key and $ensure == 'present' { 'file' } else { 'absent' },
    content => $application_key,
    require => File[$secret_dir],
  }

  file { $application_secret_file:
    ensure  => if $application_secret and $ensure == 'present' { 'file' } else { 'absent' },
    content => $application_secret,
    require => File[$secret_dir],
  }

  file { $consumer_key_file:
    ensure  => if $consumer_key and $ensure == 'present' { 'file' } else { 'absent' },
    content => $consumer_key,
    require => File[$secret_dir],
  }

  # The OVH script is invoked by win-acme's script plugin as
  #   dns-ovh.ps1 create {Identifier} {RecordName} {Token} ...
  # {CredentialDir} is replaced by the certificate helper with the
  # quoted credential directory path; no credential value is ever
  # part of the argument string.
  $manifest = {
    'provider'                  => 'ovh',
    'title'                     => $title,
    'validation'                => 'script',
    'wacs_arguments'            => {
      'dnsscript'                 => $win_acme::plugins::ovh_script_path,
      'dnscreatescriptarguments'  => "create {Identifier} {RecordName} {Token} -CredentialDir {CredentialDir} -PropagationDelaySeconds ${propagation_delay_seconds}",
      'dnsdeletescriptarguments'  => 'delete {Identifier} {RecordName} {Token} -CredentialDir {CredentialDir}',
    },
    'vault_secrets'             => [],
    'credential_files'          => {
      'endpoint.txt'           => $endpoint_file,
      'application-key.txt'    => $application_key_file,
      'application-secret.txt' => $application_secret_file,
      'consumer-key.txt'       => $consumer_key_file,
    },
    'credential_dir'            => $secret_dir,
    'propagation_delay_seconds' => $propagation_delay_seconds,
  }

  file { $manifest_path:
    ensure  => if $ensure == 'present' { 'file' } else { 'absent' },
    content => stdlib::to_json($manifest),
    require => [
      File[$endpoint_file],
      File[$application_key_file],
      File[$application_secret_file],
      File[$consumer_key_file],
      File[$win_acme::plugins::ovh_script_path],
    ],
  }
}
