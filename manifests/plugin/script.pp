# @summary Custom DNS-01 script provider for win-acme
#
# @description
#   Registers a custom DNS-01 provider built on win-acme's
#   built-in `script` validation plugin: node-local create/delete
#   scripts (PowerShell `.ps1`, `.cmd`, `.exe`, ...) that talk to
#   any DNS provider win-acme has no native plugin for (OVH is
#   the shipped example - see `win_acme::plugin::ovh` - but any
#   provider with an API is reachable this way).
#
#   Verified against win-acme 2.4.1 (see
#   docs/adr/0013-dns-providers.md): the script plugin is part of
#   the core binary (no separate download), runs the create script
#   with `create {Identifier} {RecordName} {Token}` arguments by
#   default and the delete script with `delete ...` after
#   validation - so challenge records are cleaned up when a delete
#   script is configured. Placeholders `{Identifier}`,
#   `{RecordName}`, `{ZoneName}`, `{NodeName}` and `{Token}` are
#   substituted by win-acme, as are `{vault://json/<key>}`
#   references. The `manual` plugin, by contrast, prompts a human
#   and cannot run unattended, so it is deliberately not wrapped
#   by a provider here.
#
#   Credentials: `$credentials` maps names to `Sensitive` values
#   (from Hiera-eyaml, a Vault lookup or an ENC). Each value is
#   delivered two ways, neither of which puts it in a Puppet
#   manifest or a plain-text file: as redacted Sensitive file
#   content under
#   `<install_dir>\.puppet\secrets\plugins\script\<title>\<name>.txt`
#   (the script reads its own files via the `{CredentialDir}`
#   placeholder the helper substitutes into the argument template),
#   and materialized into win-acme's DPAPI vault as
#   `vault://json/win_acme-script-<title>-<name>` (usable as a
#   `{vault://json/...}` placeholder in the argument templates for
#   scripts that prefer an argument over file access). Custom
#   scripts must never log credential values; win-acme and the
#   certificate helper redact known secret values and
#   credential-shaped arguments from output.
#
#   Referenced from a certificate with
#   `dns_provider => 'script/<title>'`, `validation => 'script'`,
#   `validation_mode => 'dns-01'` (wildcards supported via
#   `hosts`).
#
# @example Custom PowerShell DNS script with file-based credentials
#   win_acme::plugin::script { 'custom-dns':
#     script      => 'C:\\win-acme\\dns.ps1',
#     credentials => {
#       'api-token' => Sensitive('eyaml:...'),
#     },
#   }
#
#   win_acme::certificate { 'example.com':
#     source          => 'manual',
#     hosts           => ['example.com', '*.example.com'],
#     validation      => 'script',
#     validation_mode => 'dns-01',
#     dns_provider    => 'script/custom-dns',
#     installations   => [],
#   }
#
# @param ensure
#   Whether this provider exists (`present`, the default) or is
#   removed (`absent`: credential files and the provider manifest
#   are deleted; the node-local scripts, renewals and certificates
#   are left untouched - if a delete script was still needed by an
#   in-flight renewal, remove the provider only after cancelling
#   its renewals).
# @param script
#   Combined create/delete script (`--dnsscript`): invoked with
#   the create arguments to create the record and with the delete
#   arguments to clean it up. Mutually exclusive with
#   $create_script/$delete_script. Managed outside Puppet (path
#   only) unless deployed by another part of the catalog.
# @param create_script
#   Create-only script (`--dnscreatescript`). Mutually exclusive
#   with $script; requires $delete_script for cleanup (a warning
#   is not possible at compile time for the record lifecycle, so
#   omitting the delete script fails validation instead - see
#   docs/dns-providers.md).
# @param delete_script
#   Delete-only script (`--dnsdeletescript`) run after validation
#   to remove the challenge record. Mutually exclusive with
#   $script; required with $create_script.
# @param create_arguments
#   Argument template for the create script
#   (`--dnscreatescriptarguments`). win-acme defaults to
#   `create {Identifier} {RecordName} {Token}`. The certificate
#   helper additionally substitutes `{CredentialDir}` (quoted
#   credential directory) and `{PropagationDelaySeconds}`.
# @param delete_arguments
#   Argument template for the delete script
#   (`--dnsdeletescriptarguments`). Defaults to
#   `delete {Identifier} {RecordName} {Token}` plus the same
#   helper substitutions as $create_arguments.
# @param credentials
#   Named credentials for the script, name => Sensitive value.
#   Names must be usable file names (`[a-z0-9-]`). Values are
#   never accepted as plain strings.
# @param propagation_delay_seconds
#   Seconds substituted for `{PropagationDelaySeconds}` in the
#   argument templates (0 = win-acme pre-validation only). Custom
#   scripts that create records through slow APIs can wait this
#   long before returning.
#
define win_acme::plugin::script (
  Enum['present', 'absent'] $ensure = 'present',
  Optional[String[1]] $script = undef,
  Optional[String[1]] $create_script = undef,
  Optional[String[1]] $delete_script = undef,
  String[1] $create_arguments = 'create {Identifier} {RecordName} {Token}',
  String[1] $delete_arguments = 'delete {Identifier} {RecordName} {Token}',
  Hash[String[1], Sensitive[String[1]]] $credentials = {},
  Integer[0, 3600] $propagation_delay_seconds = 0,
) {
  if $facts['os']['family'] != 'Windows' {
    fail("win_acme::plugin::script only supports Windows (got os.family=${facts['os']['family']})")
  }

  if $title =~ /[\r\n"\\$`\/]/ or $title != strip($title) {
    fail("win_acme::plugin::script: title '${title}' is not a usable provider instance name (no leading/trailing whitespace, quotes, dollar, backtick, slash or line breaks).")
  }

  $sanitized_title = regsubst(downcase($title), '[^a-z0-9._-]', '_', 'G')
  if $sanitized_title in ['', '.', '..'] {
    fail("win_acme::plugin::script: title '${title}' does not produce a usable directory name.")
  }

  if $script and ($create_script or $delete_script) {
    fail("win_acme::plugin::script[${title}]: \$script (combined create/delete) is mutually exclusive with \$create_script/\$delete_script; win-acme ignores the separate scripts when --dnsscript is set.")
  }
  if !$script and !$create_script {
    fail("win_acme::plugin::script[${title}]: set either \$script (combined create/delete) or \$create_script (plus \$delete_script).")
  }
  if $create_script and !$delete_script {
    fail("win_acme::plugin::script[${title}]: \$delete_script is required with \$create_script so challenge records are cleaned up after validation. Use \$script for a combined create/delete script instead.")
  }
  if $delete_script and !$create_script and !$script {
    fail("win_acme::plugin::script[${title}]: \$delete_script without \$create_script (or \$script) would never create a record.")
  }

  $credentials.each |$cred_name, $cred_value| {
    if $cred_name !~ /\A[a-z0-9][a-z0-9_-]*\z/ {
      fail("win_acme::plugin::script[${title}]: credential name '${cred_name}' is invalid; use lowercase letters, digits, '-' and '_' (it becomes a file name under the credential directory).")
    }
  }

  contain win_acme::plugins # lint:ignore:relative_classname_inclusion

  $provider_dir = "${win_acme::plugins::plugins_dir}\\script"
  $secret_base_dir = "${win_acme::plugins::plugin_secret_dir}\\script"
  $secret_dir = "${secret_base_dir}\\${sanitized_title}"
  $manifest_path = "${provider_dir}\\${sanitized_title}.json"

  file { $secret_dir:
    ensure  => if $ensure == 'present' { 'directory' } else { 'absent' },
    require => File[$secret_base_dir],
  }

  # Credential file/vault-key derivation is functional (map/reduce
  # return values): Puppet block scopes do not propagate variable
  # assignments back to the enclosing scope.
  $cred_entries = $credentials.keys.sort.map |$cred_name| {
    {
      'name'      => $cred_name,
      'file'      => "${secret_dir}\\${cred_name}.txt",
      'vault_key' => "win_acme-script-${sanitized_title}-${cred_name}",
    }
  }
  $credential_files = $cred_entries.reduce({}) |$memo, $entry| {
    $memo + { "${entry['name']}.txt" => $entry['file'] }
  }
  $vault_secrets = $cred_entries.map |$entry| {
    { 'key' => $entry['vault_key'], 'file' => $entry['file'] }
  }
  $cred_file_paths = $cred_entries.map |$entry| { $entry['file'] }

  $credentials.each |$cred_name, $cred_value| {
    file { "${secret_dir}\\${cred_name}.txt":
      ensure  => if $ensure == 'present' { 'file' } else { 'absent' },
      content => $cred_value,
      require => File[$secret_dir],
    }
  }

  $script_arguments = if $script {
    { 'dnsscript' => $script }
  } else {
    {
      'dnscreatescript' => $create_script,
      'dnsdeletescript' => $delete_script,
    }
  }
  $provider_arguments = $script_arguments + {
    'dnscreatescriptarguments' => $create_arguments,
    'dnsdeletescriptarguments' => $delete_arguments,
  }

  $manifest = {
    'provider'                  => 'script',
    'title'                     => $title,
    'validation'                => 'script',
    'wacs_arguments'            => $provider_arguments,
    'vault_secrets'             => $vault_secrets,
    'credential_files'          => $credential_files,
    'credential_dir'            => $secret_dir,
    'propagation_delay_seconds' => $propagation_delay_seconds,
  }

  # Referencing the credential files from the manifest makes
  # consumers that order against the manifest (the certificate
  # create exec) wait for the credential files as well.
  $manifest_require = $cred_file_paths.map |$cred_path| { File[$cred_path] }

  file { $manifest_path:
    ensure  => if $ensure == 'present' { 'file' } else { 'absent' },
    content => stdlib::to_json($manifest),
    require => $manifest_require + [File[$secret_dir]],
  }
}
