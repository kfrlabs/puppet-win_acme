# @summary Renders one certificate deployment manifest (private)
#
# @api private
#
# Shared implementation of every `win_acme::deployment::*`
# defined type: validates the generic deployment parameters,
# writes the secret-free deployment manifest JSON under
# `<install_dir>\.puppet\deployments\<kind>\<title>.json`,
# writes export passwords and script credentials only as
# Sensitive file content under
# `<install_dir>\.puppet\secrets\deployments\<kind>\`, and
# declares the guarded engine exec (`win-acme-deploy.ps1`,
# deployed by `win_acme::deployments`): `Apply` runs only when
# the engine's `Test` mode fails - i.e. only when the
# certificate or the desired configuration actually changed -
# which is what makes deployments change-triggered and
# idempotent. See docs/adr/0014-certificate-deployment.md.
#
# The public `win_acme::deployment::*` defined types are thin
# wrappers: each validates its service-specific parameters and
# delegates here with `$kind` and a `$target` hash. The engine
# reads the same manifest shape for every kind, so store
# copies, exports, key ACLs and hooks behave identically
# across kinds; kinds differ only in their target action (and
# in the store their service reads from, which the engine
# treats as an implied target store).
#
# @param kind
#   Deployment kind: `generic`, `iis`, `exchange`, `rds`,
#   `ldaps` or `script`.
# @param target
#   Service-specific target parameters for `$kind`, rendered
#   verbatim into the manifest (validated by the public
#   wrappers; the engine interprets them per kind).
# @param ensure
#   Whether the deployment exists (`present`) or its Puppet
#   state (manifest, applied marker, secret files) is removed
#   (`absent`). Removal never un-deploys: bindings, assigned
#   certificates and exports already in place are left
#   untouched, mirroring `win_acme::certificate` absent.
# @param certificate_friendly_name
#   Win-acme friendly name of the certificate to deploy
#   (matched against the store copy's FriendlyName).
# @param certificate_common_name
#   Common name (CN) selector alternative. Ignored when an
#   explicit thumbprint or friendly name matches first.
# @param certificate_thumbprint
#   Explicit certificate thumbprint (40 hex characters) to
#   deploy. Takes precedence over friendly/common name in the
#   engine. Deployments referenced from a
#   `win_acme::certificate` receive the exact renewal
#   thumbprint from win-acme instead (see `$deployments` there).
# @param stores
#   Additional certificate stores to copy the certificate
#   (with private key) into. Kind-implied stores (IIS:
#   WebHosting; Exchange/RDS/LDAPS: My) are always included by
#   the engine.
# @param key_acl_read
#   Principals granted read access to the private key in the
#   source store and every target store copy.
# @param key_acl_fullcontrol
#   Principals granted full control of the private key.
# @param pfx_path
#   Directory for the `.pfx` export. Required with
#   $pfx_filename/$pfx_password.
# @param pfx_filename
#   File name prefix for the `.pfx` export (without extension).
#   Defaults to the certificate common name.
# @param pfx_password
#   Password for the `.pfx` export. Sensitive: written only as
#   redacted file content; the manifest carries the path.
# @param pem_path
#   Directory for the `.pem` exports
#   (`<name>-crt.pem`, `<name>-key.pem`, `<name>-chain.pem`,
#   `<name>-chain-only.pem`). Required with
#   $pem_filename/$pem_password.
# @param pem_filename
#   File name prefix for the `.pem` exports. Defaults to the
#   certificate common name.
# @param pem_password
#   Password encrypting the PEM private key (PBES2). Sensitive,
#   handled like $pfx_password.
# @param pre_hook
#   Node-local script run before any target is changed, only
#   when a deployment actually happens. Managed outside Puppet
#   (path only); see docs/deployment.md for the placeholder
#   contract. Example scripts are deployed under
#   `...\deployments\examples\`.
# @param pre_hook_arguments
#   Argument template for $pre_hook. Defaults to
#   `-Thumbprint {Thumbprint} -FriendlyName {FriendlyName}
#   -CommonName {CommonName} -StorePath {StorePath}
#   -DeploymentTitle {DeploymentTitle} -DeploymentKind
#   {DeploymentKind}`. Never put secrets in this string.
# @param post_hook
#   Node-local script run after all targets were updated
#   successfully, only when a deployment actually happens.
# @param post_hook_arguments
#   Argument template for $post_hook. Defaults to the pre-hook
#   template plus `-PfxPath {PfxPath} -PemPath {PemPath}`.
# @param script
#   Custom deployment script for `kind => 'script'`
#   (node-local path, managed outside Puppet). Ignored by
#   other kinds.
# @param script_arguments
#   Argument template for $script (`kind => 'script'`).
#   Default `{Thumbprint} {FriendlyName} {CommonName}`; add
#   `-CredentialDir {CredentialDir}` to hand the script its
#   credential directory.
# @param credentials
#   Named credentials for the `script` kind, name => Sensitive
#   value. Written only as redacted files under the script's
#   credential directory, which the script reads itself.
# @param exec_timeout
#   Timeout in seconds for the deployment engine exec.
#
define win_acme::deployment::instance (
  Enum['generic', 'iis', 'exchange', 'rds', 'ldaps', 'script'] $kind,
  Hash[String[1], Variant[String, Integer, Boolean, Array[String[1]], Undef]] $target = {},
  Enum['present', 'absent'] $ensure = 'present',
  Optional[String[1]] $certificate_friendly_name = undef,
  Optional[String[1]] $certificate_common_name = undef,
  Optional[String[1]] $certificate_thumbprint = undef,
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
  Optional[String[1]] $script = undef,
  String[1] $script_arguments = '{Thumbprint} {FriendlyName} {CommonName}',
  Hash[String[1], Sensitive[String[1]]] $credentials = {},
  Integer[1] $exec_timeout = 900,
) {
  assert_private()

  if $facts['os']['family'] != 'Windows' {
    fail("win_acme::deployment::${kind} only supports Windows (got os.family=${facts['os']['family']})")
  }

  if $title =~ /[\r\n"\\$`\/]/ or $title != strip($title) {
    fail("win_acme::deployment::${kind}: title '${title}' is not a usable deployment name (no leading/trailing whitespace, quotes, dollar, backtick, slash or line breaks).")
  }

  $sanitized_title = regsubst(downcase($title), '[^a-z0-9._-]', '_', 'G')
  if $sanitized_title in ['', '.', '..'] {
    fail("win_acme::deployment::${kind}: title '${title}' does not produce a usable directory/file name.")
  }

  if !$certificate_friendly_name and !$certificate_common_name and !$certificate_thumbprint {
    fail("win_acme::deployment::${kind}[${title}]: set \$certificate_friendly_name, \$certificate_common_name or \$certificate_thumbprint so the engine can locate the certificate in a Windows store.")
  }
  if $certificate_thumbprint and $certificate_thumbprint !~ /\A[0-9A-Fa-f]{40}\z/ {
    fail("win_acme::deployment::${kind}[${title}]: \$certificate_thumbprint '${certificate_thumbprint}' is not a SHA-1 thumbprint (40 hex characters).")
  }
  [$certificate_friendly_name, $certificate_common_name].each |$selector| {
    if $selector and $selector =~ /[\r\n"`$]/ {
      fail("win_acme::deployment::${kind}[${title}]: certificate selector '${selector}' contains quotes, dollar, backtick or line breaks.")
    }
  }

  if ($pfx_filename or $pfx_password) and !$pfx_path {
    fail("win_acme::deployment::${kind}[${title}]: \$pfx_path is required with \$pfx_filename/\$pfx_password.")
  }
  if ($pem_filename or $pem_password) and !$pem_path {
    fail("win_acme::deployment::${kind}[${title}]: \$pem_path is required with \$pem_filename/\$pem_password.")
  }
  if $pre_hook_arguments and !$pre_hook {
    fail("win_acme::deployment::${kind}[${title}]: \$pre_hook_arguments is set but \$pre_hook is not; the arguments would never be used.")
  }
  if $post_hook_arguments and !$post_hook {
    fail("win_acme::deployment::${kind}[${title}]: \$post_hook_arguments is set but \$post_hook is not; the arguments would never be used.")
  }
  if $kind == 'script' and !$script {
    fail("win_acme::deployment::${kind}[${title}]: \$script is required for script deployments.")
  }
  if $kind != 'script' and $script {
    fail("win_acme::deployment::${kind}[${title}]: \$script is only used by script deployments; use \$pre_hook/\$post_hook for generic hooks.")
  }
  if $kind != 'script' and !$credentials.empty {
    fail("win_acme::deployment::${kind}[${title}]: \$credentials are only used by script deployments.")
  }
  $credentials.each |$cred_name, $_cred_value| {
    if $cred_name !~ /\A[a-z0-9][a-z0-9_-]*\z/ {
      fail("win_acme::deployment::${kind}[${title}]: credential name '${cred_name}' is invalid; use lowercase letters, digits, '-' and '_' (it becomes a file name under the credential directory).")
    }
  }

  contain win_acme::deployments # lint:ignore:relative_classname_inclusion

  $manifest_dir = "${win_acme::deployments::deployments_dir}\\${kind}"
  $manifest_path = "${manifest_dir}\\${sanitized_title}.json"
  $applied_path = "${manifest_dir}\\${sanitized_title}.applied"
  $secret_dir = "${win_acme::deployments::deployment_secret_dir}\\${kind}"
  $pfx_secret_path = "${secret_dir}\\${sanitized_title}.pfx-password.txt"
  $pem_secret_path = "${secret_dir}\\${sanitized_title}.pem-password.txt"
  $script_credential_dir = "${secret_dir}\\${sanitized_title}"
  $powershell_exe = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
  $wrapper = $win_acme::deployments::wrapper_path
  $powershell_prefix = "${powershell_exe} -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File \"${wrapper}\""

  $default_pre_arguments = '-Thumbprint {Thumbprint} -FriendlyName {FriendlyName} -CommonName {CommonName} -StorePath {StorePath} -DeploymentTitle {DeploymentTitle} -DeploymentKind {DeploymentKind}'
  $default_post_arguments = "${default_pre_arguments} -PfxPath {PfxPath} -PemPath {PemPath}"

  $pfx_entry = if $pfx_path {
    {
      'path'          => $pfx_path,
      'filename'      => $pfx_filename,
      'password_file' => if $pfx_password { $pfx_secret_path } else { undef },
    }
  } else { undef }

  $pem_entry = if $pem_path {
    {
      'path'          => $pem_path,
      'filename'      => $pem_filename,
      'password_file' => if $pem_password { $pem_secret_path } else { undef },
    }
  } else { undef }

  $pre_hook_entry = if $pre_hook {
    {
      'script'    => $pre_hook,
      'arguments' => if $pre_hook_arguments { $pre_hook_arguments } else { $default_pre_arguments },
    }
  } else { undef }

  $post_hook_entry = if $post_hook {
    {
      'script'    => $post_hook,
      'arguments' => if $post_hook_arguments { $post_hook_arguments } else { $default_post_arguments },
    }
  } else { undef }

  $cred_entries = $credentials.keys.sort.map |$cred_name| {
    {
      'name' => $cred_name,
      'file' => "${script_credential_dir}\\${cred_name}.txt",
    }
  }
  $credential_files = $cred_entries.reduce({}) |$memo, $entry| {
    $memo + { "${entry['name']}.txt" => $entry['file'] }
  }
  $cred_file_paths = $cred_entries.map |$entry| { $entry['file'] }

  $script_target_entry = if $kind == 'script' {
    {
      'script'            => $script,
      'arguments'         => $script_arguments,
      'credential_dir'    => $script_credential_dir,
      'credential_files'  => $credential_files,
    }
  } else { undef }

  $manifest = {
    'kind'                => $kind,
    'title'               => $title,
    'certificate'         => {
      'friendly_name' => $certificate_friendly_name,
      'common_name'   => $certificate_common_name,
      'thumbprint'    => $certificate_thumbprint,
    },
    'stores'              => $stores,
    'key_acl_read'        => $key_acl_read,
    'key_acl_fullcontrol' => $key_acl_fullcontrol,
    'exports'             => {
      'pfx' => $pfx_entry,
      'pem' => $pem_entry,
    },
    'pre_hook'            => $pre_hook_entry,
    'post_hook'           => $post_hook_entry,
    'target'              => $target,
    'script_target'       => $script_target_entry,
  }

  if $ensure == 'present' {
    file { $manifest_path:
      ensure  => file,
      content => stdlib::to_json($manifest),
      require => Class['win_acme::deployments'],
    }

    file { $pfx_secret_path:
      ensure  => if $pfx_password { 'file' } else { 'absent' },
      content => $pfx_password,
      require => Class['win_acme::deployments'],
    }

    file { $pem_secret_path:
      ensure  => if $pem_password { 'file' } else { 'absent' },
      content => $pem_password,
      require => Class['win_acme::deployments'],
    }

    if $kind == 'script' {
      file { $script_credential_dir:
        ensure  => directory,
        require => File[$secret_dir],
      }

      $credentials.each |$cred_name, $cred_value| {
        file { "${script_credential_dir}\\${cred_name}.txt":
          ensure  => file,
          content => $cred_value,
          require => File[$script_credential_dir],
        }
      }
    }

    # Order after the referenced certificate's create exec (when
    # that certificate is managed in the same catalog): the
    # deployment resolves the certificate from the store, so it
    # must run after the renewal that (re)issued it. Certificates
    # renewed later by the daily scheduled task re-trigger the
    # deployment through win-acme's script installation plugin
    # instead - see win_acme::certificate $deployments.
    $certificate_create_exec = if $certificate_friendly_name and defined(Exec["win_acme::certificate ${certificate_friendly_name} create"]) {
      Exec["win_acme::certificate ${certificate_friendly_name} create"]
    } else { undef }
    $certificate_order = $certificate_create_exec ? { undef => [], default => [$certificate_create_exec] }

    $exec_requires = [File[$manifest_path], File[$pfx_secret_path], File[$pem_secret_path], Class['win_acme::deployments']] + $certificate_order + ($cred_file_paths.map |$cred_path| { File[$cred_path] })

    exec { "win_acme::deployment::${kind} ${title} apply":
      command   => "${powershell_prefix} -Mode Apply -ManifestPath \"${manifest_path}\"",
      unless    => "${powershell_prefix} -Mode Test -ManifestPath \"${manifest_path}\"",
      timeout   => $exec_timeout,
      logoutput => true,
      require   => $exec_requires,
    }
  } else {
    file { $manifest_path:
      ensure => absent,
    }

    file { $applied_path:
      ensure  => absent,
      require => File[$manifest_path],
    }

    file { $pfx_secret_path:
      ensure => absent,
    }

    file { $pem_secret_path:
      ensure => absent,
    }

    if $kind == 'script' {
      $credentials.each |$cred_name, $_cred_value| {
        file { "${script_credential_dir}\\${cred_name}.txt":
          ensure => absent,
        }
      }

      file { $script_credential_dir:
        ensure  => absent,
        require => $cred_file_paths.map |$cred_path| { File[$cred_path] },
      }
    }
  }
}
