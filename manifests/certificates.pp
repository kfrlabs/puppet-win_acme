# @summary Deploys the win-acme certificate helper (private)
#
# @api private
#
# Installs the PowerShell helper used by `win_acme::certificate`
# (`files/win-acme-certificate.ps1`) plus the per-certificate state
# and secret directories below `<install_dir>\.puppet\`. This class
# is private: it is contained lazily by the defined type (class
# inclusion is idempotent, so any number of certificates can rely
# on it), and operators configure certificates through
# `win_acme::certificate`, not through this class directly. See
# docs/adr/0012-certificate-resource-implementation.md.
#
# Security (ADR 0016): the `secrets` directory holds plaintext
# credential files (DNS provider tokens, TSIG secrets, PFX/PEM
# export passwords, script credentials) and win-acme's DPAPI
# secret vault. A directory created below `%programfiles%`
# inherits an ACL that grants `BUILTIN\Users` read access, which
# would expose every secret to any standard local user. The
# `win_acme secrets directory ACL` exec therefore removes
# inheritance on the secrets directory and grants full control
# only to SYSTEM (S-1-5-18) and Administrators (S-1-5-32-544),
# recursively, whenever the guard detects a permissive ACE.
# Every directory below `secrets\` (plugin/deployment credential
# dirs) and every secret file ordered after this exec inherits
# the locked-down ACL at creation time.
#
class win_acme::certificates {
  assert_private()

  $install_dir = $win_acme::install_dir
  $support_dir = "${install_dir}\\.puppet"
  $state_dir = "${support_dir}\\certificates"
  $secret_dir = "${support_dir}\\secrets"
  $wrapper_path = "${support_dir}\\win-acme-certificate.ps1"
  # win-acme's own secret vault file (Secrets.Json.FilePath in
  # settings.json, managed by win_acme::config from the same path
  # formula). The certificate helper materializes DNS provider
  # credentials here DPAPI-encrypted; renewals then reference them
  # as vault://json/<key> and never see plain values. Keeping the
  # vault inside the (administrator-only) install directory makes
  # its ACL the trust boundary. See docs/adr/0013-dns-providers.md.
  $secrets_json_path = "${secret_dir}\\win-acme-secrets.json"

  # The install directory may be managed by win_acme::install
  # (or provided outside Puppet); order against it only when it
  # is in the catalog (same pattern as win_acme::certificate).
  $install_dir_order = if defined(File[$install_dir]) {[File[$install_dir]] } else {[] }

  file { $support_dir:
    ensure  => directory,
    require => $install_dir_order,
  }

  file { $state_dir:
    ensure  => directory,
    require => File[$support_dir],
  }

  file { $secret_dir:
    ensure  => directory,
    require => File[$support_dir],
  }

  # Lock down the secrets directory (see the class header and
  # ADR 0016). The guard fails (exit 1) when any Allow ACE for
  # Users / Authenticated Users / Everyone / Guests is present on
  # the directory; children inherit the corrected ACL, and the
  # recursive icacls also repairs pre-existing secret files.
  # Secret files in certificates/deployments require this class
  # (and thus this exec); plugin/deployment secret base
  # directories require the exec explicitly.
  $powershell_exe = 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe'
  $secret_acl_check = "${powershell_exe} -NoProfile -NonInteractive -Command \"\$bad = @('S-1-5-32-545','S-1-5-11','S-1-5-7','S-1-5-32-546'); \$aces = (Get-Acl -LiteralPath '${secret_dir}').Access | Where-Object { \$id = \$_.IdentityReference; try { \$sid = \$id.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { \$sid = [string]\$id.Value }; (\$bad -contains \$sid) -and (\$_.AccessControlType -eq 'Allow') }; if (\$aces) { exit 1 } else { exit 0 }\""
  $secret_acl_command = "${powershell_exe} -NoProfile -NonInteractive -Command \"& 'C:\\Windows\\System32\\icacls.exe' '${secret_dir}' /inheritance:r /remove:g '*S-1-5-32-545' '*S-1-5-11' '*S-1-5-7' '*S-1-5-32-546' /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-18:F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-544:F' /T /C /Q; if (\$LASTEXITCODE -ne 0) { exit \$LASTEXITCODE }\""

  exec { 'win_acme secrets directory ACL':
    command => $secret_acl_command,
    unless  => $secret_acl_check,
    require => File[$secret_dir],
  }

  file { $wrapper_path:
    ensure  => file,
    source  => 'puppet:///modules/win_acme/win-acme-certificate.ps1',
    require => File[$support_dir],
  }
}
