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

  file { $wrapper_path:
    ensure  => file,
    source  => 'puppet:///modules/win_acme/win-acme-certificate.ps1',
    require => File[$support_dir],
  }
}
