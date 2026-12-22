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

  file { $support_dir:
    ensure => directory,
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
