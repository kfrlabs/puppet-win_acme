# @summary Deploys the DNS plugin support directories and shipped scripts (private)
#
# @api private
#
# Shared node-local state for the `win_acme::plugin::*` defined
# types: the per-provider manifest directory
# (`<install_dir>\.puppet\plugins\`), the per-provider credential
# directory (`<install_dir>\.puppet\secrets\plugins\`, holding the
# Sensitive credential files written by the providers), the plugin
# ZIP cache (`<install_dir>\.puppet\plugins\.cache\`, retained like
# the main release cache so checksums drive idempotent installs),
# and the shipped OVH DNS script
# (`files/dns-ovh.ps1`, deployed next to the manifests).
#
# This class is private: it is contained lazily by every
# `win_acme::plugin::*` defined type (class inclusion is
# idempotent, so any number of provider instances can rely on it),
# exactly like `win_acme::certificates` for certificates. It also
# contains `win_acme::certificates` so the `.puppet` support and
# secret directories exist before any provider writes into them.
# Operators configure DNS providers through
# `win_acme::plugin::<provider>`, not through this class directly.
# See docs/adr/0013-dns-providers.md.
#
class win_acme::plugins {
  assert_private()

  contain win_acme::certificates # lint:ignore:relative_classname_inclusion

  $install_dir = $win_acme::install_dir
  $plugins_dir = "${win_acme::certificates::support_dir}\\plugins"
  $plugin_secret_dir = "${win_acme::certificates::secret_dir}\\plugins"
  $plugin_cache_dir = "${plugins_dir}\\.cache"
  $ovh_dir = "${plugins_dir}\\ovh"
  $ovh_script_path = "${ovh_dir}\\dns-ovh.ps1"

  file { $plugins_dir:
    ensure  => directory,
    require => File[$win_acme::certificates::support_dir],
  }

  file { $plugin_secret_dir:
    ensure  => directory,
    require => [
      File[$win_acme::certificates::secret_dir],
      Exec['win_acme secrets directory ACL'],
    ],
  }

  file { $plugin_cache_dir:
    ensure  => directory,
    require => File[$plugins_dir],
  }

  file { $ovh_dir:
    ensure  => directory,
    require => File[$plugins_dir],
  }

  # Per-provider manifest and credential base directories. Declared
  # once here (not by the provider defined types) so any number of
  # instances of the same provider can share them without
  # duplicate-resource errors; instances add only their own
  # credential subdirectory below these.
  file { [
      "${plugins_dir}\\cloudflare",
      "${plugins_dir}\\azure",
      "${plugins_dir}\\rfc2136",
      "${plugins_dir}\\script",
    ]:
      ensure  => directory,
      require => File[$plugins_dir],
  }

  file { [
      "${plugin_secret_dir}\\cloudflare",
      "${plugin_secret_dir}\\azure",
      "${plugin_secret_dir}\\rfc2136",
      "${plugin_secret_dir}\\ovh",
      "${plugin_secret_dir}\\script",
    ]:
      ensure  => directory,
      require => File[$plugin_secret_dir],
  }

  file { $ovh_script_path:
    ensure  => file,
    source  => 'puppet:///modules/win_acme/dns-ovh.ps1',
    require => File[$ovh_dir],
  }
}
