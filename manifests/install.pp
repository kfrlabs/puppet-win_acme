# @summary Installs win-acme from the upstream release archive
#
# @api private
#
# Downloads the win-acme release ZIP (verified against its SHA-256
# checksum before extraction) into `<install_dir>\.cache\win-acme.zip`
# and extracts it into $win_acme::install_dir using the puppet/archive
# module. The ZIP is deliberately retained (`cleanup => false`): the
# archive resource is then present exactly when the cached file's
# checksum matches the catalog, which makes steady-state runs no-ops
# and turns a version/checksum change (upgrade *or* downgrade) into a
# verified re-download and re-extraction. Extraction never touches
# `settings.json` or win-acme's `%programdata%` state — the release
# ZIP contains `settings_default.json`, not `settings.json`.
#
# Extraction uses the puppet/archive provider's built-in Windows
# PowerShell extraction (per-entry overwrite into the extract path).
# A custom `extract_command` is deliberately not set: the provider
# only substitutes a `%s` placeholder (or appends the quoted source
# path) and runs with the extract path as working directory, so
# literal `%SOURCE%`/`%DESTINATION%` placeholders would silently
# extract nothing (see docs/adr/0010).
#
# Also manages the daily `wacs.exe --renew` scheduled task required
# for unattended renewals (see docs/adr/0010). This class is private:
# configure the module through the top-level `win_acme` class.
#
class win_acme::install {
  assert_private()

  $install_dir = $win_acme::install_dir
  $cache_dir = "${install_dir}\\.cache"
  $archive_path = "${cache_dir}\\win-acme.zip"
  $wacs_exe = "${install_dir}\\wacs.exe"
  $scheduled_task_name = pick($win_acme::scheduled_task_name, "${win_acme::client_name} renewal")

  if $win_acme::ensure == 'absent' {
    $task_before_dir = if $win_acme::manage_scheduled_task {
      Scheduled_task[$scheduled_task_name]
    } else {
      undef
    }

    if $win_acme::manage_scheduled_task {
      scheduled_task { $scheduled_task_name:
        ensure => absent,
      }
    }

    file { $install_dir:
      ensure  => absent,
      recurse => true,
      force   => true,
      require => $task_before_dir,
    }
  } else {
    $archive_resource = if $win_acme::manage_install {
      Archive[$archive_path]
    } else {
      undef
    }

    if $win_acme::manage_install {
      if $win_acme::download_url and !$win_acme::checksum {
        fail('win_acme: $download_url requires $checksum to be set explicitly; refusing to reuse a known-release checksum for a custom URL.')
      }

      $releases = lookup('win_acme::releases', Hash, 'first', {})

      $release = if $win_acme::version in $releases {
        $by_arch = $releases[$win_acme::version]
        if $win_acme::arch in $by_arch {
          $by_arch[$win_acme::arch]
        } else {
          undef
        }
      } else {
        undef
      }

      $release_url = if $release { $release['url'] } else { undef }
      $release_checksum = if $release { $release['checksum'] } else { undef }

      $download_url = if $win_acme::download_url { $win_acme::download_url } else { $release_url }
      $raw_checksum = if $win_acme::checksum {
        $win_acme::checksum
      } elsif $release_checksum {
        $release_checksum
      } else {
        undef
      }
      $checksum = if $raw_checksum { downcase($raw_checksum) } else { undef }

      if !$download_url or !$checksum {
        fail("win_acme: no known download URL/checksum for win-acme version '${win_acme::version}' (${win_acme::arch}). Set \$download_url and \$checksum, or add the release to win_acme::releases in data/common.yaml.")
      }

      if $checksum !~ /^[0-9a-f]{64}$/ {
        fail("win_acme: checksum for win-acme version '${win_acme::version}' (${win_acme::arch}) is not a SHA-256 digest (64 hex characters); refusing to install an unverified package.")
      }

      file { $install_dir:
        ensure => directory,
      }

      file { $cache_dir:
        ensure  => directory,
        require => File[$install_dir],
      }

      archive { $archive_path:
        ensure          => present,
        source          => $download_url,
        checksum        => $checksum,
        checksum_type   => 'sha256',
        checksum_verify => true,
        extract         => true,
        extract_path    => $install_dir,
        cleanup         => false,
        require         => File[$cache_dir],
      }

      file { "${install_dir}\\.win-acme-installed":
        ensure  => file,
        content => "version=${win_acme::version}\narch=${win_acme::arch}\nsource=${download_url}\nsha256=${checksum}\n",
        require => Archive[$archive_path],
      }
    }

    if $win_acme::manage_scheduled_task {
      scheduled_task { $scheduled_task_name:
        ensure      => present,
        enabled     => true,
        command     => $wacs_exe,
        arguments   => '--renew',
        description => 'win-acme unattended renewal (managed by Puppet win_acme module)',
        trigger     => {
          'schedule'   => 'daily',
          'every'      => 1,
          'start_time' => $win_acme::scheduled_task_time,
        },
        require     => $archive_resource,
      }
    }
  }
}
