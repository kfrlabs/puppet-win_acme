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
      # The puppetlabs/scheduled_task type exposes triggers (incl.
      # random_delay, compatibility >= 2) but no restart/time-limit
      # settings; retries, locking, logging and hooks therefore
      # live in the renewal wrapper (win_acme::renewal), which the
      # task invokes by default. $scheduled_task_use_wrapper =>
      # false restores the bare `wacs.exe --renew` task.
      $use_wrapper = $win_acme::scheduled_task_use_wrapper
      # Keep this formula in sync with win_acme::renewal::$wrapper_path:
      # this class is evaluated before win_acme::renewal is contained
      # (see win_acme::config for the same pattern), so the class
      # variable is not available here yet.
      $wrapper_path = if $use_wrapper { "${install_dir}\\.puppet\\win-acme-renew.ps1" } else { undef }
      $powershell_exe = 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe'
      $task_command = if $use_wrapper { $powershell_exe } else { $wacs_exe }
      $task_arguments = if $use_wrapper {
        "-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File \"${wrapper_path}\""
      } else {
        '--renew'
      }
      $task_description = if $use_wrapper {
        'win-acme unattended renewal via win-acme-renew.ps1 (retries, hooks, logging; managed by Puppet win_acme module)'
      } else {
        'win-acme unattended renewal (managed by Puppet win_acme module)'
      }
      $random_delay_part = if $win_acme::scheduled_task_random_delay {
        { 'random_delay' => $win_acme::scheduled_task_random_delay }
      } else {
        {}
      }
      $task_trigger = {
        'schedule'   => 'daily',
        'every'      => 1,
        'start_time' => $win_acme::scheduled_task_time,
      } + $random_delay_part
      $wrapper_require = if $use_wrapper {[File[$wrapper_path]] } else {[] }
      $base_require = if $archive_resource {[$archive_resource] } else {[] }
      $task_require = $base_require + $wrapper_require
      # random_delay needs task scheduler compatibility >= 2;
      # only pin it then, so the default task keeps its
      # provider-default compatibility level.
      $task_compatibility = if $win_acme::scheduled_task_random_delay { 4 } else { undef }

      scheduled_task { $scheduled_task_name:
        ensure        => present,
        enabled       => $win_acme::scheduled_task_enabled,
        command       => $task_command,
        arguments     => $task_arguments,
        description   => $task_description,
        trigger       => $task_trigger,
        compatibility => $task_compatibility,
        require       => $task_require,
      }
    }
  }
}
