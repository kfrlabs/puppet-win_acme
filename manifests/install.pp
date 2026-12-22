# @summary Installs win-acme from the upstream release archive
#
# @api private
#
# Downloads the win-acme release ZIP (verified against its SHA-256
# checksum) and extracts it into $win_acme::install_dir using the
# puppet/archive module. This class is private: configure the module
# through the top-level `win_acme` class.
#
class win_acme::install {
  assert_private()

  $install_dir = $win_acme::install_dir

  if $win_acme::ensure == 'absent' {
    file { $install_dir:
      ensure  => absent,
      recurse => true,
      force   => true,
    }
  } else {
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
    $checksum = if $win_acme::checksum { $win_acme::checksum } else { $release_checksum }

    if !$download_url or !$checksum {
      fail("win_acme: no known download URL/checksum for win-acme version '${win_acme::version}' (${win_acme::arch}). Set \$download_url and \$checksum, or add the release to win_acme::releases in data/common.yaml.")
    }

    file { $install_dir:
      ensure => directory,
    }

    archive { "${install_dir}\\win-acme-v${win_acme::version}-${win_acme::arch}.zip":
      ensure          => present,
      source          => $download_url,
      checksum        => $checksum,
      checksum_type   => 'sha256',
      extract         => true,
      extract_path    => $install_dir,
      extract_command => "powershell.exe -NoProfile -NonInteractive -Command \"Expand-Archive -LiteralPath '%SOURCE%' -DestinationPath '%DESTINATION%' -Force\"",
      cleanup         => true,
      require         => File[$install_dir],
    }
  }
}
