# @summary Installs and configures win-acme (wacs), a Windows ACMEv2 client
#
# @description
#   Installs and configures win-acme (wacs), a Windows ACMEv2 client
#   for Let's Encrypt and other ACMEv2 services, on supported Windows
#   Server versions.
#
#   This initial release installs the client and manages its
#   `settings.json` configuration file. Certificate and renewal
#   management (`win_acme::certificate`) is designed but not yet
#   implemented; see docs/adr/0006-certificate-resource-design.md.
#
# @example Declaring the class with defaults
#   include win_acme
#
# @example Pinning a version and ACME server
#   class { 'win_acme':
#     version     => '2.4.1.2444',
#     arch        => 'x64',
#     acme_server => 'https://acme-v02.api.letsencrypt.org/',
#   }
#
# @example Installing from an internal mirror
#   class { 'win_acme':
#     download_url => 'https://artifacts.example.com/win-acme/v2.4.1.2444/win-acme.v2.4.1.2444.x64.pluggable.zip',
#     checksum     => '2faa095ea5264191a219b6935d56e59e2ef6153ab651d919e009ecfe72371630',
#   }
#
# @param ensure
#   Whether win-acme should be installed (`present`) or removed
#   (`absent`). When `absent`, the install directory (including
#   `settings.json` managed by this module) is removed recursively.
# @param version
#   Full win-acme build version to install, including the upstream
#   build number, for example `2.4.1.2444`. Must be a version with a
#   known download URL and checksum (see `win_acme::releases` in
#   `data/common.yaml`), unless $download_url and $checksum are given.
# @param arch
#   CPU architecture of the win-acme release asset to install.
# @param install_dir
#   Directory win-acme is installed into. The upstream recommendation
#   is a non-temporary directory below `%programfiles%`; the scheduled
#   renewal task created by win-acme itself runs `wacs.exe` from here.
# @param download_url
#   Optional override for the release asset URL, for example for an
#   internal artifact mirror. When set, $checksum must also be set.
#   Takes precedence over the URL from the `win_acme::releases` table.
# @param checksum
#   Optional SHA-256 checksum (64 hex characters) of the release asset.
#   Required when $download_url is set or when $version/$arch is not in
#   the `win_acme::releases` table. Takes precedence over the table.
# @param acme_server
#   Default ACMEv2 endpoint written to `settings.json` as
#   `ACME.DefaultBaseUri`. Defaults to Let's Encrypt. Note that
#   win-acme 2.4.x upstream defaults new installations to ZeroSSL;
#   this module deliberately keeps Let's Encrypt as the explicit
#   default (see docs/adr/0004-install-source.md).
# @param client_name
#   win-acme client name written to `settings.json` as
#   `Client.ClientName`. It is part of the default configuration path
#   (`%programdata%\<ClientName>\<BaseUri>`) where win-acme stores
#   renewal state, so changing it on an existing installation selects
#   a different (empty) renewal store.
# @param proxy_url
#   Proxy URL written to `settings.json` as `Proxy.Url`. When `undef`
#   (the default) the template renders the win-acme default
#   `[System]`, i.e. the system proxy configuration is used.
# @param manage_install
#   Whether to manage the win-acme installation (download and
#   extraction of the release asset). Set to `false` when the client
#   is installed outside Puppet, for example for tests.
# @param manage_config
#   Whether to manage `settings.json` in $install_dir.
#
class win_acme (
  Enum['present', 'absent'] $ensure = 'present',
  Win_acme::Version $version = '2.4.1.2444',
  Win_acme::Arch $arch = 'x64',
  Stdlib::Windowspath $install_dir = 'C:\Program Files\win-acme',
  Optional[String[1]] $download_url = undef,
  Optional[String[1]] $checksum = undef,
  String[1] $acme_server = 'https://acme-v02.api.letsencrypt.org/',
  String[1] $client_name = 'win-acme',
  Optional[String[1]] $proxy_url = undef,
  Boolean $manage_install = true,
  Boolean $manage_config = true,
) {
  if $facts['os']['family'] != 'Windows' {
    fail("win_acme only supports Windows (got os.family=${facts['os']['family']})")
  }

  if $manage_install {
    contain win_acme::install # lint:ignore:relative_classname_inclusion
  }

  if $manage_config and $ensure == 'present' {
    contain win_acme::config # lint:ignore:relative_classname_inclusion
    if $manage_install {
      Class['win_acme::install'] -> Class['win_acme::config']
    }
  }
}
