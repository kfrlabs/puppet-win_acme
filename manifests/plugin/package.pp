# @summary Deploys one separate-download win-acme DNS plugin ZIP (private)
#
# @api private
#
# Win-acme's DNS provider plugins for Cloudflare, Azure DNS and
# RFC2136 are separate downloads (the "pluggable" model): one ZIP
# per provider and win-acme version, architecture independent,
# whose DLLs must sit next to `wacs.exe`. This private defined
# type resolves the URL/checksum for the `$win_acme::version` in
# use from `win_acme::plugin_releases` (data/common.yaml, verified
# SHA-256 digests - see docs/adr/0013-dns-providers.md), downloads
# the ZIP into the retained plugin cache and extracts it into the
# install directory, exactly like `win_acme::install` does for the
# main release. Explicit `$plugin_download_url` + `$plugin_checksum`
# override the table (for win-acme versions the module does not
# know yet); a custom URL without a checksum fails compilation,
# and an unknown version without overrides fails loudly instead of
# silently deploying nothing.
#
# The title is the provider name (`cloudflare`, `azure` or
# `rfc2136`), so the package is a per-node singleton shared by
# every instance of that provider. Declared only by the native
# `win_acme::plugin::*` defined types while they are present;
# removing a provider instance deliberately leaves the shared DLLs
# in place (they are inert without a renewal referencing them).
#
# @param plugin_download_url
#   Optional override for the plugin ZIP URL. Must be an
#   `https://` (or trusted `puppet://`) URL and requires
#   $plugin_checksum.
# @param plugin_checksum
#   Optional SHA-256 checksum (64 hex characters) of the plugin
#   ZIP. Required when $plugin_download_url is set; normalized to
#   lowercase.
#
define win_acme::plugin::package (
  Optional[Win_acme::DownloadUrl] $plugin_download_url = undef,
  Optional[Win_acme::Checksum] $plugin_checksum = undef,
) {
  assert_private()

  if $plugin_download_url and !$plugin_checksum {
    fail("win_acme::plugin::package[${title}]: \$plugin_download_url requires \$plugin_checksum to be set explicitly; refusing to reuse a known-release checksum for a custom URL.")
  }

  contain win_acme::plugins # lint:ignore:relative_classname_inclusion

  $releases = lookup('win_acme::plugin_releases', Hash, 'first', {})

  $release = if $win_acme::version in $releases {
    $by_provider = $releases[$win_acme::version]
    if $title in $by_provider {
      $by_provider[$title]
    } else {
      undef
    }
  } else {
    undef
  }

  $release_url = if $release { $release['url'] } else { undef }
  $release_checksum = if $release { $release['checksum'] } else { undef }

  $download_url = if $plugin_download_url { $plugin_download_url } else { $release_url }
  $raw_checksum = if $plugin_checksum {
    $plugin_checksum
  } elsif $release_checksum {
    $release_checksum
  } else {
    undef
  }
  $checksum = if $raw_checksum { downcase($raw_checksum) } else { undef }

  if !$download_url or !$checksum {
    fail("win_acme::plugin::package[${title}]: no known download URL/checksum for the '${title}' plugin of win-acme version '${win_acme::version}'. Set \$plugin_download_url and \$plugin_checksum, or add the release to win_acme::plugin_releases in data/common.yaml.")
  }

  if $checksum !~ /^[0-9a-f]{64}$/ {
    fail("win_acme::plugin::package[${title}]: checksum for the '${title}' plugin is not a SHA-256 digest (64 hex characters); refusing to install an unverified package.")
  }

  $archive_path = "${win_acme::plugins::plugin_cache_dir}\\${title}.zip"

  archive { $archive_path:
    ensure          => present,
    source          => $download_url,
    checksum        => $checksum,
    checksum_type   => 'sha256',
    checksum_verify => true,
    extract         => true,
    extract_path    => $win_acme::install_dir,
    cleanup         => false,
    require         => File[$win_acme::plugins::plugin_cache_dir],
  }
}
