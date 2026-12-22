# Download URL for a win-acme release asset.
# Only TLS-protected transports are accepted: `https://` for artifact
# mirrors (and the official GitHub releases), or `puppet://` for assets
# served by the Puppet master/file server. Plain `http://` and `ftp://`
# sources are rejected so a downgraded transport cannot silently replace
# the checksum-verified upstream package.
type Win_acme::DownloadUrl = Pattern['\A(https|puppet)://\S+\z']
