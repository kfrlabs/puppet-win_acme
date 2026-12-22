# CPU architecture of the win-acme release asset to install.
# Matches the architecture suffixes used by upstream win-acme release assets:
# win-acme.v<version>.<arch>.pluggable.zip
type Win_acme::Arch = Enum['x64', 'x86', 'arm64']
