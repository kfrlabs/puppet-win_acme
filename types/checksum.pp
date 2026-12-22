# SHA-256 checksum (hexadecimal) of a win-acme release asset.
# The archive resource verifies the downloaded ZIP against this digest
# before extraction; anything that is not exactly 64 hex characters is
# rejected at catalog compilation time.
type Win_acme::Checksum = Pattern['\A[0-9a-fA-F]{64}\z']
