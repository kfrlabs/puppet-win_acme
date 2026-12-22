# Offline/mirror declaration: download the pinned release asset from
# an internal HTTPS artifact mirror. The SHA-256 checksum is mandatory
# and is verified before extraction; a mismatched or corrupt package
# fails the run without touching the existing installation.
class { 'win_acme':
  download_url => 'https://artifacts.example.com/win-acme/v2.4.1.2444/win-acme.v2.4.1.2444.x64.pluggable.zip',
  checksum     => '2faa095ea5264191a219b6935d56e59e2ef6153ab651d919e009ecfe72371630',
}
