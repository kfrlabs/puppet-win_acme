# Wildcard certificate validated with DNS-01 through a custom
# PowerShell DNS script (the generic script provider). The script
# is managed on the node outside Puppet; it receives the usual
# win-acme {Identifier}/{RecordName}/{Token} arguments and reads
# its credentials from the credential directory Puppet populates
# ({CredentialDir} placeholder) or from the win-acme vault
# ({vault://json/...} placeholder). Credentials are Sensitive.
# See docs/dns-providers.md for the script contract.
include win_acme

win_acme::plugin::script { 'custom-dns':
  script      => 'C:\win-acme\dns.ps1',
  credentials => {
    'api-token' => Sensitive('eyaml:...'), # from ENC/Hiera, not literally
  },
}

win_acme::certificate { 'example.com':
  source          => 'manual',
  hosts           => ['example.com', '*.example.com'],
  validation      => 'script',
  validation_mode => 'dns-01',
  dns_provider    => 'script/custom-dns',
  installations   => [],
}
