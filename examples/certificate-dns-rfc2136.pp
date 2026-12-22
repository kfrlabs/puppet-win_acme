# Wildcard certificate validated with DNS-01 through RFC2136
# dynamic DNS updates (TSIG-signed) against an internal
# authoritative server. The TSIG secret is Sensitive and
# Base64-encoded; scope the key on the server to the zones (and
# _acme-challenge names) it must update. See docs/dns-providers.md.
include win_acme

win_acme::plugin::rfc2136 { 'internal':
  server_host     => 'ns1.internal.example.com',
  tsig_key_name   => 'win-acme-prod',
  tsig_key_secret => Sensitive('eyaml:...'), # Base64, from ENC/Hiera
}

win_acme::certificate { 'example.com':
  source          => 'manual',
  hosts           => ['example.com', '*.example.com'],
  validation      => 'rfc2136',
  validation_mode => 'dns-01',
  dns_provider    => 'rfc2136/internal',
  installations   => [],
}
