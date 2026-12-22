# Wildcard certificate validated with DNS-01 through the
# Cloudflare provider. The API token is Sensitive (supply it from
# Hiera-eyaml or a Vault lookup in the control repository - never
# as a literal) and is scoped to Zone DNS Edit + Zone Read. See
# docs/dns-providers.md.
include win_acme

win_acme::plugin::cloudflare { 'prod':
  api_token => Sensitive('eyaml:...'), # from ENC/Hiera, not literally
}

win_acme::certificate { 'example.com':
  source          => 'manual',
  hosts           => ['example.com', '*.example.com'],
  validation      => 'cloudflare',
  validation_mode => 'dns-01',
  dns_provider    => 'cloudflare/prod',
  installations   => [],
}
