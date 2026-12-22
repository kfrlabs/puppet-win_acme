# Wildcard certificate validated with DNS-01 through OVH. There
# is no native win-acme OVH plugin (verified against win-acme
# 2.4.1), so this uses the shipped PowerShell OVH script
# (files/dns-ovh.ps1) via win-acme's script validation plugin.
# All three credentials are Sensitive (from Hiera-eyaml/Vault);
# limit the OVH application to GET/POST/DELETE /domain/zone/*.
# See docs/dns-providers.md.
include win_acme

win_acme::plugin::ovh { 'prod':
  application_key    => Sensitive('eyaml:...'),
  application_secret => Sensitive('eyaml:...'),
  consumer_key       => Sensitive('eyaml:...'),
}

win_acme::certificate { 'example.com':
  source          => 'manual',
  hosts           => ['example.com', '*.example.com'],
  validation      => 'script',
  validation_mode => 'dns-01',
  dns_provider    => 'ovh/prod',
  installations   => [],
}
