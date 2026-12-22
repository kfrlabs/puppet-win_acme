# Wildcard certificate validated with DNS-01 through the Azure
# DNS provider (service principal with the DNS Zone Contributor
# role scoped to the hosted zone). The client secret is Sensitive
# (from Hiera-eyaml/Vault on the control side). On Azure VMs,
# prefer auth_mode => 'managed_identity' (no secret at all).
# See docs/dns-providers.md.
include win_acme

win_acme::plugin::azure { 'prod':
  subscription_id => '11111111-2222-3333-4444-555555555555',
  tenant_id       => 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
  client_id       => '99999999-8888-7777-6666-555555555555',
  client_secret   => Sensitive('eyaml:...'), # from ENC/Hiera, not literally
  hosted_zone     => 'example.com',
}

win_acme::certificate { 'example.com':
  source          => 'manual',
  hosts           => ['example.com', '*.example.com'],
  validation      => 'azure',
  validation_mode => 'dns-01',
  dns_provider    => 'azure/prod',
  installations   => [],
}
