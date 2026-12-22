# DNS provider reference used by win_acme::certificate's
# $dns_provider parameter: '<provider-type>/<provider-title>' such
# as 'cloudflare/prod' or 'ovh/client-a'. The provider type selects
# the win_acme::plugin::<type> defined type and the title selects
# one instance of it (the per-client provider account). See
# docs/dns-providers.md.
type Win_acme::DnsProvider = Pattern['\A(cloudflare|azure|rfc2136|ovh|script)/[A-Za-z0-9][A-Za-z0-9._-]*\z']
