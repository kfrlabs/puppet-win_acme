# Wildcard certificate validated with DNS-01 through a node-local
# script (the script owns the DNS provider credentials; Puppet
# never sees them). Tested against the Let's Encrypt staging
# environment - remove $acme_server for production issuance.
class { 'win_acme':
  acme_server   => 'letsencrypt-staging',
  account_email => 'acme-admin@example.com',
}

win_acme::certificate { 'example.com':
  source             => 'manual',
  hosts              => ['example.com', '*.example.com'],
  validation         => 'script',
  validation_mode    => 'dns-01',
  validation_options => {
    'dnsscript' => 'C:\win-acme\dns.cmd',
  },
  installations      => [],
}
