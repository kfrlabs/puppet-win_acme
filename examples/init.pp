# Minimal production declaration: pinned default release, Let's
# Encrypt production, daily renewal task managed by the module.
class { 'win_acme':
  version       => '2.4.1.2444',
  acme_server   => 'letsencrypt',
  account_email => 'acme-admin@example.com',
}
