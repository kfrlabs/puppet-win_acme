# Testing declaration: Let's Encrypt staging (no rate-limit risk),
# custom install directory, renewal scheduled task at 03:30.
class { 'win_acme':
  acme_server         => 'letsencrypt-staging',
  account_email       => 'acme-admin@example.com',
  install_dir         => 'C:\Program Files\win-acme-staging',
  scheduled_task_time => '03:30',
}
