# Automatic renewal through the wrapper (retry/backoff, hooks,
# logging, status file) with monitoring thresholds. The daily
# task runs win-acme-renew.ps1; certificates are reported by the
# win_acme_certificates / win_acme_renewal_status facts.
# See docs/renewal-monitoring.md.
class { 'win_acme':
  # Spread fleet renewals across 30 minutes after 03:00.
  scheduled_task_time         => '03:00',
  scheduled_task_random_delay => 'PT30M',
  # Bounded retries for unattended renewal failures.
  renewal_max_attempts        => 3,
  renewal_retry_delay_minutes => 15,
  renewal_log_retention_days  => 90,
  # Monitoring thresholds for the certificate facts.
  certificate_warning_days    => 30,
  certificate_critical_days   => 7,
  # Node-local global hooks (scripts are managed outside Puppet;
  # they read their own credentials on the node).
  renewal_pre_hook            => 'C:\win-acme\hooks\pre-renewal.ps1',
  renewal_post_hook           => 'C:\win-acme\hooks\post-renewal.ps1',
  renewal_post_hook_arguments => '{WacsExitCode} {Attempts} {DurationSeconds}',
}

win_acme::certificate { 'example.com':
  source                         => 'manual',
  hosts                          => ['example.com', 'www.example.com'],
  # Per-certificate hooks: pre runs only when the certificate is
  # due, post only when its thumbprint actually changed.
  pre_renewal_script             => 'C:\win-acme\hooks\pre-example.ps1',
  post_renewal_script            => 'C:\win-acme\hooks\post-example.ps1',
  post_renewal_script_parameters => '{FriendlyName} {CertThumbprint} {CertNotAfter}',
}
