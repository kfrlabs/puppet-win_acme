# @summary Deploys the renewal wrapper and monitoring data source (private)
#
# @api private
#
# Node-local renewal automation state for unattended
# `wacs.exe --renew` runs (see docs/renewal-monitoring.md and
# docs/adr/0015-renewal-wrapper-monitoring-facts.md):
#
# * the renewal wrapper (`files/win-acme-renew.ps1`, deployed to
#   `<install_dir>\.puppet\win-acme-renew.ps1`), which the managed
#   scheduled task invokes when `$win_acme::scheduled_task_use_wrapper`
#   is true: single-instance lock, bounded retries with backoff,
#   global + per-certificate pre/post renewal hooks, timestamped
#   logs and a machine-readable `status.json`;
# * the secret-free wrapper configuration
#   (`.puppet\renewal\renewal-config.json`: wacs path, state/log/
#   status locations, retry/backoff/retention settings, warning/
#   critical expiry thresholds and node-local hook paths -
#   epochs, paths and counts only, never credentials);
# * the certificate facts data source
#   (`files/win-acme-facts.ps1`, deployed next to the wrapper and
#   invoked by the `win_acme_certificates` Facter fact): it reads
#   the per-certificate desired-state files and reports public
#   certificate data only (subject, SANs, issuer, validity,
#   thumbprint, status) - never private-key material.
#
# The wrapper owns everything under `.puppet\renewal\logs\` and
# the `status.json`/`renewal.lock` files at runtime; Puppet
# manages only the directories and the static config.
#
# This class is private: it is contained by the `win_acme` class
# on present nodes. Operators configure renewal behaviour
# through `win_acme` class parameters and
# `win_acme::certificate` hook parameters, not here directly.
#
class win_acme::renewal {
  assert_private()

  contain win_acme::certificates # lint:ignore:relative_classname_inclusion

  $install_dir = $win_acme::install_dir
  $support_dir = $win_acme::certificates::support_dir
  $renewal_dir = "${support_dir}\\renewal"
  $log_dir = "${renewal_dir}\\logs"
  $wrapper_path = "${support_dir}\\win-acme-renew.ps1"
  $facts_script_path = "${support_dir}\\win-acme-facts.ps1"
  $config_path = "${renewal_dir}\\renewal-config.json"
  $status_path = "${renewal_dir}\\status.json"

  file { $renewal_dir:
    ensure  => directory,
    require => File[$support_dir],
  }

  file { $log_dir:
    ensure  => directory,
    require => File[$renewal_dir],
  }

  file { $wrapper_path:
    ensure  => file,
    source  => 'puppet:///modules/win_acme/win-acme-renew.ps1',
    require => File[$support_dir],
  }

  file { $facts_script_path:
    ensure  => file,
    source  => 'puppet:///modules/win_acme/win-acme-facts.ps1',
    require => File[$support_dir],
  }

  # Secret-free wrapper configuration. Hook paths/arguments are
  # node-local references only (operators must never put
  # credentials in hook arguments - the hooks read their own
  # secrets on the node).
  file { $config_path:
    ensure  => file,
    content => stdlib::to_json({
      'wacs_exe'            => "${install_dir}\\wacs.exe",
      'state_dir'           => $win_acme::certificates::state_dir,
      'renewal_dir'         => $renewal_dir,
      'log_dir'             => $log_dir,
      'status_path'         => $status_path,
      'renewal_days'        => $win_acme::renewal_days,
      'max_attempts'        => $win_acme::renewal_max_attempts,
      'retry_delay_minutes' => $win_acme::renewal_retry_delay_minutes,
      'log_retention_days'  => $win_acme::renewal_log_retention_days,
      'warning_days'        => $win_acme::certificate_warning_days,
      'critical_days'       => $win_acme::certificate_critical_days,
      'pre_hook'            => $win_acme::renewal_pre_hook,
      'pre_hook_arguments'  => $win_acme::renewal_pre_hook_arguments,
      'post_hook'           => $win_acme::renewal_post_hook,
      'post_hook_arguments' => $win_acme::renewal_post_hook_arguments,
    }),
    require => File[$renewal_dir],
  }
}
