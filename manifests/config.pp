# @summary Manages the win-acme settings.json configuration file
#
# @api private
#
# Renders `settings.json` from the EPP template in
# templates/settings.json.epp. Only the settings exposed as
# parameters of the top-level `win_acme` class are managed; all other
# win-acme settings keep their upstream defaults. All string values
# are JSON-encoded in Puppet code (`stdlib::to_json`) so quotes or backslashes
# in parameter values cannot break the rendered JSON. This class is
# private: configure the module through the top-level `win_acme` class.
#
class win_acme::config {
  assert_private()

  $settings_file = "${win_acme::install_dir}\\settings.json"
  $notification_receivers = if $win_acme::account_email {
    [$win_acme::account_email]
  } else {
    []
  }

  # Keep this formula in sync with
  # win_acme::certificates::$secrets_json_path: the certificate
  # helper materializes DNS provider credentials into exactly the
  # vault file win-acme is configured to read here.
  $secrets_json_path = "${win_acme::install_dir}\\.puppet\\secrets\\win-acme-secrets.json"

  file { $settings_file:
    ensure  => file,
    content => epp('win_acme/settings.json.epp', {
      'client_name_json'               => stdlib::to_json($win_acme::client_name),
      'acme_server_json'               => stdlib::to_json($win_acme::acme_server_url),
      'acme_server_test_json'          => stdlib::to_json($win_acme::acme_server_test_url),
      'proxy_url_json'                 => stdlib::to_json(pick($win_acme::proxy_url, '[System]')),
      'version_check'                  => $win_acme::version_check,
      'renewal_days'                   => $win_acme::renewal_days,
      'rsa_key_bits'                   => $win_acme::rsa_key_bits,
      'ec_curve_json'                  => stdlib::to_json($win_acme::ec_curve),
      'private_key_exportable'         => $win_acme::private_key_exportable,
      'notification_receivers_json'    => stdlib::to_json($notification_receivers),
      'dns_prevalidate'                => $win_acme::dns_prevalidate,
      'dns_prevalidate_retry_count'    => $win_acme::dns_prevalidate_retry_count,
      'dns_prevalidate_retry_interval' => $win_acme::dns_prevalidate_retry_interval,
      'dns_servers_json'               => stdlib::to_json($win_acme::dns_servers),
      'script_timeout'                 => $win_acme::script_timeout,
      'secrets_json_path_json'         => stdlib::to_json($secrets_json_path),
    }),
  }
}
