# @summary Manages the win-acme settings.json configuration file
#
# @api private
#
# Renders `settings.json` from the EPP template in
# templates/settings.json.epp. Only the settings exposed as
# parameters of the top-level `win_acme` class are managed; all other
# win-acme settings keep their upstream defaults. This class is
# private: configure the module through the top-level `win_acme` class.
#
class win_acme::config {
  assert_private()

  $settings_file = "${win_acme::install_dir}\\settings.json"
  $proxy_url_json = to_json(pick($win_acme::proxy_url, '[System]'))

  file { $settings_file:
    ensure  => file,
    content => epp('win_acme/settings.json.epp', {
      'client_name'    => $win_acme::client_name,
      'acme_server'    => $win_acme::acme_server,
      'proxy_url_json' => $proxy_url_json,
    }),
  }
}
