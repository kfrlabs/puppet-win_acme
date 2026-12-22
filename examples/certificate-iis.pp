# Certificate for an IIS site: HTTP-01 self-hosted validation,
# stored in the WebHosting store (win-acme default) and bound to
# the site's HTTPS bindings. Renewed daily by the scheduled task
# managed by the win_acme class.
include win_acme

win_acme::certificate { 'example.com':
  source => 'iis',
  hosts  => ['example.com', 'www.example.com'],
  # site_id => 1, # uncomment to scope by IIS site instead of hosts
}
