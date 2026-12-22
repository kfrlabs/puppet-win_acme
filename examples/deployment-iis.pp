# IIS deployment: point an explicit HTTPS binding (site,
# host header, port, SNI) at the certificate, grant the app
# pool identity key read access, and recycle the pool only
# when something actually changed.
include win_acme

win_acme::certificate { 'example.com':
  source      => 'manual',
  hosts       => ['example.com', 'www.example.com'],
  deployments => ['iis/web'],
}

win_acme::deployment::iis { 'web':
  certificate_friendly_name => 'example.com',
  site_name                 => 'Default Web Site',
  host_header               => 'example.com',
  app_pool_name             => 'DefaultAppPool',
  recycle_app_pool          => 'on_change',
}
