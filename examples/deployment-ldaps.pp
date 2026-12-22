# LDAPS deployment: install the (renewed) certificate into
# LocalMachine\My for AD DS, verifying the Server
# Authentication EKU and the SAN DNS name the DC is reached
# by. AD DS picks the certificate up without a restart.
include win_acme

win_acme::certificate { 'dc01.example.com':
  source      => 'manual',
  hosts       => ['dc01.example.com'],
  deployments => ['ldaps/dc01'],
}

win_acme::deployment::ldaps { 'dc01':
  certificate_friendly_name => 'dc01.example.com',
  dns_name                  => 'dc01.example.com',
}
