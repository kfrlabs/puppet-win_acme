# Exchange Server deployment: enable the (renewed) certificate
# for IIS and SMTP with Enable-ExchangeCertificate. Requires
# the Exchange cmdlets in the agent session on an Exchange
# server.
include win_acme

win_acme::certificate { 'mail.example.com':
  source      => 'manual',
  hosts       => ['mail.example.com', 'autodiscover.example.com'],
  deployments => ['exchange/mail'],
}

win_acme::deployment::exchange { 'mail':
  certificate_friendly_name => 'mail.example.com',
  services                  => ['IIS', 'SMTP'],
}
