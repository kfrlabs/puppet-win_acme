# RDS deployment: assign the (renewed) certificate to the RD
# Gateway and RD Web Access roles with Set-RDCertificate.
# Requires the RDMgmt cmdlets in the agent session.
include win_acme

win_acme::certificate { 'rds.example.com':
  source      => 'manual',
  hosts       => ['rds.example.com'],
  deployments => ['rds/farm'],
}

win_acme::deployment::rds { 'farm':
  certificate_friendly_name => 'rds.example.com',
  roles                     => ['RDGateway', 'RDWebAccess'],
}
