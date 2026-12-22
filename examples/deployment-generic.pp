# Generic certificate deployment: copy a certificate to an
# additional store, export PFX/PEM, set private-key ACLs and
# run pre/post hooks - triggered by Puppet runs and by every
# scheduled renewal of the referenced certificate.
include win_acme

win_acme::certificate { 'example.com':
  source      => 'manual',
  hosts       => ['example.com', 'www.example.com'],
  deployments => ['generic/files'],
}

win_acme::deployment { 'files':
  certificate_friendly_name => 'example.com',
  stores                    => ['LocalMachine\\WebHosting'],
  key_acl_read              => ['NT AUTHORITY\\NETWORK SERVICE'],
  pfx_path                  => 'C:\\certificates\\pfx',
  pfx_filename              => 'example',
  pfx_password              => Sensitive('change-me'), # from ENC/Hiera, not literally
  pem_path                  => 'C:\\certificates\\pem',
  pem_password              => Sensitive('change-me-too'),
  pre_hook                  => 'C:\\win-acme\\hooks\\pre-deploy.ps1',
  post_hook                 => 'C:\\win-acme\\hooks\\post-deploy.ps1',
}
