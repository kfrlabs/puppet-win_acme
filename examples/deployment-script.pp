# Custom script deployment for a third-party application:
# the engine exports a PFX, then runs the application's own
# import script with the new thumbprint and its credential
# directory (files written from Sensitive values).
include win_acme

win_acme::certificate { 'app.example.com':
  source      => 'manual',
  hosts       => ['app.example.com'],
  deployments => ['script/app'],
}

win_acme::deployment::script { 'app':
  certificate_friendly_name => 'app.example.com',
  script                    => 'C:\\apps\\app\\import-cert.ps1',
  script_arguments          => '-Thumbprint {Thumbprint} -Pfx {PfxPath} -CredentialDir {CredentialDir}',
  pfx_path                  => 'C:\\apps\\app\\certs',
  pfx_password              => Sensitive('change-me'), # from ENC/Hiera, not literally
  credentials               => {
    'api-token' => Sensitive('eyaml:...'),
  },
}
