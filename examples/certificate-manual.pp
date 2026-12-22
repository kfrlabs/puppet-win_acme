# Certificate for explicit host names (multiple SANs incl. a
# wildcard), validated into a webroot, exported to the
# LocalMachine\My store plus .pfx and .pem files. Passwords are
# Sensitive: Puppet keeps them out of reports, the helper hands
# them to win-acme at runtime. Prefer supplying them from hashed
# Hiera data (eyaml/ENC) in real deployments.
include win_acme

win_acme::certificate { 'example.com':
  source            => 'manual',
  hosts             => ['example.com', 'www.example.com', '*.example.com'],
  webroot           => 'C:\inetpub\wwwroot',
  validation        => 'filesystem',
  stores            => ['certificatestore', 'pfxfile', 'pemfiles'],
  certificate_store => 'My',
  pfx_path          => 'C:\certificates\pfx',
  pfx_password      => Sensitive('change-me'),
  pem_path          => 'C:\certificates\pem',
  pem_password      => Sensitive('change-me-too'),
  key_acl_read      => ['NT AUTHORITY\NETWORK SERVICE'],
  installations     => [],
}
