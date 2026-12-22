# Validation plugin used by a win-acme renewal to prove control
# over the requested host names. Mirrors the wacs --validation CLI
# argument. The frozen 0.1.0 values (`selfhosting`, `filesystem`)
# are kept; DNS-01 provider plugins and the remaining HTTP-01
# plugins were added when certificate management was implemented
# (see docs/adr/0012-certificate-resource-implementation.md).
# Provider credentials are never passed through Puppet: plugins
# read them from node-local files or scripts, and only non-secret
# plugin arguments may be given via the certificate resource's
# $validation_options parameter.
type Win_acme::Validation = Enum[
  'selfhosting', 'filesystem', 'ftp', 'sftp', 'webdav', 'rest',
  'manual', 'script', 'acme-dns', 'azure', 'cloudflare',
  'digitalocean', 'dnsmadeeasy', 'dnsexit', 'dreamhost', 'godaddy',
  'gcpdns', 'infomaniak', 'linode', 'lua', 'ns1', 'route53',
  'simply', 'transip', 'alibaba', 'tencent',
]
