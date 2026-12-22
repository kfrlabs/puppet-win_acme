# Validation plugin used by a win-acme renewal to prove control
# over the requested host names. Mirrors the wacs --validation CLI
# argument. The frozen 0.1.0 values (`selfhosting`, `filesystem`)
# are kept; DNS-01 provider plugins and the remaining HTTP-01
# plugins were added when certificate management was implemented
# (see docs/adr/0012-certificate-resource-implementation.md).
# Provider credentials are never passed as plain values through
# Puppet: the win_acme::plugin::* defined types accept them only as
# Sensitive values (from Hiera-eyaml, a Vault lookup in the control
# repository, or an ENC) and deliver them to win-acme's own secret
# vault / node-local credential files, and only non-secret plugin
# arguments may be given via the certificate resource's
# $validation_options parameter. See docs/dns-providers.md and
# docs/adr/0013-dns-providers.md.
type Win_acme::Validation = Enum[
  'selfhosting', 'filesystem', 'ftp', 'sftp', 'webdav', 'rest',
  'manual', 'script', 'acme-dns', 'azure', 'cloudflare',
  'digitalocean', 'dnsmadeeasy', 'dnsexit', 'dreamhost', 'godaddy',
  'gcpdns', 'infomaniak', 'linode', 'lua', 'ns1', 'rfc2136',
  'route53', 'simply', 'transip', 'alibaba', 'tencent',
]
