# Store plugin used by a win-acme renewal to save the issued
# certificate. Mirrors the wacs --store CLI argument; several
# plugins may be combined in one renewal. The `keyvault` plugin is
# deliberately not listed: it needs cloud credentials in the
# renewal arguments, which must never enter a Puppet catalog
# (see docs/adr/0012-certificate-resource-implementation.md).
type Win_acme::StorePlugin = Enum['certificatestore', 'userstore', 'pfxfile', 'pemfiles', 'centralssl']
