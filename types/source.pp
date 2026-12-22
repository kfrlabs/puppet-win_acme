# Source plugin used by a win-acme renewal to enumerate the hosts that
# a certificate is requested for. Mirrors the wacs --source CLI argument.
# Used by win_acme::certificate; the certificate resource itself is not
# implemented yet (see docs/adr/0006-certificate-resource-design.md).
type Win_acme::Source = Enum['iis', 'manual', 'csr']
