# Source plugin used by a win-acme renewal to enumerate the hosts that
# a certificate is requested for. Mirrors the wacs --source CLI argument.
# Used by win_acme::certificate to select the hosts a certificate
# is requested for.
type Win_acme::Source = Enum['iis', 'manual', 'csr']
