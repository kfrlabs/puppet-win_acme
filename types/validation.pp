# Validation plugin used by a win-acme renewal to prove control over the
# requested host names. Mirrors the wacs --validation CLI argument.
# Used by win_acme::certificate; the certificate resource itself is not
# implemented yet (see docs/adr/0006-certificate-resource-design.md).
type Win_acme::Validation = Enum['selfhosting', 'filesystem']
