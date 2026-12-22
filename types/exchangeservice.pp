# Exchange Server service a certificate can be enabled for with
# Enable-ExchangeCertificate -Services. Mirrors the cmdlet's
# AllowedServices values except Federation, which is managed
# through federation trusts (New-FederationTrust), never directly.
# See docs/deployment.md.
type Win_acme::ExchangeService = Enum['IIS', 'SMTP', 'POP', 'IMAP', 'UM', 'UMCallRouter']
