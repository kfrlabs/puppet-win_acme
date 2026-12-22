# Remote Desktop Services role a certificate can be assigned to
# with Set-RDCertificate -Role (RDMgmt module). Mirrors the
# cmdlet's RDCertificateRole values. See docs/deployment.md.
type Win_acme::RdsRole = Enum['RDGateway', 'RDWebAccess', 'RDRedirector', 'RDPublishing']
