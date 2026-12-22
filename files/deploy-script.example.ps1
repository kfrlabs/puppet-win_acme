# Example custom deployment script (win_acme::deployment::script).
#
# Deployed by the win_acme::deployments class to
# <install_dir>\.puppet\deployments\examples\example-custom-script.ps1
# as a starting point: copy it to a node-local location, adapt it
# to the third-party application, and reference the copy from a
# win_acme::deployment::script instance. The module never runs
# this deployed example itself.
#
# Contract (see docs/deployment.md): the deployment engine runs
# this script - after the generic store/export/ACL steps - only
# when the certificate or configuration changed. The argument
# template (default '{Thumbprint} {FriendlyName} {CommonName}')
# is split on whitespace (quotes honoured) after substituting
# {Thumbprint}, {FriendlyName}, {CommonName}, {StorePath},
# {DeploymentTitle}, {DeploymentKind}, {ManifestPath}, {PfxPath},
# {PemPath} and {CredentialDir}. Credentials declared on the
# deployment are written by Puppet (Sensitive only) as files
# below the credential directory and read by this script itself;
# secret values are never passed as arguments. A non-zero exit
# code fails the deployment. Output is redacted for the known
# credential values; the script must still never print them.
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$Thumbprint,
    [Parameter(Position = 1)]
    [string]$FriendlyName,
    [Parameter(Position = 2)]
    [string]$CommonName,
    [string]$CredentialDir
)

$ErrorActionPreference = 'Stop'

# Example action: hand the new certificate to a third-party
# application. Real scripts typically import $PfxPath, copy PEM
# files into place, call a vendor API/CLI, or restart a service.
Write-Output "custom script: deploying certificate $Thumbprint ($CommonName, friendly name '$FriendlyName') to the third-party application."
if ($CredentialDir) {
    Write-Output "custom script: credential directory supplied: $CredentialDir (contents are read by this script only)."
}
