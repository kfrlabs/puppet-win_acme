# Runs the win-acme certificate deployment engine once.
# Invoked by Bolt as the win_acme::deploy task; see deploy.json.
# The engine is deployed by Puppet (win_acme::deployments) to
# <install_dir>\.puppet\win-acme-deploy.ps1 and is idempotent:
# it only changes targets when the certificate or the desired
# configuration changed.
param(
    [string]$EnginePath = 'C:\Program Files\win-acme\.puppet\win-acme-deploy.ps1',
    [string]$ManifestPath,
    [string]$SetPath,
    [string]$Thumbprint,
    [ValidateSet('Test', 'Apply', 'DeploySet')]
    [string]$Mode = 'Apply'
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $EnginePath)) {
    throw "Deployment engine not found: $EnginePath. Deploy it with a win_acme::deployment::* resource first."
}

$engineArgs = @('-Mode', $Mode)
switch ($Mode) {
    'DeploySet' {
        if (-not $SetPath) {
            throw "SetPath is required with Mode=DeploySet (per-certificate deployment set written by win_acme::certificate)."
        }
        $engineArgs += @('-SetPath', $SetPath)
    }
    default {
        if (-not $ManifestPath) {
            throw "ManifestPath is required with Mode=$Mode (deployment manifest written by win_acme::deployment::*)."
        }
        $engineArgs += @('-ManifestPath', $ManifestPath)
    }
}
if ($Thumbprint) {
    $engineArgs += @('-Thumbprint', $Thumbprint)
}

& $EnginePath @engineArgs
exit $LASTEXITCODE
