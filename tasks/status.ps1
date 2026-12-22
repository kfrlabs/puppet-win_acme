# Reports managed-certificate status for monitoring (no changes).
# Invoked by Bolt as the win_acme::status task; see status.json.
# Runs the deployed win-acme-facts.ps1 helper (public certificate
# data only - never private keys or credentials) and reads the
# renewal wrapper's status.json, then emits one JSON object:
# { certificates: {...}, renewal_status: {...}|null }.
param(
    [string]$InstallDir = 'C:\Program Files\win-acme',
    [int]$WarningDays = -1,
    [int]$CriticalDays = -1
)

$ErrorActionPreference = 'Stop'

$factsScript = Join-Path $InstallDir '.puppet\win-acme-facts.ps1'
if (-not (Test-Path -LiteralPath $factsScript)) {
    throw "Certificate facts script not found: $factsScript. Deploy it with the win_acme class (win_acme::renewal) first."
}

$factsArgs = @()
if ($WarningDays -ge 0) { $factsArgs += @('-WarningDays', [string]$WarningDays) }
if ($CriticalDays -ge 0) { $factsArgs += @('-CriticalDays', [string]$CriticalDays) }
$factsJson = (& $factsScript @factsArgs) -join "`n"
try {
    $certificates = $factsJson | ConvertFrom-Json
}
catch {
    throw "win-acme-facts.ps1 did not return valid JSON: $($_.Exception.Message)"
}

$statusPath = Join-Path $InstallDir '.puppet\renewal\status.json'
$renewalStatus = $null
if (Test-Path -LiteralPath $statusPath) {
    $renewalStatus = Get-Content -LiteralPath $statusPath -Raw | ConvertFrom-Json
}

$result = [ordered]@{
    certificates    = $certificates
    renewal_status  = $renewalStatus
}
Write-Output ($result | ConvertTo-Json -Depth 6 -Compress)
