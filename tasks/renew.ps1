# Runs win-acme in renewal mode (wacs.exe --renew).
# Invoked by Bolt as the win_acme::renew task; see renew.json.
param(
    [string]$Executable = 'C:\Program Files\win-acme\wacs.exe',
    [string]$FriendlyName,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $Executable)) {
    throw "win-acme executable not found: $Executable. Install it with the win_acme Puppet class first."
}

$wacsArgs = @('--renew')
if ($FriendlyName) {
    $wacsArgs += @('--friendlyname', $FriendlyName)
}
if ($Force) {
    $wacsArgs += '--force'
}

& $Executable @wacsArgs
exit $LASTEXITCODE
