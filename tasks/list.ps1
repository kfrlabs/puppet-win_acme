# Lists win-acme renewals (wacs.exe --list).
# Invoked by Bolt as the win_acme::list task; see list.json.
param(
    [string]$Executable = 'C:\Program Files\win-acme\wacs.exe'
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $Executable)) {
    throw "win-acme executable not found: $Executable. Install it with the win_acme Puppet class first."
}

& $Executable --list
exit $LASTEXITCODE
