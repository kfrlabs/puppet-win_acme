# Revokes the most recently issued certificate for a win-acme
# renewal (wacs.exe --revoke).
# Invoked by Bolt as the win_acme::revoke task; see revoke.json.
# Revocation is irreversible at the ACME server: the certificate
# can no longer be trusted. Upstream wacs semantics: the renewal
# itself is KEPT (remove it afterwards with
# win_acme::certificate ensure => 'absent' if needed). This is
# deliberately not a Puppet catalog action (ADR 0012) -
# operators run it explicitly via this task.
param(
    [string]$Executable = 'C:\Program Files\win-acme\wacs.exe',
    [string]$FriendlyName,
    [string]$RenewalId
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $Executable)) {
    throw "win-acme executable not found: $Executable. Install it with the win_acme Puppet class first."
}
if (-not $FriendlyName -and -not $RenewalId) {
    throw 'Either FriendlyName or RenewalId is required so the renewal to revoke is unambiguous.'
}

$wacsArgs = @('--revoke')
if ($RenewalId) {
    $wacsArgs += @('--id', $RenewalId)
}
if ($FriendlyName) {
    $wacsArgs += @('--friendlyname', $FriendlyName)
}

& $Executable @wacsArgs
exit $LASTEXITCODE
