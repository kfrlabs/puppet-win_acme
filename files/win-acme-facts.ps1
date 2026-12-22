# win-acme certificate facts data source, deployed by the
# private win_acme::renewal class to
# <install_dir>\.puppet\win-acme-facts.ps1 and invoked by the
# win_acme_certificates Facter fact (see
# lib/facter/win_acme_certificates.rb and
# docs/renewal-monitoring.md).
#
# Output: a single JSON object on stdout, keyed by win-acme
# friendly name, describing the certificate currently found for
# every Puppet-managed renewal (desired-state files under
# .puppet\certificates\):
#
#   friendly_name, common_name, subject, sans, issuer,
#   serial_number, thumbprint, not_before, not_after,
#   days_to_expiry, has_private_key, store, status, renewal_due
#
# `status` is one of ok | warning | critical | expired |
# missing, classified against the warning/critical day
# thresholds from the renewal config (defaults 30/7 days).
# `renewal_due` applies the certificate's own renewal window
# (state renewal_days, else the global renewal_days).
#
# Secret handling: only PUBLIC certificate properties are read
# and reported (subject, SANs, issuer, validity, thumbprint,
# serial, the mere existence of a private key). The script
# never reads .puppet\secrets\, never exports key material and
# never writes to disk. Missing stores/certs degrade to a
# per-certificate `missing` entry or an empty object - the
# fact must never fail a Puppet run.
param(
    [string]$StateDir,
    [string]$ConfigPath,
    [int]$WarningDays = -1,
    [int]$CriticalDays = -1
)

$ErrorActionPreference = 'Continue'

function Get-Prop {
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    $prop = $Object.PSObject.Properties[$Name]
    if ($null -eq $prop) { return $null }
    return $prop.Value
}

function Get-CommonName {
    param($Cert)
    $subject = $Cert.Subject
    if ($subject -match '(^|,\s*)CN=([^,]+)') {
        return $Matches[2].Trim()
    }
    # SAN-only certificates (empty subject, e.g. Pebble-issued)
    # have no CN to match on: fall back to the first DNS SAN so
    # friendly/common-name resolution still finds them.
    if ($Cert.DnsNameList -and @($Cert.DnsNameList).Count -gt 0) {
        return [string]@($Cert.DnsNameList)[0]
    }
    return $subject
}

function Get-SanDnsNames {
    param($Cert)
    $names = @()
    foreach ($extension in $Cert.Extensions) {
        if ($extension.Oid.Value -ne '2.5.29.17') { continue }
        try {
            $formatted = $extension.Format($false)
        }
        catch {
            continue
        }
        foreach ($match in [regex]::Matches($formatted, 'DNS Name=([^,\n\r]+)')) {
            $names += $match.Groups[1].Value.Trim()
        }
    }
    return @($names | Select-Object -Unique)
}

function Get-SearchStorePaths {
    param($State)
    $paths = @()
    $storeName = Get-Prop $State 'certificate_store'
    if ($storeName) { $paths += ("LocalMachine\" + $storeName) }
    foreach ($candidate in @('LocalMachine\My', 'LocalMachine\WebHosting', 'CurrentUser\My')) {
        if ($candidate -notin $paths) { $paths += $candidate }
    }
    return $paths
}

function Resolve-Certificate {
    param($State)
    $friendlyName = Get-Prop $State 'friendly_name'
    $commonName = Get-Prop $State 'common_name'
    if (-not $commonName) {
        $hosts = @(Get-Prop $State 'hosts')
        if ($hosts.Count -gt 0) { $commonName = $hosts[0] }
    }
    $byFriendly = @()
    $byCommonName = @()
    foreach ($storePath in (Get-SearchStorePaths $State)) {
        try {
            $clean = $storePath -replace '^Cert:\\', ''
            $parts = $clean -split '\\'
            $location = [System.Security.Cryptography.X509Certificates.StoreLocation]$parts[0]
            $store = New-Object System.Security.Cryptography.X509Certificates.X509Store($parts[1], $location)
            $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
        }
        catch {
            continue
        }
        try {
            foreach ($cert in $store.Certificates) {
                if ($friendlyName -and $cert.FriendlyName -and ($cert.FriendlyName -eq $friendlyName -or $cert.FriendlyName.StartsWith($friendlyName + ' @ '))) {
                    $byFriendly += [pscustomobject]@{ Cert = $cert; Store = $storePath }
                }
                elseif ($commonName -and (Get-CommonName $cert) -eq $commonName) {
                    $byCommonName += [pscustomobject]@{ Cert = $cert; Store = $storePath }
                }
            }
        }
        finally {
            $store.Close()
        }
    }
    $candidates = if ($byFriendly.Count -gt 0) { $byFriendly } else { $byCommonName }
    if ($candidates.Count -eq 0) { return $null }
    return ($candidates | Sort-Object @{ Expression = { $_.Cert.NotAfter }; Descending = $true } | Select-Object -First 1)
}

# Defaults derived from the deployment location:
# <install_dir>\.puppet\win-acme-facts.ps1.
$scriptDir = $PSScriptRoot
if (-not $scriptDir) { $scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path }
$installDir = Split-Path -Parent $scriptDir
if (-not $StateDir) { $StateDir = Join-Path $installDir '.puppet\certificates' }
if (-not $ConfigPath) { $ConfigPath = Join-Path $installDir '.puppet\renewal\renewal-config.json' }

$config = $null
if (Test-Path -LiteralPath $ConfigPath) {
    try { $config = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json } catch { $config = $null }
}
if ($WarningDays -lt 0) {
    $configured = Get-Prop $config 'warning_days'
    $WarningDays = if ($null -ne $configured) { [int]$configured } else { 30 }
}
if ($CriticalDays -lt 0) {
    $configured = Get-Prop $config 'critical_days'
    $CriticalDays = if ($null -ne $configured) { [int]$configured } else { 7 }
}
if ($CriticalDays -gt $WarningDays) { $CriticalDays = $WarningDays }
$globalRenewalDays = Get-Prop $config 'renewal_days'
if ($null -eq $globalRenewalDays) { $globalRenewalDays = 55 }

$nowUtc = [DateTime]::UtcNow
$certificates = [ordered]@{}

if (Test-Path -LiteralPath $StateDir) {
    foreach ($stateFile in (Get-ChildItem -Path $StateDir -Filter '*.json' -File -ErrorAction SilentlyContinue | Sort-Object Name)) {
        $state = $null
        try { $state = Get-Content -LiteralPath $stateFile.FullName -Raw | ConvertFrom-Json } catch { continue }
        if (-not $state) { continue }
        $friendlyName = [string](Get-Prop $state 'friendly_name')
        if (-not $friendlyName) { continue }

        $commonName = Get-Prop $state 'common_name'
        if (-not $commonName) {
            $hosts = @(Get-Prop $state 'hosts')
            if ($hosts.Count -gt 0) { $commonName = $hosts[0] }
        }
        $renewalDays = Get-Prop $state 'renewal_days'
        if ($null -eq $renewalDays) { $renewalDays = $globalRenewalDays }

        $resolved = Resolve-Certificate $state
        if (-not $resolved) {
            $certificates[$friendlyName] = [ordered]@{
                friendly_name    = $friendlyName
                common_name      = [string]$commonName
                subject          = $null
                sans             = @()
                issuer           = $null
                serial_number    = $null
                thumbprint       = $null
                not_before       = $null
                not_after        = $null
                days_to_expiry   = $null
                has_private_key  = $false
                store            = $null
                status           = 'missing'
                renewal_due      = $true
            }
            continue
        }

        $cert = $resolved.Cert
        $notAfterUtc = $cert.NotAfter.ToUniversalTime()
        $daysToExpiry = [int][math]::Floor(($notAfterUtc - $nowUtc).TotalDays)
        if ($daysToExpiry -lt 0) {
            $status = 'expired'
        }
        elseif ($daysToExpiry -le $CriticalDays) {
            $status = 'critical'
        }
        elseif ($daysToExpiry -le $WarningDays) {
            $status = 'warning'
        }
        else {
            $status = 'ok'
        }

        $sans = @(Get-SanDnsNames $cert)
        if ($sans.Count -eq 0 -and $commonName) { $sans = @([string]$commonName) }

        $certificates[$friendlyName] = [ordered]@{
            friendly_name    = $friendlyName
            common_name      = [string](Get-CommonName $cert)
            subject          = $cert.Subject
            sans             = $sans
            issuer           = $cert.Issuer
            serial_number    = $cert.SerialNumber
            thumbprint       = $cert.Thumbprint
            not_before       = $cert.NotBefore.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
            not_after        = $notAfterUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
            days_to_expiry   = $daysToExpiry
            has_private_key  = [bool]$cert.HasPrivateKey
            store            = $resolved.Store
            status           = $status
            renewal_due      = ($daysToExpiry -le [int]$renewalDays)
        }
    }
}

# Ordered dictionaries convert cleanly; an empty result must
# stay a JSON object ({}), never an array or an empty string.
$result = [pscustomobject]@{}
foreach ($key in $certificates.Keys) {
    $result | Add-Member -NotePropertyName $key -NotePropertyValue $certificates[$key]
}
Write-Output ($result | ConvertTo-Json -Depth 5 -Compress)
