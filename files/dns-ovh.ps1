# OVH DNS-01 script for win-acme, deployed by the Puppet
# win_acme::plugin::ovh defined type (see manifests/plugin/ovh.pp
# and docs/dns-providers.md).
#
# Win-acme has no native OVH validation plugin, so this script is
# wired into win-acme's built-in script validation plugin:
#
#   dns-ovh.ps1 create {Identifier} {RecordName} {Token} -CredentialDir <dir> [-PropagationDelaySeconds <n>]
#   dns-ovh.ps1 delete {Identifier} {RecordName} {Token} -CredentialDir <dir>
#
# {Identifier}/{RecordName}/{Token} are substituted by win-acme;
# -CredentialDir is substituted by the win-acme-certificate.ps1
# helper with the quoted credential directory path. The script
# reads its credential files from that directory itself
# (endpoint.txt, application-key.txt, application-secret.txt,
# consumer-key.txt - written by Puppet from Sensitive values), so
# no secret value ever appears in a command line, argument
# template, renewal JSON or log. Output lines contain only the
# record/zone names, never credential or token values.
#
# Behaviour (OVH API, SHA1-signed requests):
#   create: resolve the best-matching hosted zone via
#           GET /domain/zone, skip creation when an identical TXT
#           record already exists, otherwise POST the record
#           (TTL 60), then POST /domain/zone/{zone}/refresh so the
#           record is published. Waits PropagationDelaySeconds
#           when > 0 (win-acme pre-validation still polls the
#           authoritative nameservers afterwards).
#   delete: list TXT records matching subDomain+target, DELETE
#           each one, then refresh the zone - challenge records
#           are cleaned up after validation.
#
# endpoint.txt holds the OVH region name (ovh-eu, ovh-ca, ovh-us,
# ...; see Win_acme::OvhEndpoint). For testing against a local
# OVH API stub, a full http(s):// URL is also accepted and used
# as the API base verbatim.
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateSet('create', 'delete')]
    [string]$Action,
    [Parameter(Mandatory = $true, Position = 1)]
    [string]$Identifier,
    [Parameter(Mandatory = $true, Position = 2)]
    [string]$RecordName,
    [Parameter(Mandatory = $true, Position = 3)]
    [string]$Token,
    [Parameter(Mandatory = $true)]
    [string]$CredentialDir,
    [int]$PropagationDelaySeconds = 0
)

$ErrorActionPreference = 'Stop'

# Windows PowerShell 5.1 defaults may negotiate old TLS; the OVH
# API requires TLS 1.2+. Harmless on PowerShell 7.
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
}
catch {
    # Older frameworks without the enum member keep their default.
}

$script:OvhTimestamp = $null

function Get-CredentialValue {
    param([string]$Name)
    $path = Join-Path $CredentialDir $Name
    if (-not (Test-Path -LiteralPath $path)) {
        throw "OVH credential file not found: $path (managed by Puppet from Sensitive win_acme::plugin::ovh parameters)"
    }
    $value = (Get-Content -LiteralPath $path -Raw).Trim()
    if (-not $value) {
        throw "OVH credential file is empty: $path"
    }
    return $value
}

function Get-OvhBaseUrl {
    param([string]$Endpoint)
    if ($Endpoint -match '^https?://') {
        return $Endpoint.TrimEnd('/')
    }
    $map = @{
        'ovh-eu' = 'https://eu.api.ovh.com/1.0'
        'ovh-ca' = 'https://ca.api.ovh.com/1.0'
        'ovh-us' = 'https://api.ovh.us/1.0'
        'ovh-au' = 'https://au.api.ovh.com/1.0'
        'ovh-sg' = 'https://sg.api.ovh.com/1.0'
        'ovh-gb' = 'https://gb.api.ovh.com/1.0'
        'ovh-de' = 'https://www.ovh.de/1.0'
        'ovh-ie' = 'https://ie.api.ovh.com/1.0'
        'ovh-pl' = 'https://www.ovh.pl/1.0'
        'ovh-pt' = 'https://www.ovh.pt/1.0'
        'ovh-es' = 'https://www.ovh.es/1.0'
        'ovh-cz' = 'https://www.ovh.cz/1.0'
        'ovh-fi' = 'https://www.ovh-hosting.fi/1.0'
        'ovh-lt' = 'https://www.ovh.lt/1.0'
        'ovh-ma' = 'https://www.ovh.ma/1.0'
        'ovh-sn' = 'https://www.ovh.sn/1.0'
        'ovh-tn' = 'https://www.ovh.com.tn/1.0'
    }
    if (-not $map.ContainsKey($Endpoint)) {
        throw "Unknown OVH endpoint '$Endpoint' in endpoint.txt (expected a region name such as ovh-eu, ovh-ca or ovh-us)"
    }
    return $map[$Endpoint]
}

function Invoke-OvhApi {
    param(
        [string]$Method,
        [string]$Path,
        $BodyObject = $null
    )
    $url = $script:OvhBaseUrl + '/' + $Path
    # OVH signs with the uppercase HTTP method name.
    $methodUpper = $Method.ToUpperInvariant()
    $body = ''
    if ($null -ne $BodyObject) {
        $body = $BodyObject | ConvertTo-Json -Compress -Depth 5
    }
    if ($null -eq $script:OvhTimestamp) {
        $timeUrl = $script:OvhBaseUrl + '/auth/time'
        $script:OvhTimestamp = Invoke-RestMethod -Method Get -Uri $timeUrl -ErrorAction Stop
    }
    $signatureInput = $script:OvhApplicationSecret + $script:OvhConsumerKey + $methodUpper + $url + $body + [string]$script:OvhTimestamp
    $sha1 = [System.Security.Cryptography.SHA1]::Create()
    try {
        $hashBytes = $sha1.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($signatureInput))
        $signature = '$1$' + (($hashBytes | ForEach-Object { $_.ToString('x2') }) -join '')
    }
    finally {
        $sha1.Dispose()
    }
    $headers = @{
        'X-Ovh-Application' = $script:OvhApplicationKey
        'X-Ovh-Consumer'    = $script:OvhConsumerKey
        'X-Ovh-Timestamp'   = [string]$script:OvhTimestamp
        'X-Ovh-Signature'   = $signature
    }
    try {
        if ($body) {
            return Invoke-RestMethod -Method $Method -Uri $url -Headers $headers -ContentType 'application/json' -Body $body -ErrorAction Stop
        }
        return Invoke-RestMethod -Method $Method -Uri $url -Headers $headers -ErrorAction Stop
    }
    catch {
        # Report only method/path/status - never the request body,
        # headers or any credential material.
        $status = 'unknown'
        try {
            if ($_.Exception.Response -and $_.Exception.Response.StatusCode) {
                $status = [int]$_.Exception.Response.StatusCode
            }
        }
        catch {
            # Keep the sanitized 'unknown' status.
        }
        throw "OVH API $methodUpper /$Path failed with HTTP status $status."
    }
}

function Find-OvhZone {
    param([string]$Name)
    # Assign first, wrap second: @(Invoke-OvhApi ...) nests the
    # returned array as a single element on Windows PowerShell 5.1,
    # while @($result) over the variable flattens correctly.
    $zonesResult = Invoke-OvhApi -Method Get -Path 'domain/zone'
    $zones = @($zonesResult)
    $best = $null
    foreach ($zone in $zones) {
        $zoneText = [string]$zone
        if ($Name -eq $zoneText -or $Name.EndsWith('.' + $zoneText)) {
            if (-not $best -or $zoneText.Length -gt $best.Length) {
                $best = $zoneText
            }
        }
    }
    if (-not $best) {
        throw "No OVH zone matches record name $Name (account lists $($zones.Count) zone(s))."
    }
    return $best
}

$script:OvhBaseUrl = Get-OvhBaseUrl (Get-CredentialValue 'endpoint.txt')
$script:OvhApplicationKey = Get-CredentialValue 'application-key.txt'
$script:OvhApplicationSecret = Get-CredentialValue 'application-secret.txt'
$script:OvhConsumerKey = Get-CredentialValue 'consumer-key.txt'

$zone = Find-OvhZone $RecordName
$subDomain = $RecordName.Substring(0, $RecordName.Length - $zone.Length).TrimEnd('.')
$escapedSubDomain = [uri]::EscapeDataString($subDomain)
$escapedToken = [uri]::EscapeDataString($Token)
$listPath = "domain/zone/$zone/record?fieldType=TXT&subDomain=$escapedSubDomain&target=$escapedToken"

switch ($Action) {
    'create' {
        $existingResult = Invoke-OvhApi -Method Get -Path $listPath
        $existing = @($existingResult)
        if ($existing.Count -eq 0) {
            $recordBody = @{
                fieldType = 'TXT'
                subDomain = $subDomain
                target    = $Token
                ttl       = 60
            }
            Invoke-OvhApi -Method Post -Path "domain/zone/$zone/record" -BodyObject $recordBody | Out-Null
        }
        Invoke-OvhApi -Method Post -Path "domain/zone/$zone/refresh" | Out-Null
        if ($PropagationDelaySeconds -gt 0) {
            Start-Sleep -Seconds $PropagationDelaySeconds
        }
        Write-Output "OVH TXT challenge record present for $RecordName in zone $zone (refreshed)."
    }
    'delete' {
        $existingResult = Invoke-OvhApi -Method Get -Path $listPath
        $existing = @($existingResult)
        foreach ($recordId in $existing) {
            Invoke-OvhApi -Method Delete -Path "domain/zone/$zone/record/$recordId" | Out-Null
        }
        Invoke-OvhApi -Method Post -Path "domain/zone/$zone/refresh" | Out-Null
        Write-Output "OVH TXT challenge record(s) removed for $RecordName in zone $zone (refreshed)."
    }
}
