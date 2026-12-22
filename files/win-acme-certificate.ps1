# win-acme certificate helper, deployed and invoked by the
# win_acme::certificate defined type (see manifests/certificate.pp).
#
# Modes:
#   Create      Build the unattended wacs.exe command line from the
#               Puppet-managed desired-state JSON passed via
#               -ConfigPath, run it (pre-renewal hook before,
#               post-renewal hook after the applied marker is
#               recorded), and record an "applied" hash marker
#               next to the state file.
#   Test        Exit 0 only when the applied marker matches the
#               desired state (including secret file contents,
#               hashed - never compared in plain text), a matching
#               renewal exists in win-acme's own store, and the
#               certificate / export files for every configured
#               store are present and fresh. Used as the Puppet
#               exec `unless` guard, which is what makes the
#               resource idempotent and drift-aware.
#   TestAbsent  Exit 0 when no matching renewal exists. Used as
#               the `unless` guard for the cancel exec.
#   Cancel      Run `wacs.exe --cancel` for the renewal identified
#               by -FriendlyName / -RenewalId.
#
# Secret handling: PFX/PEM export passwords are read from the
# password files referenced by the desired-state JSON (written by
# Puppet from Sensitive parameters). They are only ever passed to
# wacs.exe as process arguments; every line of wacs output is
# passed through a redactor that replaces the secret values (and
# any --pfxpassword/--pempassword argument pattern) before it can
# reach Puppet's exec log output and therefore Puppet reports.
# This script never writes secret values to any file or output.
#
# DNS provider credentials ($dns_provider in the desired state,
# see docs/adr/0013-dns-providers.md) are handled differently:
# they are never passed to wacs.exe as values. The provider
# manifest (also secret-free) references vault entries; this
# helper materializes those entries into win-acme's own secret
# vault file (Secrets.Json.FilePath, DPAPI-encrypted exactly like
# win-acme's ProtectedString with EncryptConfig=true) and wacs.exe
# receives only vault://json/<key> references. Script-based
# providers (OVH, custom scripts) read their credential files
# themselves via the credential directory this helper substitutes
# into the argument template. Provider secret values join the
# redactor list, and the applied-state hash covers the manifest
# plus credential file contents (hashed, never compared plain).
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Create', 'Test', 'TestAbsent', 'Cancel')]
    [string]$Mode,
    [string]$ConfigPath,
    [string]$FriendlyName,
    [string]$RenewalId,
    [string]$ClientName = 'win-acme',
    [string]$BaseUri,
    [string]$WacsExe,
    [string]$AppliedPath
)

$ErrorActionPreference = 'Stop'

function Get-Config {
    param([string]$Path)
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) {
        throw "Desired-state file not found: $Path"
    }
    return (Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json)
}

function Get-Prop {
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    $prop = $Object.PSObject.Properties[$Name]
    if ($null -eq $prop) { return $null }
    return $prop.Value
}

function Get-SecretValue {
    param([string]$Path)
    if (-not $Path) { return $null }
    if (-not (Test-Path -LiteralPath $Path)) {
        throw "Secret file not found: $Path (managed by Puppet from a Sensitive parameter; check the win_acme::certificates secret directory)"
    }
    $value = (Get-Content -LiteralPath $Path -Raw).Trim()
    if (-not $value) {
        throw "Secret file is empty: $Path"
    }
    return $value
}

function Get-DnsProviderManifest {
    param($Config)
    $dnsProvider = Get-Prop $Config 'dns_provider'
    if (-not $dnsProvider) { return $null }
    $manifestPath = Get-Prop $dnsProvider 'manifest_path'
    if (-not $manifestPath -or -not (Test-Path -LiteralPath $manifestPath)) {
        throw "DNS provider manifest not found: $manifestPath (declare the matching win_acme::plugin::* provider instance first)"
    }
    return [pscustomobject]@{
        Manifest = (Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json)
        Path     = $manifestPath
    }
}

function Get-ProviderSecretFiles {
    param($Manifest)
    $files = @()
    if (-not $Manifest) { return $files }
    foreach ($entry in @(Get-Prop $Manifest 'vault_secrets')) {
        $file = Get-Prop $entry 'file'
        if ($file) { $files += $file }
    }
    $credentialFiles = Get-Prop $Manifest 'credential_files'
    if ($credentialFiles) {
        foreach ($prop in $credentialFiles.PSObject.Properties) {
            if ($prop.Value) { $files += [string]$prop.Value }
        }
    }
    return $files
}

function Get-DeploymentSecretFiles {
    param($Manifest)
    $files = @()
    if (-not $Manifest) { return $files }
    $exports = Get-Prop $Manifest 'exports'
    if ($exports) {
        foreach ($kind in @('pfx', 'pem')) {
            $passwordFile = Get-Prop (Get-Prop $exports $kind) 'password_file'
            if ($passwordFile) { $files += $passwordFile }
        }
    }
    $scriptTarget = Get-Prop $Manifest 'script_target'
    if ($scriptTarget) {
        $credentialFiles = Get-Prop $scriptTarget 'credential_files'
        if ($credentialFiles) {
            foreach ($prop in $credentialFiles.PSObject.Properties) {
                if ($prop.Value) { $files += [string]$prop.Value }
            }
        }
    }
    return $files
}

function Split-ArgumentString {
    param([string]$Arguments)
    $result = @()
    if (-not $Arguments) { return $result }
    $current = ''
    $inSingle = $false
    $inDouble = $false
    $hasContent = $false
    foreach ($ch in $Arguments.ToCharArray()) {
        if ($ch -eq "'" -and -not $inDouble) {
            $inSingle = -not $inSingle
            $hasContent = $true
        }
        elseif ($ch -eq '"' -and -not $inSingle) {
            $inDouble = -not $inDouble
            $hasContent = $true
        }
        elseif ([char]::IsWhiteSpace($ch) -and -not $inSingle -and -not $inDouble) {
            if ($hasContent) {
                $result += $current
                $current = ''
                $hasContent = $false
            }
        }
        else {
            $current += $ch
            $hasContent = $true
        }
    }
    if ($hasContent) { $result += $current }
    return $result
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

function Resolve-IssuedCertificate {
    param($Config)
    # Best-effort resolution of the just-issued certificate for
    # post-renewal hook placeholders: friendly name first, then
    # common name, newest NotAfter wins (same matching as the
    # deployment engine). Returns $null when no store copy can
    # be found (e.g. PFX/PEM-file-only stores); callers then
    # substitute empty placeholder values. Public properties
    # only - key material is never touched.
    $friendlyName = Get-Prop $Config 'friendly_name'
    $commonName = Get-Prop $Config 'common_name'
    if (-not $commonName) {
        $hosts = @(Get-Prop $Config 'hosts')
        if ($hosts.Count -gt 0) { $commonName = $hosts[0] }
    }
    $byFriendly = @()
    $byCommonName = @()
    foreach ($storePath in @('LocalMachine\My', 'LocalMachine\WebHosting', 'CurrentUser\My')) {
        $parts = $storePath -split '\\'
        try {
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
                    $byFriendly += $cert
                }
                elseif ($commonName -and (Get-CommonName $cert) -eq $commonName) {
                    $byCommonName += $cert
                }
            }
        }
        finally {
            $store.Close()
        }
    }
    $candidates = if ($byFriendly.Count -gt 0) { $byFriendly } else { $byCommonName }
    if ($candidates.Count -eq 0) { return $null }
    return ($candidates | Sort-Object NotAfter -Descending | Select-Object -First 1)
}

function Invoke-PreRenewalScript {
    param($Config, [string[]]$Secrets, [string]$ScriptPath, [string]$Label = 'pre-renewal', [string]$ParametersProp = 'pre_renewal_script_parameters', [hashtable]$ExtraContext = @{})
    if (-not (Test-Path -LiteralPath $ScriptPath)) {
        throw "$Label script not found: $ScriptPath (managed outside Puppet)"
    }
    $argumentsText = [string](Get-Prop $Config $ParametersProp)
    $commonName = Get-Prop $Config 'common_name'
    if (-not $commonName) {
        $hosts = @(Get-Prop $Config 'hosts')
        if ($hosts.Count -gt 0) { $commonName = $hosts[0] }
    }
    $argumentsText = $argumentsText.Replace('{FriendlyName}', [string](Get-Prop $Config 'friendly_name'))
    $argumentsText = $argumentsText.Replace('{CommonName}', [string]$commonName)
    $argumentsText = $argumentsText.Replace('{RenewalId}', [string](Get-Prop $Config 'renewal_id'))
    foreach ($key in $ExtraContext.Keys) {
        $argumentsText = $argumentsText.Replace('{' + $key + '}', [string]$ExtraContext[$key])
    }
    $hookArgs = @(Split-ArgumentString $argumentsText)
    Write-Output "Running $Label script: $ScriptPath $argumentsText"
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        if ($ScriptPath -match '\.ps1$') {
            $rawOutput = & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File $ScriptPath @hookArgs 2>&1
        }
        else {
            $rawOutput = & $ScriptPath @hookArgs 2>&1
        }
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previousPreference
    }
    foreach ($line in @($rawOutput)) {
        $text = Redact-Line ([string]$line) $Secrets
        if ($text) { Write-Output "  ${Label}: $text" }
    }
    if ($exitCode -ne 0) {
        throw "$Label script '$ScriptPath' failed with exit code $exitCode."
    }
}

function Get-CombinedHash {
    param([string]$Path, $Config)
    $bytes = [System.Text.Encoding]::UTF8.GetBytes((Get-Content -LiteralPath $Path -Raw).Trim())
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hash = $sha.ComputeHash($bytes)
        foreach ($secretProp in @('pfx_password_file', 'pem_password_file')) {
            $secretPath = Get-Prop $Config $secretProp
            if ($secretPath) {
                $secretBytes = [System.Text.Encoding]::UTF8.GetBytes((Get-SecretValue $secretPath))
                $hash = $sha.ComputeHash([byte[]]($hash + $secretBytes))
            }
        }
        # DNS provider: hash the manifest bytes plus every
        # credential file it references, so rotating a provider
        # credential (or changing provider configuration) changes
        # the applied hash and re-creates exactly this renewal -
        # values are only ever hashed, never compared in plain.
        $providerInfo = Get-DnsProviderManifest $Config
        if ($providerInfo) {
            $manifestBytes = [System.Text.Encoding]::UTF8.GetBytes((Get-Content -LiteralPath $providerInfo.Path -Raw).Trim())
            $hash = $sha.ComputeHash([byte[]]($hash + $manifestBytes))
            foreach ($secretPath in (Get-ProviderSecretFiles $providerInfo.Manifest)) {
                $secretBytes = [System.Text.Encoding]::UTF8.GetBytes((Get-SecretValue $secretPath))
                $hash = $sha.ComputeHash([byte[]]($hash + $secretBytes))
            }
        }
        # Certificate deployments (docs/deployment.md): hash each
        # deployment manifest plus the secret files it references
        # (export passwords, script credential files), so any
        # deployment change re-creates exactly this renewal with
        # the updated deployment wiring - values hashed only.
        $deploymentsProp = Get-Prop $Config 'deployments'
        $deployments = @()
        if ($null -ne $deploymentsProp) { $deployments = @($deploymentsProp) }
        foreach ($deployment in $deployments) {
            $deploymentPath = Get-Prop $deployment 'manifest_path'
            if (-not $deploymentPath) { continue }
            if (-not (Test-Path -LiteralPath $deploymentPath)) {
                throw "Deployment manifest not found: $deploymentPath (declare the matching win_acme::deployment::* instance first)"
            }
            $deploymentBytes = [System.Text.Encoding]::UTF8.GetBytes((Get-Content -LiteralPath $deploymentPath -Raw).Trim())
            $hash = $sha.ComputeHash([byte[]]($hash + $deploymentBytes))
            $deploymentManifest = Get-Content -LiteralPath $deploymentPath -Raw | ConvertFrom-Json
            foreach ($secretPath in (Get-DeploymentSecretFiles $deploymentManifest)) {
                $secretBytes = [System.Text.Encoding]::UTF8.GetBytes((Get-SecretValue $secretPath))
                $hash = $sha.ComputeHash([byte[]]($hash + $secretBytes))
            }
        }
        return ([System.BitConverter]::ToString($hash) -replace '-', '').ToLowerInvariant()
    }
    finally {
        $sha.Dispose()
    }
}

function Protect-SecretForVault {
    param([string]$Secret)
    # Same format win-acme's ProtectedString produces with
    # EncryptConfig=true: "enc-" + Base64(DPAPI-LocalMachine(UTF8)).
    Add-Type -AssemblyName System.Security -ErrorAction Stop
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Secret)
    $protected = [System.Security.Cryptography.ProtectedData]::Protect(
        $bytes, $null, [System.Security.Cryptography.DataProtectionScope]::LocalMachine)
    return 'enc-' + [System.Convert]::ToBase64String($protected)
}

function Update-WinAcmeVault {
    param([string]$Path, $VaultSecrets)
    if (-not $VaultSecrets -or @($VaultSecrets).Count -eq 0) { return }
    if (-not $Path) {
        throw "Desired state has no secrets_json_path; cannot materialize DNS provider vault secrets."
    }
    $entries = @()
    if (Test-Path -LiteralPath $Path) {
        $rawVault = (Get-Content -LiteralPath $Path -Raw).Trim()
        if ($rawVault) {
            $parsed = $rawVault | ConvertFrom-Json
            if ($null -ne $parsed) { $entries = @($parsed) }
        }
    }
    foreach ($secretEntry in @($VaultSecrets)) {
        $key = Get-Prop $secretEntry 'key'
        $file = Get-Prop $secretEntry 'file'
        if (-not $key -or -not $file) { continue }
        $protectedValue = Protect-SecretForVault (Get-SecretValue $file)
        $existing = $entries | Where-Object { (Get-Prop $_ 'Key') -ieq $key } | Select-Object -First 1
        if ($existing) {
            $existing.Secret = $protectedValue
        }
        else {
            $entries += [pscustomobject]@{ Key = $key; Secret = $protectedValue }
        }
    }
    $dir = Split-Path -Path $Path -Parent
    if ($dir -and -not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    # Build the JSON array entry by entry: ConvertTo-Json unwraps
    # single-element arrays when piping on Windows PowerShell 5.1.
    $jsonEntries = @()
    foreach ($entry in $entries) {
        $jsonEntries += ($entry | ConvertTo-Json -Compress -Depth 5)
    }
    $json = '[' + ($jsonEntries -join ',') + ']'
    $tempPath = $Path + '.new'
    Set-Content -LiteralPath $tempPath -Value $json -Encoding Ascii
    if (Test-Path -LiteralPath $Path) {
        Move-Item -LiteralPath $tempPath -Destination $Path -Force
    }
    else {
        Rename-Item -LiteralPath $tempPath -NewName (Split-Path -Path $Path -Leaf)
    }
    Write-Output "win-acme secret vault updated at $Path (provider secret values are DPAPI-encrypted; not logged)."
}

function Find-AppliedPath {
    param([string]$Path)
    $dir = Split-Path -Path $Path -Parent
    $stem = [System.IO.Path]::GetFileNameWithoutExtension($Path)
    return (Join-Path $dir ($stem + '.applied'))
}

function Redact-Line {
    param([string]$Line, [string[]]$Secrets)
    foreach ($secret in $Secrets) {
        if ($secret) {
            $Line = $Line.Replace($secret, '[REDACTED]')
        }
    }
    $Line = $Line -replace '(--pfxpassword\s+)\S+', '$1[REDACTED]'
    $Line = $Line -replace '(--pempassword\s+)\S+', '$1[REDACTED]'
    # Generic credential-shaped arguments (DNS provider tokens,
    # TSIG/Azure secrets, ...): the value after such a switch is
    # never legitimate log content.
    $Line = $Line -replace '(--[a-z0-9-]*(token|secret|password|apikey|api-key|credential)[a-z0-9-]*\s+)\S+', '$1[REDACTED]'
    return $Line
}

function Invoke-Wacs {
    param([string[]]$Arguments, [string[]]$Secrets)
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $rawOutput = & $WacsExe @Arguments 2>&1
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previousPreference
    }
    $redacted = @()
    foreach ($line in @($rawOutput)) {
        $text = Redact-Line ([string]$line) $Secrets
        if ($text) { $redacted += $text }
    }
    # Return an object, not a bare value: log lines collected above
    # must never be mistaken for the exit code by the caller.
    return [pscustomobject]@{ ExitCode = $exitCode; Output = $redacted }
}

function Find-Renewal {
    param([string]$Name, [string]$Id, [string]$Client)
    $root = Join-Path $env:ProgramData $Client
    if (-not (Test-Path -LiteralPath $root)) { return $null }
    $renewalFiles = Get-ChildItem -Path $root -Recurse -Filter '*.renewal.json' -File -ErrorAction SilentlyContinue
    foreach ($renewalFile in $renewalFiles) {
        try {
            $renewal = Get-Content -LiteralPath $renewalFile.FullName -Raw | ConvertFrom-Json
        }
        catch {
            continue
        }
        if ($Id) {
            if ((Get-Prop $renewal 'Id') -eq $Id) { return $renewal }
        }
        elseif ($Name) {
            if ((Get-Prop $renewal 'FriendlyName') -eq $Name) { return $renewal }
        }
    }
    return $null
}

function Test-CertStore {
    param($Config, [string]$StorePath)
    $title = Get-Prop $Config 'friendly_name'
    $commonName = Get-Prop $Config 'common_name'
    if (-not $commonName) {
        $hosts = @(Get-Prop $Config 'hosts')
        if ($hosts.Count -gt 0) { $commonName = $hosts[0] }
    }
    $renewalDays = Get-Prop $Config 'renewal_days'
    if ($null -eq $renewalDays) { $renewalDays = 55 }
    $deadline = (Get-Date).AddDays([double]$renewalDays)
    # wacs stamps store copies as "<friendly name> @ <date>" and
    # SAN-only certificates have an empty subject, so match the
    # exact name, the wacs-suffixed name, the CN, or a DNS SAN.
    $candidates = @(Get-ChildItem -Path $StorePath -ErrorAction SilentlyContinue | Where-Object {
        $_.FriendlyName -eq $title -or ($_.FriendlyName -and $_.FriendlyName.StartsWith($title + ' @ ')) -or $_.Subject -like ("CN=" + $commonName + ",*") -or $_.Subject -eq ("CN=" + $commonName) -or @($_.DnsNameList) -contains $commonName
    })
    $fresh = $candidates | Where-Object { $_.NotAfter -gt $deadline } | Sort-Object NotAfter -Descending | Select-Object -First 1
    return ($null -ne $fresh)
}

function Test-DesiredState {
    param([string]$Path, $Config)
    $appliedPath = Find-AppliedPath $Path
    if (-not (Test-Path -LiteralPath $appliedPath)) {
        Write-Host "win-acme certificate '$(Get-Prop $Config 'friendly_name')': applied marker $appliedPath is missing; (re)creation required."
        return $false
    }
    $appliedHash = (Get-Content -LiteralPath $appliedPath -Raw).Trim()
    $desiredHash = Get-CombinedHash $Path $Config
    if ($appliedHash -ne $desiredHash) {
        Write-Host "win-acme certificate '$(Get-Prop $Config 'friendly_name')': desired configuration changed since last successful apply; (re)creation required."
        return $false
    }
    $renewal = Find-Renewal (Get-Prop $Config 'friendly_name') (Get-Prop $Config 'renewal_id') (Get-Prop $Config 'client_name')
    if ($null -eq $renewal) {
        Write-Host "win-acme certificate '$(Get-Prop $Config 'friendly_name')': no matching win-acme renewal found; (re)creation required."
        return $false
    }
    $providerInfo = Get-DnsProviderManifest $Config
    if ($providerInfo) {
        $vaultSecrets = @(Get-Prop $providerInfo.Manifest 'vault_secrets')
        if ($vaultSecrets.Count -gt 0) {
            $vaultPath = Get-Prop $Config 'secrets_json_path'
            $vaultKeys = @()
            if ($vaultPath -and (Test-Path -LiteralPath $vaultPath)) {
                $rawVault = (Get-Content -LiteralPath $vaultPath -Raw).Trim()
                if ($rawVault) {
                    $vaultKeys = @(($rawVault | ConvertFrom-Json) | ForEach-Object { Get-Prop $_ 'Key' })
                }
            }
            foreach ($vaultSecret in $vaultSecrets) {
                $expectedKey = Get-Prop $vaultSecret 'key'
                if ($expectedKey -notin $vaultKeys) {
                    Write-Host "win-acme certificate '$(Get-Prop $Config 'friendly_name')': DNS provider secret '$expectedKey' is not materialized in the win-acme vault at $vaultPath; (re)creation required."
                    return $false
                }
            }
        }
    }
    $stores = @(Get-Prop $Config 'stores')
    $commonName = Get-Prop $Config 'common_name'
    if (-not $commonName) {
        $hosts = @(Get-Prop $Config 'hosts')
        if ($hosts.Count -gt 0) { $commonName = $hosts[0] }
    }
    if ($stores -contains 'certificatestore') {
        $storeName = Get-Prop $Config 'certificate_store'
        if (-not $storeName) {
            if (Test-Path 'Cert:\LocalMachine\WebHosting') { $storeName = 'WebHosting' } else { $storeName = 'My' }
        }
        if (-not (Test-CertStore $Config ("Cert:\LocalMachine\" + $storeName))) {
            Write-Host "win-acme certificate '$(Get-Prop $Config 'friendly_name')': no fresh certificate for '$commonName' in Cert:\LocalMachine\$storeName; (re)creation required."
            return $false
        }
    }
    if ($stores -contains 'userstore') {
        $userPath = 'Cert:\CurrentUser\My'
        if (-not (Test-CertStore $Config $userPath) -and -not (Test-CertStore $Config 'Cert:\LocalMachine\My')) {
            Write-Host "win-acme certificate '$(Get-Prop $Config 'friendly_name')': no fresh certificate for '$commonName' in the user store; (re)creation required."
            return $false
        }
    }
    if ($stores -contains 'pfxfile') {
        $pfxPath = Get-Prop $Config 'pfx_path'
        $pfxName = Get-Prop $Config 'pfx_filename'
        $pfxFile = $null
        if ($pfxName) {
            $candidate = Join-Path $pfxPath ($pfxName + '.pfx')
            if (Test-Path -LiteralPath $candidate) { $pfxFile = $candidate }
        }
        elseif ($pfxPath -and (Test-Path -LiteralPath $pfxPath)) {
            $pfxFile = Get-ChildItem -Path $pfxPath -Filter '*.pfx' -File -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -like ("*" + $commonName + "*") } | Select-Object -First 1 -ExpandProperty FullName
        }
        if (-not $pfxFile) {
            Write-Host "win-acme certificate '$(Get-Prop $Config 'friendly_name')': no .pfx export found in $pfxPath; (re)creation required."
            return $false
        }
    }
    if ($stores -contains 'pemfiles') {
        $pemPath = Get-Prop $Config 'pem_path'
        $pemName = Get-Prop $Config 'pem_filename'
        if (-not $pemName) { $pemName = $commonName }
        $crtFile = Join-Path $pemPath ($pemName + '-crt.pem')
        $keyFile = Join-Path $pemPath ($pemName + '-key.pem')
        if (-not (Test-Path -LiteralPath $crtFile) -or -not (Test-Path -LiteralPath $keyFile)) {
            Write-Host "win-acme certificate '$(Get-Prop $Config 'friendly_name')': PEM export ($pemName-crt.pem / $pemName-key.pem) not found in $pemPath; (re)creation required."
            return $false
        }
    }
    if ($stores -contains 'centralssl') {
        $centralPath = Get-Prop $Config 'centralssl_path'
        $found = $null
        if ($centralPath -and (Test-Path -LiteralPath $centralPath)) {
            $found = Get-ChildItem -Path $centralPath -Filter '*.pfx' -File -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -like ("*" + $commonName + "*") } | Select-Object -First 1
        }
        if (-not $found) {
            Write-Host "win-acme certificate '$(Get-Prop $Config 'friendly_name')': no .pfx export found in the central certificate store $centralPath; (re)creation required."
            return $false
        }
    }
    return $true
}

function New-WacsArguments {
    param($Config)
    $argsList = @('--source', (Get-Prop $Config 'source'))
    $argsList += @('--friendlyname', (Get-Prop $Config 'friendly_name'))
    $renewalId = Get-Prop $Config 'renewal_id'
    if ($renewalId) { $argsList += @('--id', $renewalId) }
    $baseUri = Get-Prop $Config 'baseuri'
    if ($baseUri) { $argsList += @('--baseuri', $baseUri) }
    $hosts = @(Get-Prop $Config 'hosts')
    if ((Get-Prop $Config 'source') -ne 'csr' -and $hosts.Count -gt 0) {
        $argsList += @('--host', ($hosts -join ','))
    }
    $siteId = Get-Prop $Config 'site_id'
    if ($null -ne $siteId) { $argsList += @('--siteid', [string]$siteId) }
    $excludeBindings = @(Get-Prop $Config 'exclude_bindings')
    if ($excludeBindings.Count -gt 0) { $argsList += @('--excludebindings', ($excludeBindings -join ',')) }
    if ((Get-Prop $Config 'source') -eq 'csr') {
        $argsList += @('--csrfile', (Get-Prop $Config 'csr_file'))
        $argsList += @('--pkfile', (Get-Prop $Config 'pk_file'))
    }
    $commonName = Get-Prop $Config 'common_name'
    if ($commonName) { $argsList += @('--commonname', $commonName) }
    $secrets = @()
    $providerInfo = Get-DnsProviderManifest $Config
    $providerManifest = $null
    if ($providerInfo) { $providerManifest = $providerInfo.Manifest }
    $effectiveValidation = Get-Prop $Config 'validation'
    if ($providerManifest) {
        $manifestValidation = Get-Prop $providerManifest 'validation'
        if ($manifestValidation) { $effectiveValidation = $manifestValidation }
    }
    $argsList += @('--validation', $effectiveValidation)
    $argsList += @('--validationmode', (Get-Prop $Config 'validation_mode'))
    $webroot = Get-Prop $Config 'webroot'
    if ($webroot) { $argsList += @('--webroot', $webroot) }
    $validationOptions = Get-Prop $Config 'validation_options'
    if ($validationOptions) {
        foreach ($option in ($validationOptions.PSObject.Properties | Sort-Object Name)) {
            $optionValue = $option.Value
            # Precompute the flag: in PowerShell the comma operator
            # binds tighter than '+', so @('--' + $name, $value)
            # would join flag+value into ONE string argument.
            $optionFlag = '--' + $option.Name
            if ($optionValue -is [bool]) {
                if ($optionValue) { $argsList += @($optionFlag) }
            }
            else {
                $argsList += @($optionFlag, [string]$optionValue)
            }
        }
    }
    if ($providerManifest) {
        # Provider-owned arguments from the (secret-free) provider
        # manifest written by win_acme::plugin::<provider>: vault
        # references for native plugins, script paths/templates
        # for script-based ones. {CredentialDir} and
        # {PropagationDelaySeconds} in argument templates are
        # substituted here; credential values never enter the
        # argument list (script providers read their files).
        $credentialDir = Get-Prop $providerManifest 'credential_dir'
        $propagationDelay = Get-Prop $providerManifest 'propagation_delay_seconds'
        $providerArguments = Get-Prop $providerManifest 'wacs_arguments'
        if ($providerArguments) {
            foreach ($option in ($providerArguments.PSObject.Properties | Sort-Object Name)) {
                $optionValue = $option.Value
                # See the validation_options loop: precompute the
                # flag so flag and value stay separate arguments.
                $optionFlag = '--' + $option.Name
                if ($optionValue -is [bool]) {
                    if ($optionValue) { $argsList += @($optionFlag) }
                }
                else {
                    $optionText = [string]$optionValue
                    if ($credentialDir) {
                        $optionText = $optionText.Replace('{CredentialDir}', '"' + $credentialDir + '"')
                    }
                    if ($null -ne $propagationDelay) {
                        $optionText = $optionText.Replace('{PropagationDelaySeconds}', [string]$propagationDelay)
                    }
                    $argsList += @($optionFlag, $optionText)
                }
            }
        }
        foreach ($secretFile in (Get-ProviderSecretFiles $providerManifest)) {
            if (Test-Path -LiteralPath $secretFile) {
                $secrets += (Get-Content -LiteralPath $secretFile -Raw).Trim()
            }
        }
    }
    if ((Get-Prop $Config 'source') -ne 'csr') {
        $csrPlugin = Get-Prop $Config 'csr_plugin'
        if ($csrPlugin) { $argsList += @('--csr', $csrPlugin) }
    }
    if (Get-Prop $Config 'ocsp_must_staple') { $argsList += '--ocsp-must-staple' }
    if (Get-Prop $Config 'reuse_privatekey') { $argsList += '--reuse-privatekey' }
    $stores = @(Get-Prop $Config 'stores')
    if ($stores.Count -gt 0) { $argsList += @('--store', ($stores -join ',')) }
    $keepExistingAdded = $false
    if ($stores -contains 'certificatestore') {
        $storeName = Get-Prop $Config 'certificate_store'
        if ($storeName) { $argsList += @('--certificatestore', $storeName) }
        if (Get-Prop $Config 'keep_existing') { $argsList += '--keepexisting'; $keepExistingAdded = $true }
        $aclRead = @(Get-Prop $Config 'acl_read')
        if ($aclRead.Count -gt 0) { $argsList += @('--acl-read', ($aclRead -join ',')) }
        $aclFullControl = @(Get-Prop $Config 'acl_fullcontrol')
        if ($aclFullControl.Count -gt 0) { $argsList += @('--acl-fullcontrol', ($aclFullControl -join ',')) }
    }
    if ($stores -contains 'userstore' -and (Get-Prop $Config 'keep_existing') -and -not $keepExistingAdded) {
        $argsList += '--keepexisting'
        $keepExistingAdded = $true
    }
    $pfxPassword = $null
    $pfxPasswordPath = Get-Prop $Config 'pfx_password_file'
    if ($pfxPasswordPath) {
        $pfxPassword = Get-SecretValue $pfxPasswordPath
        $secrets += $pfxPassword
    }
    if ($stores -contains 'pfxfile') {
        $argsList += @('--pfxfilepath', (Get-Prop $Config 'pfx_path'))
        $pfxFilename = Get-Prop $Config 'pfx_filename'
        if ($pfxFilename) { $argsList += @('--pfxfilename', $pfxFilename) }
        if ($pfxPassword) { $argsList += @('--pfxpassword', $pfxPassword) }
    }
    if ($stores -contains 'centralssl') {
        $argsList += @('--centralsslstore', (Get-Prop $Config 'centralssl_path'))
        if ($pfxPassword) { $argsList += @('--pfxpassword', $pfxPassword) }
    }
    if ($stores -contains 'pemfiles') {
        $argsList += @('--pemfilespath', (Get-Prop $Config 'pem_path'))
        $pemFilename = Get-Prop $Config 'pem_filename'
        if ($pemFilename) { $argsList += @('--pemfilesname', $pemFilename) }
        $pemPasswordPath = Get-Prop $Config 'pem_password_file'
        if ($pemPasswordPath) {
            $pemPassword = Get-SecretValue $pemPasswordPath
            $secrets += $pemPassword
            $argsList += @('--pempassword', $pemPassword)
        }
    }
    $installations = @(Get-Prop $Config 'installations')
    $deploymentsProp = Get-Prop $Config 'deployments'
    $deployments = @()
    if ($null -ne $deploymentsProp) { $deployments = @($deploymentsProp) }
    # Deployments reserve win-acme's single script installation
    # slot for the deployment engine (invoked with the exact
    # new thumbprint after every renewal, scheduled ones
    # included); the legacy $script path is refused at compile
    # time in that combination.
    $effectiveInstallations = @($installations)
    if ($deployments.Count -gt 0 -and $effectiveInstallations -notcontains 'script') {
        $effectiveInstallations += 'script'
    }
    if ($effectiveInstallations.Count -gt 0) { $argsList += @('--installation', ($effectiveInstallations -join ',')) }
    if ($effectiveInstallations -contains 'iis') {
        $installationSiteId = Get-Prop $Config 'installation_site_id'
        if ($null -ne $installationSiteId) { $argsList += @('--installationsiteid', [string]$installationSiteId) }
        $sslPort = Get-Prop $Config 'ssl_port'
        if ($null -ne $sslPort) { $argsList += @('--sslport', [string]$sslPort) }
    }
    if ($effectiveInstallations -contains 'script') {
        if ($deployments.Count -gt 0) {
            $argsList += @('--script', (Get-Prop $Config 'deployment_engine_path'))
            $deploymentParameters = '-Mode DeploySet -SetPath "' + (Get-Prop $Config 'deployment_set_path') + '" -Thumbprint {CertThumbprint} -FriendlyName {CertFriendlyName}'
            $argsList += @('--scriptparameters', $deploymentParameters)
        }
        else {
            $argsList += @('--script', (Get-Prop $Config 'script'))
            $scriptParameters = Get-Prop $Config 'script_parameters'
            if ($scriptParameters) { $argsList += @('--scriptparameters', $scriptParameters) }
        }
    }
    $emailaddress = Get-Prop $Config 'emailaddress'
    if ($emailaddress) { $argsList += @('--emailaddress', $emailaddress) }
    if (Get-Prop $Config 'accept_tos') { $argsList += '--accepttos' }
    # The win_acme class owns the daily `wacs.exe --renew` scheduled
    # task; never let an individual renewal create a second one.
    # --nocache forces a fresh order/certificate on this explicit
    # (re)creation instead of silently reusing a cached certificate
    # that no longer matches the desired configuration.
    $argsList += '--notaskscheduler'
    $argsList += '--nocache'
    return @{ Arguments = $argsList; Secrets = $secrets }
}

switch ($Mode) {
    'Create' {
        $config = Get-Config $ConfigPath
        $WacsExe = Get-Prop $config 'wacs_exe'
        if (-not $WacsExe -or -not (Test-Path -LiteralPath $WacsExe)) {
            throw "win-acme executable not found: $WacsExe. Install it with the win_acme Puppet class first."
        }
        # Materialize DNS provider credentials into win-acme's
        # DPAPI vault first: wacs.exe (and later scheduled
        # renewals) resolve the vault://json/ references in the
        # renewal arguments without any secret value ever entering
        # a command line, renewal JSON, log or Puppet report.
        $providerInfo = Get-DnsProviderManifest $config
        if ($providerInfo) {
            Update-WinAcmeVault (Get-Prop $config 'secrets_json_path') (Get-Prop $providerInfo.Manifest 'vault_secrets')
        }
        $built = New-WacsArguments $config
        $preRenewalScript = Get-Prop $config 'pre_renewal_script'
        if ($preRenewalScript) {
            Invoke-PreRenewalScript $config $built.Secrets $preRenewalScript
        }
        $result = Invoke-Wacs $built.Arguments $built.Secrets
        $result.Output | ForEach-Object { Write-Output $_ }
        if ($result.ExitCode -ne 0) {
            throw "wacs.exe failed with exit code $($result.ExitCode) while creating certificate '$(Get-Prop $config 'friendly_name')' (see redacted output above)."
        }
        $renewal = Find-Renewal (Get-Prop $config 'friendly_name') (Get-Prop $config 'renewal_id') (Get-Prop $config 'client_name')
        if ($null -eq $renewal) {
            throw "wacs.exe reported success but renewal '$(Get-Prop $config 'friendly_name')' was not found in the win-acme renewal store."
        }
        $appliedPath = Find-AppliedPath $ConfigPath
        Set-Content -LiteralPath $appliedPath -Value (Get-CombinedHash $ConfigPath $config) -Encoding Ascii
        # Post-renewal hook (Puppet-driven path; the scheduled
        # wrapper runs the same script after scheduled renewals
        # that changed the thumbprint). The applied marker is
        # already written, so a failing hook fails this run
        # visibly WITHOUT causing a re-issuance on the next run
        # (Test mode passes; the hook is not re-run).
        $postRenewalScript = Get-Prop $config 'post_renewal_script'
        if ($postRenewalScript) {
            $issuedCert = Resolve-IssuedCertificate $config
            $postContext = @{
                CertThumbprint = if ($issuedCert) { $issuedCert.Thumbprint } else { '' }
                CertSubject    = if ($issuedCert) { $issuedCert.Subject } else { '' }
                CertNotAfter   = if ($issuedCert) { $issuedCert.NotAfter.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } else { '' }
            }
            Invoke-PreRenewalScript $config $built.Secrets ([string]$postRenewalScript) -Label 'post-renewal' -ParametersProp 'post_renewal_script_parameters' -ExtraContext $postContext
        }
        Write-Output "win-acme certificate '$(Get-Prop $config 'friendly_name')' created or updated from desired state $ConfigPath"
    }
    'Test' {
        $config = Get-Config $ConfigPath
        $secrets = @()
        foreach ($secretProp in @('pfx_password_file', 'pem_password_file')) {
            $secretPath = Get-Prop $config $secretProp
            if ($secretPath -and (Test-Path -LiteralPath $secretPath)) {
                $secrets += (Get-Content -LiteralPath $secretPath -Raw).Trim()
            }
        }
        try {
            $providerInfo = Get-DnsProviderManifest $config
            if ($providerInfo) {
                foreach ($secretPath in (Get-ProviderSecretFiles $providerInfo.Manifest)) {
                    if (Test-Path -LiteralPath $secretPath) {
                        $secrets += (Get-Content -LiteralPath $secretPath -Raw).Trim()
                    }
                }
            }
        }
        catch {
            # Test-DesiredState/Get-CombinedHash below re-reads the
            # manifest and fails the test properly; here we only
            # need best-effort redaction material.
        }
        try {
            $deploymentsProp = Get-Prop $config 'deployments'
            $deploymentsList = if ($null -eq $deploymentsProp) { @() } else { @($deploymentsProp) }
            foreach ($deployment in $deploymentsList) {
                $deploymentPath = Get-Prop $deployment 'manifest_path'
                if ($deploymentPath -and (Test-Path -LiteralPath $deploymentPath)) {
                    $deploymentManifest = Get-Content -LiteralPath $deploymentPath -Raw | ConvertFrom-Json
                    foreach ($secretPath in (Get-DeploymentSecretFiles $deploymentManifest)) {
                        if (Test-Path -LiteralPath $secretPath) {
                            $secrets += (Get-Content -LiteralPath $secretPath -Raw).Trim()
                        }
                    }
                }
            }
        }
        catch {
            # Test-DesiredState/Get-CombinedHash below re-reads the
            # manifest and fails the test properly; here we only
            # need best-effort redaction material.
        }
        try {
            if (Test-DesiredState $ConfigPath $config) { exit 0 } else { exit 1 }
        }
        catch {
            Write-Output (Redact-Line ("win-acme certificate test failed: " + $_.Exception.Message) $secrets)
            exit 1
        }
    }
    'TestAbsent' {
        $renewal = Find-Renewal $FriendlyName $RenewalId $ClientName
        if ($null -eq $renewal) { exit 0 } else { exit 1 }
    }
    'Cancel' {
        if (-not $WacsExe -or -not (Test-Path -LiteralPath $WacsExe)) {
            throw "win-acme executable not found: $WacsExe. Install it with the win_acme Puppet class first."
        }
        $cancelArgs = @('--cancel')
        if ($FriendlyName) { $cancelArgs += @('--friendlyname', $FriendlyName) }
        if ($RenewalId) { $cancelArgs += @('--id', $RenewalId) }
        if ($BaseUri) { $cancelArgs += @('--baseuri', $BaseUri) }
        $result = Invoke-Wacs $cancelArgs @()
        $result.Output | ForEach-Object { Write-Output $_ }
        if ($result.ExitCode -ne 0) {
            throw "wacs.exe --cancel failed with exit code $($result.ExitCode) for renewal '$FriendlyName' (see output above)."
        }
        if ($AppliedPath -and (Test-Path -LiteralPath $AppliedPath)) {
            Remove-Item -LiteralPath $AppliedPath -Force
        }
        Write-Output "win-acme renewal '$FriendlyName' cancelled (certificate and bindings in place are not touched)."
    }
}
