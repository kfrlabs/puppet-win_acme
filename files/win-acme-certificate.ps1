# win-acme certificate helper, deployed and invoked by the
# win_acme::certificate defined type (see manifests/certificate.pp).
#
# Modes:
#   Create      Build the unattended wacs.exe command line from the
#               Puppet-managed desired-state JSON passed via
#               -ConfigPath, run it, and record an "applied" hash
#               marker next to the state file.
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
        return ([System.BitConverter]::ToString($hash) -replace '-', '').ToLowerInvariant()
    }
    finally {
        $sha.Dispose()
    }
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
    $candidates = @(Get-ChildItem -Path $StorePath -ErrorAction SilentlyContinue | Where-Object {
        $_.FriendlyName -eq $title -or $_.Subject -like ("CN=" + $commonName + ",*") -or $_.Subject -eq ("CN=" + $commonName)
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
    $argsList += @('--validation', (Get-Prop $Config 'validation'))
    $argsList += @('--validationmode', (Get-Prop $Config 'validation_mode'))
    $webroot = Get-Prop $Config 'webroot'
    if ($webroot) { $argsList += @('--webroot', $webroot) }
    $validationOptions = Get-Prop $Config 'validation_options'
    if ($validationOptions) {
        foreach ($option in ($validationOptions.PSObject.Properties | Sort-Object Name)) {
            $optionValue = $option.Value
            if ($optionValue -is [bool]) {
                if ($optionValue) { $argsList += @('--' + $option.Name) }
            }
            else {
                $argsList += @('--' + $option.Name, [string]$optionValue)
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
    $secrets = @()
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
    if ($installations.Count -gt 0) { $argsList += @('--installation', ($installations -join ',')) }
    if ($installations -contains 'iis') {
        $installationSiteId = Get-Prop $Config 'installation_site_id'
        if ($null -ne $installationSiteId) { $argsList += @('--installationsiteid', [string]$installationSiteId) }
        $sslPort = Get-Prop $Config 'ssl_port'
        if ($null -ne $sslPort) { $argsList += @('--sslport', [string]$sslPort) }
    }
    if ($installations -contains 'script') {
        $argsList += @('--script', (Get-Prop $Config 'script'))
        $scriptParameters = Get-Prop $Config 'script_parameters'
        if ($scriptParameters) { $argsList += @('--scriptparameters', $scriptParameters) }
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
        $built = New-WacsArguments $config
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
