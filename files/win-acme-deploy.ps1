# win-acme certificate deployment engine, deployed and invoked by
# the win_acme::deployment::* defined types and by win-acme's own
# script installation plugin (see manifests/certificate.pp and
# docs/deployment.md).
#
# Modes:
#   Test       Exit 0 only when the applied marker next to the
#              manifest matches the desired state (manifest bytes,
#              secret file contents and the resolved certificate
#              thumbprint/serial, all hashed) AND every configured
#              target already reflects that certificate (store
#              copies, exports, private-key ACLs, service binding).
#              Used as the Puppet exec `unless` guard.
#   Apply      Resolve the certificate, and deploy only when Test
#              would fail: run the pre-deployment hook, copy the
#              certificate (with private key) into the configured
#              stores, set private-key ACLs, write PFX/PEM exports,
#              run the service-specific action (IIS binding,
#              Exchange/RDS assignment, LDAPS verification, custom
#              script), run the post-deployment hook, and record
#              the applied marker. When nothing changed, hooks are
#              NOT run and the exit code is 0.
#   DeploySet  Entry point used by win-acme renewals: a
#              certificate's optional `script` installation plugin
#              points here with a per-certificate set file listing
#              deployment manifests. The {CertThumbprint}
#              placeholder win-acme substitutes is accepted via
#              -Thumbprint so the exact newly issued certificate
#              is deployed even when several renewals coexist.
#
# Certificate resolution order: explicit -Thumbprint override,
# then the manifest's certificate.thumbprint, then friendly name
# (newest NotAfter wins), then common name. Searched stores:
# LocalMachine\My, LocalMachine\WebHosting, CurrentUser\My and
# the manifest's target stores. A private key is required for
# store copies, exports and key ACLs.
#
# Secret handling: PFX/PEM export passwords and script-target
# credential files are read from the secret files referenced by
# the (secret-free) manifest - Puppet writes them from Sensitive
# parameters. Values are only ever hashed for change detection,
# used as export passwords, or redacted from hook output; they
# are never written to files other than the exports themselves,
# never logged, and never passed as hook arguments (hooks read
# their own secrets from node-local files).
#
# Private-key material: PFX export uses the certificate's own
# CryptoAPI export. PEM private keys are built as PKCS#8 DER:
# managed ExportParameters when the .NET Framework private-key
# object is accessible (the usual case for win-acme-issued CAPI
# keys), falling back to a PowerShell 7 subprocess when present
# (needed for CNG keys whose provider type .NET Framework cannot
# map - see Get-PrivateKeyPkcs8). Encrypted PEM keys use PBES2
# with PBKDF2-HMAC-SHA256 and AES-256-CBC.
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Test', 'Apply', 'DeploySet')]
    [string]$Mode,
    [string]$ManifestPath,
    [string]$SetPath,
    [string]$Thumbprint,
    [string]$FriendlyName,
    [string]$CommonName
)

$ErrorActionPreference = 'Stop'

# ------------------------------------------------------------------
# Small helpers (mirroring win-acme-certificate.ps1 conventions)
# ------------------------------------------------------------------

function Get-Prop {
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    $prop = $Object.PSObject.Properties[$Name]
    if ($null -eq $prop) { return $null }
    return $prop.Value
}

function Get-JsonFile {
    param([string]$Path)
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) {
        throw "File not found: $Path"
    }
    return (Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json)
}

function Get-SecretFileValue {
    param([string]$Path)
    if (-not $Path) { return $null }
    if (-not (Test-Path -LiteralPath $Path)) {
        throw "Secret file not found: $Path (managed by Puppet from a Sensitive parameter)"
    }
    $value = (Get-Content -LiteralPath $Path -Raw).Trim()
    if (-not $value) {
        throw "Secret file is empty: $Path"
    }
    return $value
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
    return $Line
}


function Get-StringList {
    param($Object, [string]$Name)
    $value = Get-Prop $Object $Name
    if ($null -eq $value) { return @() }
    return @($value | ForEach-Object { [string]$_ } | Where-Object { $_ -ne '' })
}

function Get-ManifestSecretFiles {
    param($Manifest)
    $files = @()
    $exports = Get-Prop $Manifest 'exports'
    if ($exports) {
        foreach ($kind in @('pfx', 'pem')) {
            $entry = Get-Prop $exports $kind
            $passwordFile = Get-Prop $entry 'password_file'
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

function Get-ManifestSecrets {
    param($Manifest)
    $secrets = @()
    foreach ($secretPath in (Get-ManifestSecretFiles $Manifest)) {
        if (Test-Path -LiteralPath $secretPath) {
            $secrets += (Get-Content -LiteralPath $secretPath -Raw).Trim()
        }
    }
    return $secrets
}

function Get-CombinedHash {
    param([string]$Path, $Manifest, $Cert)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hash = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes((Get-Content -LiteralPath $Path -Raw).Trim()))
        foreach ($secretPath in (Get-ManifestSecretFiles $Manifest)) {
            $hash = $sha.ComputeHash([byte[]]($hash + [System.Text.Encoding]::UTF8.GetBytes((Get-SecretFileValue $secretPath))))
        }
        if ($Cert) {
            $hash = $sha.ComputeHash([byte[]]($hash + [System.Text.Encoding]::UTF8.GetBytes($Cert.Thumbprint + '|' + $Cert.SerialNumber)))
        }
        return ([System.BitConverter]::ToString($hash) -replace '-', '').ToLowerInvariant()
    }
    finally {
        $sha.Dispose()
    }
}

# ------------------------------------------------------------------
# Certificate stores
# ------------------------------------------------------------------

function ConvertFrom-StorePath {
    param([string]$StorePath)
    # Accepts 'LocalMachine\My', 'Cert:\LocalMachine\My', 'My'.
    $clean = $StorePath -replace '^Cert:\\', ''
    if ($clean -match '\\') {
        $parts = $clean -split '\\'
        return [pscustomobject]@{ Location = $parts[0]; Name = $parts[1] }
    }
    return [pscustomobject]@{ Location = 'LocalMachine'; Name = $clean }
}

function Open-CertStore {
    param([string]$StorePath, [string]$Access = 'ReadOnly')
    $parsed = ConvertFrom-StorePath $StorePath
    $location = [System.Security.Cryptography.X509Certificates.StoreLocation]$parsed.Location
    $store = New-Object System.Security.Cryptography.X509Certificates.X509Store($parsed.Name, $location)
    $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]$Access)
    return $store
}

function Get-SearchStorePaths {
    param($Manifest)
    $paths = @('LocalMachine\My', 'LocalMachine\WebHosting', 'CurrentUser\My')
    $stores = Get-StringList $Manifest 'stores'
    foreach ($store in $stores) {
        if ($store -notin $paths) { $paths += $store }
    }
    return $paths
}

function Get-EffectiveStorePaths {
    param($Manifest)
    $paths = @()
    $stores = Get-StringList $Manifest 'stores'
    foreach ($store in $stores) { $paths += $store }
    # Service integrations have a canonical store their service
    # reads the certificate (and private key) from; ensure it is
    # part of the deployment even when not listed explicitly.
    $kind = Get-Prop $Manifest 'kind'
    $implied = $null
    switch ($kind) {
        'iis' { $implied = 'LocalMachine\WebHosting' }
        'exchange' { $implied = 'LocalMachine\My' }
        'rds' { $implied = 'LocalMachine\My' }
        'ldaps' { $implied = 'LocalMachine\My' }
    }
    if ($implied -and $implied -notin $paths) { $paths += $implied }
    return $paths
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

function Resolve-Certificate {
    param($Manifest, [string]$ThumbprintOverride, [string]$FriendlyNameOverride, [string]$CommonNameOverride)
    $selector = Get-Prop $Manifest 'certificate'
    $thumbprint = $ThumbprintOverride
    if (-not $thumbprint) { $thumbprint = Get-Prop $selector 'thumbprint' }
    $friendlyName = $FriendlyNameOverride
    if (-not $friendlyName) { $friendlyName = Get-Prop $selector 'friendly_name' }
    $commonName = $CommonNameOverride
    if (-not $commonName) { $commonName = Get-Prop $selector 'common_name' }
    if ($thumbprint) { $thumbprint = $thumbprint -replace '[^0-9A-Fa-f]', '' }

    $found = @()
    foreach ($storePath in (Get-SearchStorePaths $Manifest)) {
        try {
            $store = Open-CertStore $storePath 'ReadOnly'
        }
        catch {
            continue
        }
        try {
            foreach ($cert in $store.Certificates) {
                $matches = $false
                if ($thumbprint) {
                    $matches = ($cert.Thumbprint -eq $thumbprint)
                }
                elseif ($friendlyName -and $cert.FriendlyName -and ($cert.FriendlyName -eq $friendlyName -or $cert.FriendlyName.StartsWith($friendlyName + ' @ '))) {
                    $matches = $true
                }
                elseif ($commonName -and (Get-CommonName $cert) -eq $commonName) {
                    $matches = $true
                }
                if ($matches) {
                    $found += [pscustomobject]@{
                        Cert      = $cert
                        StorePath = ('Cert:\' + $storePath)
                    }
                }
            }
        }
        finally {
            $store.Close()
        }
    }
    if ($found.Count -eq 0) {
        $desc = 'thumbprint ' + $thumbprint
        if (-not $thumbprint) { $desc = "friendly name '$friendlyName' / common name '$commonName'" }
        throw "No certificate matching $desc found in the searched stores (LocalMachine\My, LocalMachine\WebHosting, CurrentUser\My, manifest stores); cannot deploy."
    }
    # Newest expiry first; a key-bearing copy wins over a bare one.
    $sorted = $found | Sort-Object @{ Expression = { $_.Cert.HasPrivateKey }; Descending = $true },
        @{ Expression = { $_.Cert.NotAfter }; Descending = $true }
    return $sorted[0]
}

function Test-CertInStore {
    param([string]$StorePath, [string]$CertThumbprint)
    try {
        $store = Open-CertStore $StorePath 'ReadOnly'
    }
    catch {
        return $false
    }
    try {
        foreach ($cert in $store.Certificates) {
            if ($cert.Thumbprint -eq $CertThumbprint) { return $true }
        }
        return $false
    }
    finally {
        $store.Close()
    }
}

function Copy-CertToStore {
    param($Cert, [string]$StorePath)
    if (Test-CertInStore $StorePath $Cert.Thumbprint) {
        return $false
    }
    if (-not $Cert.HasPrivateKey) {
        throw "Certificate '$($Cert.Thumbprint)' has no private key; cannot copy it into $StorePath."
    }
    $store = Open-CertStore $StorePath 'ReadWrite'
    try {
        $store.Add($Cert)
    }
    finally {
        $store.Close()
    }
    if (-not (Test-CertInStore $StorePath $Cert.Thumbprint)) {
        throw "Failed to copy certificate '$($Cert.Thumbprint)' into $StorePath."
    }
    return $true
}

# ------------------------------------------------------------------
# Private key object, file path and ACLs
# ------------------------------------------------------------------

function Get-ManagedPrivateKey {
    param($Cert)
    try {
        $prop = $Cert.GetType().GetProperty('PrivateKey')
        if (-not $prop) { return $null }
        return $prop.GetValue($Cert, $null)
    }
    catch {
        # .NET Framework cannot map every CNG provider type
        # ("Invalid provider type specified"); callers fall back
        # to the native/pwsh paths below.
        return $null
    }
}

function Initialize-NativeKeyType {
    try {
        $null = [NativeKey]
        return
    }
    catch {
        # Type not loaded yet: fall through to Add-Type below.
    }
    $src = @'
using System;
using System.Runtime.InteropServices;
public static class NativeKey {
    [DllImport("crypt32.dll", SetLastError = true)]
    public static extern bool CryptAcquireCertificatePrivateKey(
        IntPtr pCertContext, uint dwFlags, IntPtr pvParameters,
        out IntPtr phCryptProvOrNCryptKey, out uint pdwKeySpec, out bool pfCallerFreeProvOrNCryptKey);
    [DllImport("ncrypt.dll", SetLastError = true)]
    public static extern int NCryptGetProperty(IntPtr hObject,
        [MarshalAs(UnmanagedType.LPWStr)] string pszProperty, byte[] pbBuffer,
        int cbBuffer, out int pcbResult, uint dwFlags);
    [DllImport("ncrypt.dll", SetLastError = true)]
    public static extern int NCryptFreeObject(IntPtr hObject);
    [DllImport("crypt32.dll", SetLastError = true)]
    public static extern bool CryptGetProvParam(IntPtr hProv, uint dwParam,
        byte[] pbData, ref uint pdwDataLen, uint dwFlags);
    [DllImport("advapi32.dll", SetLastError = true)]
    public static extern bool CryptReleaseContext(IntPtr hProv, uint dwFlags);
}
'@
    Add-Type -TypeDefinition $src -Language CSharp
}

function Find-CngKeyFile {
    param([string]$UniqueName)
    # CNG keys live below the machine store for machine keys and
    # below the user profile for user keys; search both so a
    # key created for the current user is still found (note:
    # deployments should prefer machine keys - win-acme store
    # plugins create those - because a user key is only
    # readable by its owning profile).
    $candidates = @(
        (Join-Path (Join-Path $env:ProgramData 'Microsoft\Crypto\Keys') $UniqueName),
        (Join-Path (Join-Path $env:APPDATA 'Microsoft\Crypto\Keys') $UniqueName),
        (Join-Path (Join-Path $env:LOCALAPPDATA 'Microsoft\Crypto\Keys') $UniqueName)
    )
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate) { return $candidate }
    }
    throw "CNG private key file '$UniqueName' not found in any key store location: $($candidates -join '; ')."
}

function Get-KeyFilePathViaNative {
    param($Cert, [string]$StorePath)
    Initialize-NativeKeyType
    $hKey = [IntPtr]::Zero
    $keySpec = 0
    $callerFree = $false
    # 0x00020000 (CRYPT_ACQUIRE_EXCLUSIVE_FLAG) is what working
    # scripts use for store CNG keys; plain 0 fails for some
    # keys PERSISTED by modern providers. Try exclusive first,
    # then plain, and surface the last error.
    $ok = [NativeKey]::CryptAcquireCertificatePrivateKey($Cert.Handle, 0x00020000, [IntPtr]::Zero, [ref]$hKey, [ref]$keySpec, [ref]$callerFree)
    if (-not $ok -or $hKey -eq [IntPtr]::Zero) {
        $hKey = [IntPtr]::Zero
        $ok = [NativeKey]::CryptAcquireCertificatePrivateKey($Cert.Handle, 0, [IntPtr]::Zero, [ref]$hKey, [ref]$keySpec, [ref]$callerFree)
    }
    if (-not $ok -or $hKey -eq [IntPtr]::Zero) {
        throw "CryptAcquireCertificatePrivateKey failed for certificate '$($Cert.Thumbprint)' (win32=$([Runtime.InteropServices.Marshal]::GetLastWin32Error()))."
    }
    try {
        if ($keySpec -eq [uint32]::MaxValue) {
            # NCrypt (CNG) key: the 'Unique Name' property is the
            # file name below %ProgramData%\Microsoft\Crypto\Keys.
            $size = 0
            $rc = [NativeKey]::NCryptGetProperty($hKey, 'Unique Name', $null, 0, [ref]$size, 0)
            if ($rc -ne 0 -or $size -le 0) {
                throw "NCryptGetProperty('Unique Name') failed for certificate '$($Cert.Thumbprint)' (rc=$rc)."
            }
            $buf = New-Object byte[] $size
            $rc = [NativeKey]::NCryptGetProperty($hKey, 'Unique Name', $buf, $size, [ref]$size, 0)
            if ($rc -ne 0) {
                throw "NCryptGetProperty('Unique Name') failed for certificate '$($Cert.Thumbprint)' (rc=$rc)."
            }
            $uniqueName = [Text.Encoding]::Unicode.GetString($buf).TrimEnd([char]0)
            return (Find-CngKeyFile $uniqueName)
        }
        # Legacy CryptoAPI provider: PP_CONTAINER (2) names the key
        # container below the machine or user key store.
        $len = 1024
        $buf = New-Object byte[] $len
        if (-not [NativeKey]::CryptGetProvParam($hKey, 2, $buf, [ref]$len, 0)) {
            throw "CryptGetProvParam(PP_CONTAINER) failed for certificate '$($Cert.Thumbprint)' (win32=$([Runtime.InteropServices.Marshal]::GetLastWin32Error()))."
        }
        $container = [Text.Encoding]::UTF8.GetString($buf, 0, $len).TrimEnd([char]0)
        if ($StorePath -like 'Cert:\LocalMachine\*') {
            return (Join-Path (Join-Path $env:ProgramData 'Microsoft\Crypto\RSA\MachineKeys') $container)
        }
        $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        return (Join-Path (Join-Path (Join-Path (Join-Path $env:ProgramData 'Microsoft\Crypto\RSA') $sid) $container) '.')
    }
    finally {
        if ($callerFree -and $hKey -ne [IntPtr]::Zero) {
            if ($keySpec -eq [uint32]::MaxValue) {
                [void][NativeKey]::NCryptFreeObject($hKey)
            }
            else {
                [void][NativeKey]::CryptReleaseContext($hKey, 0)
            }
        }
    }
}

function Get-CertKeyFilePath {
    param($Cert, [string]$StorePath)
    $managed = Get-ManagedPrivateKey $Cert
    $path = $null
    if ($managed) {
        try {
            $cspInfo = $managed.CspKeyContainerInfo
        }
        catch {
            $cspInfo = $null
        }
        if ($cspInfo -and $cspInfo.UniqueKeyContainerName) {
            $container = $cspInfo.UniqueKeyContainerName
            if ($cspInfo.MachineKeyStore) {
                $path = Join-Path (Join-Path $env:ProgramData 'Microsoft\Crypto\RSA\MachineKeys') $container
            }
            else {
                $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
                $path = Join-Path (Join-Path (Join-Path (Join-Path $env:ProgramData 'Microsoft\Crypto\RSA') $sid) $container) '.'
            }
        }
        else {
            try {
                $uniqueName = $managed.Key.UniqueName
                if ($uniqueName) {
                    $path = Find-CngKeyFile $uniqueName
                }
            }
            catch {
                $path = $null
            }
        }
    }
    if (-not $path) {
        $path = Get-KeyFilePathViaNative $Cert $StorePath
    }
    $path = [IO.Path]::GetFullPath($path)
    if (-not (Test-Path -LiteralPath $path)) {
        throw "Private key file for certificate '$($Cert.Thumbprint)' not found at '$path' (from store $StorePath)."
    }
    return $path
}

function Resolve-PrincipalSid {
    param([string]$Principal)
    $Principal = $Principal.TrimStart('*')
    if ($Principal -match '^S-1-') { return $Principal }
    try {
        $account = New-Object System.Security.Principal.NTAccount($Principal)
        return $account.Translate([System.Security.Principal.SecurityIdentifier]).Value
    }
    catch {
        return $null
    }
}

function Test-PrincipalHasKeyAccess {
    param([string]$KeyFile, [string]$Principal, [bool]$FullControl)
    $acl = Get-Acl -LiteralPath $KeyFile
    $sid = Resolve-PrincipalSid $Principal
    foreach ($ace in $acl.Access) {
        $identityMatches = $false
        if ($sid -and $ace.IdentityReference.Value -eq $sid) { $identityMatches = $true }
        if ($ace.IdentityReference.Value -ieq $Principal) { $identityMatches = $true }
        if (-not $identityMatches) { continue }
        if ($FullControl) {
            if (($ace.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::FullControl) -ne 0) { return $true }
        }
        else {
            $readMask = [System.Security.AccessControl.FileSystemRights]::Read -bor
            [System.Security.AccessControl.FileSystemRights]::ReadAndExecute -bor
            [System.Security.AccessControl.FileSystemRights]::FullControl -bor
            [System.Security.AccessControl.FileSystemRights]::Modify
            if (($ace.FileSystemRights -band $readMask) -ne 0) { return $true }
        }
    }
    return $false
}

function Set-PrivateKeyAcl {
    param([string]$KeyFile, [string[]]$ReadPrincipals, [string[]]$FullControlPrincipals)
    $icaclsArgs = @($KeyFile)
    foreach ($principal in $ReadPrincipals) {
        if (-not (Test-PrincipalHasKeyAccess $KeyFile $principal $false)) {
            $icaclsArgs += @('/grant:r', "${principal}:(R)")
        }
    }
    foreach ($principal in $FullControlPrincipals) {
        if (-not (Test-PrincipalHasKeyAccess $KeyFile $principal $true)) {
            $icaclsArgs += @('/grant:r', "${principal}:(F)")
        }
    }
    if ($icaclsArgs.Count -le 1) { return $false }
    $output = & icacls.exe @icaclsArgs 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "icacls failed while granting private-key access on '$KeyFile' (exit $LASTEXITCODE): $($output -join ' ')"
    }
    return $true
}

# ------------------------------------------------------------------
# DER / PKCS#8 / PEM encoding
# ------------------------------------------------------------------

function ConvertTo-DerLength {
    param([int]$Length)
    if ($Length -lt 128) { return [byte[]]@($Length) }
    $bytes = @()
    $remaining = $Length
    while ($remaining -gt 0) {
        $bytes = @([byte]($remaining % 256)) + $bytes
        # Floor, not [int] cast: PowerShell rounds numeric
        # conversions (1248/256 = 4.875 -> 5), which would
        # corrupt every DER length of 256+ bytes whose next
        # byte is >= 128.
        $remaining = [int][math]::Floor($remaining / 256)
    }
    return [byte[]](@(([byte](128 + $bytes.Count))) + $bytes)
}

function ConvertTo-DerTlv {
    param([byte]$Tag, [byte[]]$Content)
    $result = [System.Collections.Generic.List[byte]]::new()
    $result.Add($Tag)
    foreach ($b in (ConvertTo-DerLength $Content.Count)) { $result.Add($b) }
    $result.AddRange($Content)
    return $result.ToArray()
}

function ConvertTo-DerSequence {
    param([byte[]]$Content)
    return (ConvertTo-DerTlv 0x30 $Content)
}

function ConvertTo-DerOctetString {
    param([byte[]]$Content)
    return (ConvertTo-DerTlv 0x04 $Content)
}

function ConvertTo-DerNull {
    return [byte[]]@(0x05, 0x00)
}

function ConvertTo-DerInteger {
    param([byte[]]$UnsignedBigEndian)
    $bytes = @($UnsignedBigEndian)
    while ($bytes.Count -gt 1 -and $bytes[0] -eq 0) {
        $bytes = $bytes[1..($bytes.Count - 1)]
    }
    if ($bytes.Count -eq 0) { $bytes = @(0) }
    if ($bytes[0] -ge 128) { $bytes = @(0) + $bytes }
    return (ConvertTo-DerTlv 0x02 ([byte[]]$bytes))
}

function ConvertTo-DerOid {
    param([string]$Oid)
    $parts = $Oid -split '\.'
    $result = [System.Collections.Generic.List[byte]]::new()
    $result.Add([byte](([int]$parts[0] * 40) + [int]$parts[1]))
    for ($i = 2; $i -lt $parts.Count; $i++) {
        $value = [uint64]$parts[$i]
        $chunk = @()
        if ($value -eq 0) { $chunk = @(0) }
        while ($value -gt 0) {
            $chunk = @([byte]($value % 128)) + $chunk
            $value = [uint64]([math]::Floor($value / 128))
        }
        for ($j = 0; $j -lt $chunk.Count - 1; $j++) {
            $chunk[$j] = [byte]($chunk[$j] -bor 128)
        }
        foreach ($b in $chunk) { $result.Add($b) }
    }
    return (ConvertTo-DerTlv 0x06 $result.ToArray())
}

function Join-DerBytes {
    param([byte[][]]$Parts)
    $result = [System.Collections.Generic.List[byte]]::new()
    foreach ($part in $Parts) {
        if ($part) { $result.AddRange($part) }
    }
    return $result.ToArray()
}

function New-RsaPkcs8 {
    param($Parameters)
    $pkcs1 = ConvertTo-DerSequence (Join-DerBytes @(
        (ConvertTo-DerInteger ([byte[]]@(0)),
        (ConvertTo-DerInteger $Parameters.Modulus),
        (ConvertTo-DerInteger $Parameters.Exponent),
        (ConvertTo-DerInteger $Parameters.D),
        (ConvertTo-DerInteger $Parameters.P),
        (ConvertTo-DerInteger $Parameters.Q),
        (ConvertTo-DerInteger $Parameters.DP),
        (ConvertTo-DerInteger $Parameters.DQ),
        (ConvertTo-DerInteger $Parameters.InverseQ))
    ))
    $algorithm = ConvertTo-DerSequence (Join-DerBytes @(
        (ConvertTo-DerOid '1.2.840.113549.1.1.1'),
        (ConvertTo-DerNull)))
    return (ConvertTo-DerSequence (Join-DerBytes @(
        (ConvertTo-DerInteger ([byte[]]@(0))),
        $algorithm,
        (ConvertTo-DerOctetString $pkcs1))))
}

function Get-EcCurveOid {
    param($Parameters)
    try {
        $oid = $Parameters.Curve.Oid.Value
        if ($oid) { return $oid }
    }
    catch {
        # Fall through to the size-based mapping below.
    }
    switch ($Parameters.Q.X.Count) {
        24 { return '1.2.840.10045.3.1.1' } # secp192r1
        28 { return '1.3.132.0.33' }   # secp224r1
        32 { return '1.2.840.10045.3.1.7' } # secp256r1
        48 { return '1.3.132.0.34' }   # secp384r1
        66 { return '1.3.132.0.35' }   # secp521r1
        default {
            throw "Unsupported EC key size ($($Parameters.Q.X.Count) bytes per coordinate); cannot determine the curve OID for PEM export."
        }
    }
}

function New-EcPkcs8 {
    param($Parameters)
    $curveOid = Get-EcCurveOid $Parameters
    $point = [byte[]]@(4) + [byte[]]$Parameters.Q.X + [byte[]]$Parameters.Q.Y
    $bitString = ConvertTo-DerTlv 0x03 ([byte[]]@(0) + $point)
    $sec1 = ConvertTo-DerSequence (Join-DerBytes @(
        (ConvertTo-DerInteger ([byte[]]@(1))),
        (ConvertTo-DerOctetString ([byte[]]$Parameters.D)),
        (ConvertTo-DerTlv 0xA0 (ConvertTo-DerOid $curveOid)),
        (ConvertTo-DerTlv 0xA1 $bitString)))
    $algorithm = ConvertTo-DerSequence (Join-DerBytes @(
        (ConvertTo-DerOid '1.2.840.10045.2.1'),
        (ConvertTo-DerOid $curveOid)))
    return (ConvertTo-DerSequence (Join-DerBytes @(
        (ConvertTo-DerInteger ([byte[]]@(0))),
        $algorithm,
        (ConvertTo-DerOctetString $sec1))))
}

function Get-PrivateKeyPkcs8ViaPwsh {
    param($Cert)
    $pwsh = $null
    $cmd = Get-Command 'pwsh.exe' -ErrorAction SilentlyContinue
    if ($cmd) { $pwsh = $cmd.Source }
    elseif (Test-Path 'C:\Program Files\PowerShell\7\pwsh.exe') { $pwsh = 'C:\Program Files\PowerShell\7\pwsh.exe' }
    if (-not $pwsh) { return $null }
    $snippet = @"
`$ErrorActionPreference = 'Stop'
`$thumb = '$($Cert.Thumbprint)'
`$found = `$null
foreach (`$storeSpec in @(@('My', 'LocalMachine'), @('WebHosting', 'LocalMachine'), @('My', 'CurrentUser'))) {
    `$store = New-Object System.Security.Cryptography.X509Certificates.X509Store(`$storeSpec[0], [System.Security.Cryptography.X509Certificates.StoreLocation]`$storeSpec[1])
    try {
        `$store.Open('ReadOnly')
        `$found = `$store.Certificates | Where-Object Thumbprint -eq `$thumb | Select-Object -First 1
    }
    catch {
        `$found = `$null
    }
    finally {
        `$store.Close()
    }
    if (`$found) { break }
}
if (-not `$found -or -not `$found.HasPrivateKey) { exit 3 }
`$pk = `$null
try { `$pk = `$found.GetType().GetProperty('PrivateKey').GetValue(`$found, `$null) } catch { `$pk = `$null }
if (`$null -eq `$pk) { `$pk = `$found.PrivateKey }
if (`$null -eq `$pk) { exit 4 }
`$der = `$pk.ExportPkcs8PrivateKey()
[Convert]::ToBase64String(`$der)
"@
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($snippet))
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $rawOutput = & $pwsh -NoProfile -NonInteractive -EncodedCommand $encoded 2>&1
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previousPreference
    }
    if ($exitCode -ne 0) { return $null }
    $b64 = (@($rawOutput) | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ -match '^[A-Za-z0-9+/=]+$' } | Select-Object -Last 1)
    if (-not $b64) { return $null }
    return [Convert]::FromBase64String($b64)
}

function Get-PrivateKeyPkcs8 {
    param($Cert)
    $managed = Get-ManagedPrivateKey $Cert
    if ($managed) {
        try {
            $params = $managed.ExportParameters($true)
            if ($managed -is [System.Security.Cryptography.RSA]) {
                return (New-RsaPkcs8 $params)
            }
            if ($managed -is [System.Security.Cryptography.ECDsa]) {
                return (New-EcPkcs8 $params)
            }
            throw "Unsupported private key type '$($managed.GetType().FullName)' for PEM export (RSA and ECDSA are supported)."
        }
        catch {
            # Key not exportable through the managed object
            # (export policy) or getter quirks: try pwsh below.
        }
    }
    $viaPwsh = Get-PrivateKeyPkcs8ViaPwsh $Cert
    if ($viaPwsh) { return $viaPwsh }
    throw "Cannot export the private key of certificate '$($Cert.Thumbprint)' for PEM deployment: the key is not exportable through .NET Framework and no PowerShell 7 (pwsh) fallback is available. Ensure the issuing store plugin marks keys exportable (win_acme class private_key_exportable), or install PowerShell 7 on the node."
}

function New-Pbes2EncryptedPkcs8 {
    param([byte[]]$Pkcs8Der, [string]$Password)
    $salt = New-Object byte[] 16
    $iv = New-Object byte[] 16
    $rng = [System.Security.Cryptography.RNGCryptoServiceProvider]::new()
    try {
        $rng.GetBytes($salt)
        $rng.GetBytes($iv)
    }
    finally {
        $rng.Dispose()
    }
    $iterations = 100000
    $key = $null
    try {
        $pbkdf2 = New-Object System.Security.Cryptography.Rfc2898DeriveBytes($Password, $salt, $iterations, [System.Security.Cryptography.HashAlgorithmName]::SHA256)
        $key = $pbkdf2.GetBytes(32)
    }
    catch {
        # .NET Framework without the HashAlgorithmName overload:
        # manual single-block PBKDF2-HMAC-SHA256 (dkLen = 32).
        $hmac = [System.Security.Cryptography.HMACSHA256]::new([byte[]][Text.Encoding]::UTF8.GetBytes($Password))
        try {
            $input = [byte[]]($salt + [byte[]]@(0, 0, 0, 1))
            $u = $hmac.ComputeHash($input)
            $t = [byte[]]$u
            for ($i = 1; $i -lt $iterations; $i++) {
                $u = $hmac.ComputeHash([byte[]]$u)
                for ($j = 0; $j -lt $t.Count; $j++) { $t[$j] = [byte]($t[$j] -bxor $u[$j]) }
            }
            $key = $t
        }
        finally {
            $hmac.Dispose()
        }
    }
    $aes = [System.Security.Cryptography.AesManaged]::new()
    try {
        $aes.KeySize = 256
        $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
        $aes.Key = $key
        $aes.IV = $iv
        $encryptor = $aes.CreateEncryptor()
        try {
            $cipher = $encryptor.TransformFinalBlock($Pkcs8Der, 0, $Pkcs8Der.Count)
        }
        finally {
            $encryptor.Dispose()
        }
    }
    finally {
        $aes.Dispose()
    }
    $iterBytes = [byte[]]@(
        [byte](($iterations -shr 16) -band 255),
        [byte](($iterations -shr 8) -band 255),
        [byte]($iterations -band 255))
    $pbkdf2Params = ConvertTo-DerSequence (Join-DerBytes @(
        (ConvertTo-DerOctetString $salt),
        (ConvertTo-DerInteger $iterBytes),
        (ConvertTo-DerSequence (Join-DerBytes @(
            (ConvertTo-DerOid '1.2.840.113549.2.9'),
            (ConvertTo-DerNull))))))
    $pbkdf2Algo = ConvertTo-DerSequence (Join-DerBytes @(
        (ConvertTo-DerOid '1.2.840.113549.1.5.12'),
        $pbkdf2Params))
    $cipherAlgo = ConvertTo-DerSequence (Join-DerBytes @(
        (ConvertTo-DerOid '2.16.840.1.101.3.4.1.42'),
        (ConvertTo-DerOctetString $iv)))
    $pbes2Algo = ConvertTo-DerSequence (Join-DerBytes @(
        (ConvertTo-DerOid '1.2.840.113549.1.5.13'),
        (ConvertTo-DerSequence (Join-DerBytes @($pbkdf2Algo, $cipherAlgo)))))
    return (ConvertTo-DerSequence (Join-DerBytes @(
        $pbes2Algo,
        (ConvertTo-DerOctetString $cipher))))
}

function ConvertTo-Pem {
    param([string]$Label, [byte[]]$DerBytes)
    $b64 = [Convert]::ToBase64String($DerBytes)
    $lines = @()
    for ($i = 0; $i -lt $b64.Length; $i += 64) {
        $lines += $b64.Substring($i, [Math]::Min(64, $b64.Length - $i))
    }
    return ("-----BEGIN $Label-----`n" + ($lines -join "`n") + "`n-----END $Label-----`n")
}

function Ensure-Directory {
    param([string]$Path)
    if ($Path -and -not (Test-Path -LiteralPath $Path)) {
        New-Item -ItemType Directory -Path $Path -Force | Out-Null
    }
}

function Get-SanitizedFileName {
    param([string]$Name)
    $clean = $Name -replace '[\\/:*?"<>|]', '_'
    $clean = $clean.TrimStart('.')
    if (-not $clean) { $clean = 'certificate' }
    return $clean
}

function Get-ExportFileName {
    param($ExportEntry, $Cert)
    $filename = Get-Prop $ExportEntry 'filename'
    if (-not $filename) {
        $filename = Get-CommonName $Cert
    }
    return (Get-SanitizedFileName $filename)
}

function Get-ChainCertificates {
    param($Cert)
    $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
    try {
        $chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
        [void]$chain.Build($Cert)
        $elements = @($chain.ChainElements)
        if ($elements.Count -le 1) { return @() }
        $last = $elements[$elements.Count - 1]
        $take = $elements.Count - 1
        if ($last.Certificate.Subject -eq $last.Certificate.Issuer) {
            $take = $elements.Count - 2
        }
        $result = @()
        for ($i = 1; $i -le $take; $i++) {
            $result += $elements[$i].Certificate
        }
        return $result
    }
    finally {
        $chain.Dispose()
    }
}

# ------------------------------------------------------------------
# Exports
# ------------------------------------------------------------------

function Test-PfxExport {
    param($Manifest, $Cert)
    $entry = Get-Prop (Get-Prop $Manifest 'exports') 'pfx'
    if (-not $entry) { return $true }
    $path = Get-Prop $entry 'path'
    $file = Join-Path $path ((Get-ExportFileName $entry $Cert) + '.pfx')
    if (-not (Test-Path -LiteralPath $file)) { return $false }
    try {
        $passwordFile = Get-Prop $entry 'password_file'
        $bytes = [IO.File]::ReadAllBytes($file)
        $loaded = $null
        if ($passwordFile) {
            $loaded = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new([byte[]]$bytes, (Get-SecretFileValue $passwordFile))
        }
        else {
            $loaded = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new([byte[]]$bytes)
        }
        return ($loaded.Thumbprint -eq $Cert.Thumbprint)
    }
    catch {
        return $false
    }
}

function Test-PemExport {
    param($Manifest, $Cert)
    $entry = Get-Prop (Get-Prop $Manifest 'exports') 'pem'
    if (-not $entry) { return $true }
    $path = Get-Prop $entry 'path'
    $name = Get-ExportFileName $entry $Cert
    $crtFile = Join-Path $path ($name + '-crt.pem')
    $keyFile = Join-Path $path ($name + '-key.pem')
    if (-not (Test-Path -LiteralPath $crtFile) -or -not (Test-Path -LiteralPath $keyFile)) { return $false }
    try {
        $crtText = Get-Content -LiteralPath $crtFile -Raw
        if ($crtText -notmatch 'BEGIN CERTIFICATE') { return $false }
        $b64 = (($crtText -split "`n" | Where-Object { $_.Trim() -ne '' -and $_ -notmatch 'BEGIN|END' }) -join '').Trim()
        $der = [Convert]::FromBase64String($b64)
        $loaded = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new([byte[]]$der)
        return ($loaded.Thumbprint -eq $Cert.Thumbprint)
    }
    catch {
        return $false
    }
}

function Write-PfxExport {
    param($Manifest, $Cert, [string[]]$Secrets)
    $entry = Get-Prop (Get-Prop $Manifest 'exports') 'pfx'
    if (-not $entry) { return }
    $path = Get-Prop $entry 'path'
    Ensure-Directory $path
    $file = Join-Path $path ((Get-ExportFileName $entry $Cert) + '.pfx')
    $passwordFile = Get-Prop $entry 'password_file'
    $bytes = $null
    if ($passwordFile) {
        $bytes = $Cert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pfx, (Get-SecretFileValue $passwordFile))
    }
    else {
        $bytes = $Cert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pfx)
    }
    [IO.File]::WriteAllBytes($file, $bytes)
    Write-Output "PFX export written: $file"
}

function Write-PemExport {
    param($Manifest, $Cert, [string[]]$Secrets)
    $entry = Get-Prop (Get-Prop $Manifest 'exports') 'pem'
    if (-not $entry) { return }
    $path = Get-Prop $entry 'path'
    Ensure-Directory $path
    $name = Get-ExportFileName $entry $Cert
    $passwordFile = Get-Prop $entry 'password_file'
    $password = $null
    if ($passwordFile) { $password = Get-SecretFileValue $passwordFile }

    $certDer = $Cert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert)
    [IO.File]::WriteAllText((Join-Path $path ($name + '-crt.pem')), (ConvertTo-Pem 'CERTIFICATE' $certDer), [Text.Encoding]::ASCII)

    $pkcs8 = Get-PrivateKeyPkcs8 $Cert
    if ($password) {
        $keyDer = New-Pbes2EncryptedPkcs8 $pkcs8 $password
        $keyLabel = 'ENCRYPTED PRIVATE KEY'
    }
    else {
        $keyDer = $pkcs8
        $keyLabel = 'PRIVATE KEY'
    }
    [IO.File]::WriteAllText((Join-Path $path ($name + '-key.pem')), (ConvertTo-Pem $keyLabel $keyDer), [Text.Encoding]::ASCII)

    $intermediates = @(Get-ChainCertificates $Cert)
    $chainText = ConvertTo-Pem 'CERTIFICATE' $certDer
    $chainOnlyText = ''
    foreach ($chainCert in $intermediates) {
        $chainDer = $chainCert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert)
        $pem = ConvertTo-Pem 'CERTIFICATE' $chainDer
        $chainText += $pem
        $chainOnlyText += $pem
    }
    [IO.File]::WriteAllText((Join-Path $path ($name + '-chain.pem')), $chainText, [Text.Encoding]::ASCII)
    [IO.File]::WriteAllText((Join-Path $path ($name + '-chain-only.pem')), $chainOnlyText, [Text.Encoding]::ASCII)
    Write-Output "PEM exports written under $path (prefix $name)"
}

# ------------------------------------------------------------------
# Hooks and custom scripts
# ------------------------------------------------------------------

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

function Invoke-HookScript {
    param($Hook, $Context, [string[]]$Secrets)
    if (-not $Hook) { return }
    $script = Get-Prop $Hook 'script'
    if (-not $script) { return }
    if (-not (Test-Path -LiteralPath $script)) {
        throw "Deployment hook script not found: $script"
    }
    $argumentsText = [string](Get-Prop $Hook 'arguments')
    foreach ($key in $Context.Keys) {
        $argumentsText = $argumentsText.Replace('{' + $key + '}', [string]$Context[$key])
    }
    $hookArgs = @(Split-ArgumentString $argumentsText)
    Write-Output "Running deployment hook: $script $argumentsText"
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        if ($script -match '\.ps1$') {
            $rawOutput = & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File $script @hookArgs 2>&1
        }
        else {
            $rawOutput = & $script @hookArgs 2>&1
        }
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previousPreference
    }
    foreach ($line in @($rawOutput)) {
        $text = Redact-Line ([string]$line) $Secrets
        if ($text) { Write-Output "  hook: $text" }
    }
    if ($exitCode -ne 0) {
        throw "Deployment hook '$script' failed with exit code $exitCode."
    }
}

function Get-HookContext {
    param($Manifest, [string]$ManifestPath, $Cert, [string]$StorePath)
    $pfxEntry = Get-Prop (Get-Prop $Manifest 'exports') 'pfx'
    $pemEntry = Get-Prop (Get-Prop $Manifest 'exports') 'pem'
    $pfxPath = ''
    if ($pfxEntry) { $pfxPath = Join-Path (Get-Prop $pfxEntry 'path') ((Get-ExportFileName $pfxEntry $Cert) + '.pfx') }
    $pemPath = ''
    if ($pemEntry) { $pemPath = Get-Prop $pemEntry 'path' }
    $credentialDir = ''
    $scriptTarget = Get-Prop $Manifest 'script_target'
    if ($scriptTarget) { $credentialDir = [string](Get-Prop $scriptTarget 'credential_dir') }
    return @{
        Thumbprint      = $Cert.Thumbprint
        FriendlyName    = $Cert.FriendlyName
        CommonName      = (Get-CommonName $Cert)
        StorePath       = $StorePath
        DeploymentTitle = [string](Get-Prop $Manifest 'title')
        DeploymentKind  = [string](Get-Prop $Manifest 'kind')
        ManifestPath    = $ManifestPath
        PfxPath         = $pfxPath
        PemPath         = $pemPath
        CredentialDir   = $credentialDir
    }
}

# ------------------------------------------------------------------
# IIS
# ------------------------------------------------------------------

function Get-IISBindingInformation {
    param($Target)
    $ip = [string](Get-Prop $Target 'ip_address')
    if (-not $ip) { $ip = '*' }
    $port = Get-Prop $Target 'port'
    if ($null -eq $port) { $port = 443 }
    $hostHeader = [string](Get-Prop $Target 'host_header')
    return ("{0}:{1}:{2}" -f $ip, $port, $hostHeader)
}

function Get-IISSite {
    param($ServerManager, $Target)
    $siteName = Get-Prop $Target 'site_name'
    $siteId = Get-Prop $Target 'site_id'
    foreach ($site in $ServerManager.Sites) {
        if ($siteName -and $site.Name -ieq $siteName) { return $site }
        if ($null -ne $siteId -and $site.Id -eq [int]$siteId) { return $site }
    }
    return $null
}

function Open-IISServerManager {
    # One ServerManager per process: opening a second instance
    # after disposing the first makes CommitChanges fail with
    # 0x80070520 in service contexts (observed on Windows
    # Server 2025), and Test+Apply in one run needs two reads.
    # The engine is a short-lived process, so the instance is
    # deliberately not disposed.
    if ($script:IisServerManager) { return $script:IisServerManager }
    $dll = "$env:windir\System32\inetsrv\Microsoft.Web.Administration.dll"
    if (-not (Test-Path -LiteralPath $dll)) {
        throw "IIS is not installed on this node (Microsoft.Web.Administration.dll not found at $dll); cannot manage IIS bindings."
    }
    Add-Type -Path $dll
    # The explicit applicationHost.config path overload is
    # required: the default constructor fails with 0x80070520
    # (no logon session) under SYSTEM/service contexts.
    $configPath = "$env:windir\System32\inetsrv\config\applicationHost.config"
    $script:IisServerManager = New-Object Microsoft.Web.Administration.ServerManager($configPath)
    return $script:IisServerManager
}

function Test-IISDeployment {
    param($Manifest, $Cert)
    $target = Get-Prop $Manifest 'target'
    $sm = Open-IISServerManager
    try {
        $site = Get-IISSite $sm $target
        if (-not $site) {
            throw "IIS site not found (site_name='$(Get-Prop $target 'site_name')', site_id=$(Get-Prop $target 'site_id'))."
        }
        $info = Get-IISBindingInformation $target
        $binding = $site.Bindings | Where-Object { $_.Protocol -eq 'https' -and $_.BindingInformation -ieq $info } | Select-Object -First 1
        if (-not $binding) { return $false }
        $hashBytes = $binding.CertificateHash
        $hashHex = if ($hashBytes) { ($hashBytes | ForEach-Object { $_.ToString('X2') }) -join '' } else { '' }
        $expectedFlags = Get-Prop $target 'ssl_flags'
        if ($null -eq $expectedFlags) { $expectedFlags = 1 }
        return ($hashHex -eq $Cert.Thumbprint -and [int]$binding.SslFlags -eq [int]$expectedFlags)
    }
    finally {
        # ServerManager deliberately not disposed: see
        # Open-IISServerManager (one instance per process).
    }
}

function Get-IISAppPoolIdentityPrincipal {
    param([string]$AppPoolName)
    # Resolved through ServerManager, NOT the WebAdministration
    # PowerShell module: importing that module in this process
    # before CommitChanges breaks the commit with 0x80070520
    # (observed on Server 2025), and this lookup runs during
    # Test-Deployment, i.e. before the IIS write.
    $sm = Open-IISServerManager
    $pool = $sm.ApplicationPools | Where-Object { $_.Name -ieq $AppPoolName } | Select-Object -First 1
    if (-not $pool) {
        throw "IIS app pool not found: $AppPoolName"
    }
    $identityType = [string]$pool.ProcessModel.IdentityType
    switch ($identityType) {
        'SpecificUser' {
            $userName = [string]$pool.ProcessModel.UserName
            if (-not $userName) { throw "App pool '$AppPoolName' uses a specific user identity but processModel.userName is empty." }
            return $userName
        }
        'LocalSystem' { return 'NT AUTHORITY\SYSTEM' }
        'LocalService' { return 'NT AUTHORITY\LOCAL SERVICE' }
        'NetworkService' { return 'NT AUTHORITY\NETWORK SERVICE' }
        default {
            # ApplicationPoolIdentity (the default): grant to
            # the per-pool virtual account by name (icacls and
            # the ACL test both resolve it to its SID).
            return "IIS APPPOOL\$AppPoolName"
        }
    }
}

function Apply-IISDeployment {
    param($Manifest, $Cert)
    $target = Get-Prop $Manifest 'target'
    $changed = $false
    # Fresh ServerManager for the write: committing on an
    # instance already used for reads (pool lookup, test
    # checks) fails with 0x80070520 in service contexts on
    # Server 2025 (observed); a dedicated instance at write
    # time is the reliable pattern.
    $script:IisServerManager = $null
    $sm = Open-IISServerManager
    try {
        $site = Get-IISSite $sm $target
        if (-not $site) {
            throw "IIS site not found (site_name='$(Get-Prop $target 'site_name')', site_id=$(Get-Prop $target 'site_id'))."
        }
        $info = Get-IISBindingInformation $target
        $thumbBytes = New-Object byte[] 20
        for ($i = 0; $i -lt 20; $i++) {
            $thumbBytes[$i] = [Convert]::ToByte($Cert.Thumbprint.Substring($i * 2, 2), 16)
        }
        $expectedFlags = Get-Prop $target 'ssl_flags'
        if ($null -eq $expectedFlags) { $expectedFlags = 1 }
        $binding = $site.Bindings | Where-Object { $_.Protocol -eq 'https' -and $_.BindingInformation -ieq $info } | Select-Object -First 1
        if (-not $binding) {
            $binding = $site.Bindings.Add($info, $thumbBytes, 'https')
            $changed = $true
            Write-Output "IIS: created https binding $info on site '$($site.Name)'."
        }
        $existingHashBytes = $binding.CertificateHash
        $currentHex = if ($existingHashBytes) { ($existingHashBytes | ForEach-Object { $_.ToString('X2') }) -join '' } else { '' }
        if ($currentHex -ne $Cert.Thumbprint) {
            $changed = $true
            Write-Output "IIS: binding $info now uses certificate $($Cert.Thumbprint)."
        }
        if ($binding.CertificateStoreName -ne 'WebHosting') {
            $changed = $true
        }
        if ([int]$binding.SslFlags -ne [int]$expectedFlags) {
            $changed = $true
        }
        # Always assign: bindings created via Add() report the
        # hash in-memory yet serialize without it unless the
        # property is explicitly set (observed on Server 2025).
        $binding.CertificateHash = $thumbBytes
        $binding.CertificateStoreName = 'WebHosting'
        $binding.SslFlags = [Enum]::ToObject([Microsoft.Web.Administration.SslFlags], [int]$expectedFlags)
        if ($changed) {
            # WAS activation can fail transiently on commit
            # (0x80070520 while the worker process/account
            # logon settles - observed in multi-minute windows
            # on a heavily loaded node); retry a few times
            # before failing loudly.
            $commitError = $null
            for ($attempt = 1; $attempt -le 3; $attempt++) {
                try {
                    $sm.CommitChanges()
                    $commitError = $null
                    break
                }
                catch {
                    $commitError = $_
                    if ($attempt -lt 3) { Start-Sleep -Seconds 3 }
                }
            }
            if ($commitError) {
                throw $commitError.Exception.Message
            }
        }
    }
    finally {
        # ServerManager deliberately not disposed: see
        # Open-IISServerManager (one instance per process).
    }
    $recycle = [string](Get-Prop $target 'recycle_app_pool')
    $appPoolName = [string](Get-Prop $target 'app_pool_name')
    if ($changed -and $recycle -eq 'on_change' -and $appPoolName) {
        Import-Module WebAdministration -ErrorAction Stop
        Write-Output "IIS: recycling app pool '$appPoolName' after certificate change."
        Restart-WebAppPool -Name $appPoolName | Out-Null
    }
    return $changed
}

# ------------------------------------------------------------------
# Exchange Server
# ------------------------------------------------------------------

function Assert-ExchangeCmdlets {
    if (-not (Get-Command 'Enable-ExchangeCertificate' -ErrorAction SilentlyContinue) -or
        -not (Get-Command 'Get-ExchangeCertificate' -ErrorAction SilentlyContinue)) {
        throw "Exchange cmdlets (Enable-ExchangeCertificate/Get-ExchangeCertificate) not found in this session; declare this deployment only on Exchange servers and run it from an Exchange Management Shell session (the Puppet agent / SYSTEM scheduled-task context must have the Exchange snap-in available)."
    }
}

function Test-ExchangeDeployment {
    param($Manifest, $Cert)
    $target = Get-Prop $Manifest 'target'
    Assert-ExchangeCmdlets
    $serverName = Get-Prop $target 'server_name'
    $params = @{ Thumbprint = $Cert.Thumbprint; ErrorAction = 'Stop' }
    if ($serverName) { $params['Server'] = $serverName }
    $exchangeCert = Get-ExchangeCertificate @params
    if (-not $exchangeCert) { return $false }
    $actualServices = @($exchangeCert.Services | ForEach-Object { [string]$_ })
    foreach ($service in (Get-StringList $target 'services')) {
        if ([string]$service -notin $actualServices) { return $false }
    }
    return $true
}

function Apply-ExchangeDeployment {
    param($Manifest, $Cert)
    $target = Get-Prop $Manifest 'target'
    Assert-ExchangeCmdlets
    if (Test-ExchangeDeployment $Manifest $Cert) { return $false }
    $serverName = Get-Prop $target 'server_name'
    $params = @{
        Thumbprint = $Cert.Thumbprint
        Services   = ((Get-StringList $target 'services') -join ',')
        Confirm    = $false
        Force      = $true
        ErrorAction = 'Stop'
    }
    if ($serverName) { $params['Server'] = $serverName }
    Enable-ExchangeCertificate @params | Out-Null
    Write-Output "Exchange: certificate $($Cert.Thumbprint) enabled for services $((Get-StringList $target 'services') -join ',')."
    if (Get-Prop $target 'restart_services') {
        $transport = Get-Service -Name 'MSExchangeTransport' -ErrorAction SilentlyContinue
        if ($transport) {
            Restart-Service -Name 'MSExchangeTransport' -Force -ErrorAction Stop
            Write-Output "Exchange: restarted MSExchangeTransport."
        }
    }
    return $true
}

# ------------------------------------------------------------------
# Remote Desktop Services
# ------------------------------------------------------------------

function Assert-RDSCmdlets {
    if (-not (Get-Command 'Set-RDCertificate' -ErrorAction SilentlyContinue) -or
        -not (Get-Command 'Get-RDCertificate' -ErrorAction SilentlyContinue)) {
        throw "RDS cmdlets (Set-RDCertificate/Get-RDCertificate, RDMgmt module) not found in this session; declare this deployment only on RDS servers (connection broker / gateway / web access) with the Remote Desktop Services PowerShell module installed."
    }
}

function Test-RDSDeployment {
    param($Manifest, $Cert)
    $target = Get-Prop $Manifest 'target'
    Assert-RDSCmdlets
    $broker = Get-Prop $target 'connection_broker'
    foreach ($role in (Get-StringList $target 'roles')) {
        $params = @{ Role = [string]$role; ErrorAction = 'Stop' }
        if ($broker) { $params['ConnectionBroker'] = $broker }
        try {
            $rdCert = Get-RDCertificate @params
        }
        catch {
            throw "RDS role check for '$role' failed: $($_.Exception.Message) Declare RDS deployments only on servers that are part of an RDS deployment (connection broker, gateway or web access)."
        }
        $thumb = [string](Get-Prop $rdCert 'Thumbprint')
        $thumb = $thumb -replace '[^\da-fA-F]', ''
        if ($thumb -ine $Cert.Thumbprint) { return $false }
    }
    return $true
}

function Apply-RDSDeployment {
    param($Manifest, $Cert)
    $target = Get-Prop $Manifest 'target'
    Assert-RDSCmdlets
    if (Test-RDSDeployment $Manifest $Cert) { return $false }
    $broker = Get-Prop $target 'connection_broker'
    foreach ($role in (Get-StringList $target 'roles')) {
        $params = @{ Role = [string]$role; Thumbprint = $Cert.Thumbprint; Force = $true; ErrorAction = 'Stop' }
        if ($broker) { $params['ConnectionBroker'] = $broker }
        Set-RDCertificate @params | Out-Null
        Write-Output "RDS: role $role now uses certificate $($Cert.Thumbprint)."
    }
    return $true
}

# ------------------------------------------------------------------
# LDAPS (Active Directory Domain Services)
# ------------------------------------------------------------------

function Test-LdapsCertificateShape {
    param($Cert, [string]$DnsName)
    $problems = @()
    $ekuFound = $false
    # Server Authentication OID 1.3.6.1.5.5.7.3.1 in DER form.
    # Searched in the raw extension value because
    # EnhancedKeyUsageList[].Value reads back empty under
    # Windows PowerShell 5.1 for store-loaded certificates.
    $ekuDerNeedle = [byte[]]@(0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01)
    foreach ($extension in $Cert.Extensions) {
        if ($extension.Oid.Value -eq '2.5.29.37') {
            foreach ($eku in $extension.EnhancedKeyUsageList) {
                if ($eku.Value -eq '1.3.6.1.5.5.7.3.1') { $ekuFound = $true }
            }
            $raw = [byte[]]$extension.RawData
            for ($i = 0; $i -le $raw.Count - $ekuDerNeedle.Count; $i++) {
                $matches = $true
                for ($j = 0; $j -lt $ekuDerNeedle.Count; $j++) {
                    if ($raw[$i + $j] -ne $ekuDerNeedle[$j]) { $matches = $false; break }
                }
                if ($matches) { $ekuFound = $true; break }
            }
        }
    }
    if (-not $ekuFound) {
        $problems += "certificate lacks the Server Authentication EKU (1.3.6.1.5.5.7.3.1) required by AD DS LDAPS"
    }
    $sanFound = $false
    foreach ($extension in $Cert.Extensions) {
        if ($extension.Oid.Value -eq '2.5.29.17') {
            $sanText = $extension.Format($false)
            foreach ($nameEntry in ($sanText -split ', ')) {
                if ($nameEntry -ieq ('DNS Name=' + $DnsName)) { $sanFound = $true }
            }
        }
    }
    if (-not $sanFound) {
        $problems += "certificate SAN does not contain DNS name '$DnsName' required by AD DS LDAPS"
    }
    return $problems
}

function Test-LdapsDeployment {
    param($Manifest, $Cert)
    $target = Get-Prop $Manifest 'target'
    $dnsName = [string](Get-Prop $target 'dns_name')
    $problems = Test-LdapsCertificateShape $Cert $dnsName
    if ($problems.Count -gt 0) { return $false }
    return (Test-CertInStore 'LocalMachine\My' $Cert.Thumbprint)
}

function Apply-LdapsDeployment {
    param($Manifest, $Cert)
    $target = Get-Prop $Manifest 'target'
    $dnsName = [string](Get-Prop $target 'dns_name')
    $problems = Test-LdapsCertificateShape $Cert $dnsName
    if ($problems.Count -gt 0) {
        throw "LDAPS deployment refused: $($problems -join '; ') (certificate $($Cert.Thumbprint))."
    }
    $changed = $false
    if (Copy-CertToStore $Cert 'LocalMachine\My') {
        $changed = $true
        Write-Output "LDAPS: certificate $($Cert.Thumbprint) installed into LocalMachine\My for AD DS."
    }
    if ($changed -and (Get-Prop $target 'restart_ad_ds')) {
        Write-Output "LDAPS: restarting Active Directory Domain Services (NTDS) as configured."
        Restart-Service -Name 'NTDS' -Force -ErrorAction Stop
    }
    return $changed
}

# ------------------------------------------------------------------
# Deployment test / apply orchestration
# ------------------------------------------------------------------

function Test-EffectiveAcl {
    param($Manifest, $Cert, [string]$StorePath, [string[]]$ReadPrincipals, [string[]]$FullControlPrincipals)
    if ($ReadPrincipals.Count -eq 0 -and $FullControlPrincipals.Count -eq 0) { return $true }
    $keyFile = Get-CertKeyFilePath $Cert $StorePath
    foreach ($principal in $ReadPrincipals) {
        if (-not (Test-PrincipalHasKeyAccess $keyFile $principal $false)) { return $false }
    }
    foreach ($principal in $FullControlPrincipals) {
        if (-not (Test-PrincipalHasKeyAccess $keyFile $principal $true)) { return $false }
    }
    return $true
}

function Get-EffectiveReadPrincipals {
    param($Manifest)
    $principals = @(Get-StringList $Manifest 'key_acl_read')
    $target = Get-Prop $Manifest 'target'
    $kind = Get-Prop $Manifest 'kind'
    if ($kind -eq 'iis') {
        $appPoolName = [string](Get-Prop $target 'app_pool_name')
        if ($appPoolName) {
            $principals += (Get-IISAppPoolIdentityPrincipal $appPoolName)
        }
    }
    if ($kind -eq 'ldaps') {
        # AD DS (LSASS) reads the key as SYSTEM; grant explicitly
        # so a key copied with inherited-only ACLs still works.
        if ('NT AUTHORITY\SYSTEM' -notin $principals) {
            $principals += 'NT AUTHORITY\SYSTEM'
        }
    }
    return $principals
}

function Test-Deployment {
    param([string]$ManifestPath, $Manifest, $Resolved)
    $Cert = $Resolved.Cert
    $appliedPath = Find-AppliedPath $ManifestPath
    if (-not (Test-Path -LiteralPath $appliedPath)) {
        Write-Host "deployment '$(Get-Prop $Manifest 'title')': applied marker $appliedPath is missing; deployment required."
        return $false
    }
    try {
        $appliedHash = (Get-Content -LiteralPath $appliedPath -Raw).Trim()
        $desiredHash = Get-CombinedHash $ManifestPath $Manifest $Cert
    }
    catch {
        Write-Host "deployment '$(Get-Prop $Manifest 'title')': desired-state hash cannot be computed ($($_.Exception.Message)); deployment required."
        return $false
    }
    if ($appliedHash -ne $desiredHash) {
        Write-Host "deployment '$(Get-Prop $Manifest 'title')': certificate or configuration changed (thumbprint $($Cert.Thumbprint)); deployment required."
        return $false
    }
    $kind = Get-Prop $Manifest 'kind'
    try {
        switch ($kind) {
            'iis' {
                if (-not (Test-IISDeployment $Manifest $Cert)) {
                    Write-Host "deployment '$(Get-Prop $Manifest 'title')': IIS binding does not reflect certificate $($Cert.Thumbprint); deployment required."
                    return $false
                }
            }
            'exchange' {
                if (-not (Test-ExchangeDeployment $Manifest $Cert)) {
                    Write-Host "deployment '$(Get-Prop $Manifest 'title')': Exchange services are not enabled for certificate $($Cert.Thumbprint); deployment required."
                    return $false
                }
            }
            'rds' {
                if (-not (Test-RDSDeployment $Manifest $Cert)) {
                    Write-Host "deployment '$(Get-Prop $Manifest 'title')': RDS roles do not use certificate $($Cert.Thumbprint); deployment required."
                    return $false
                }
            }
            'ldaps' {
                if (-not (Test-LdapsDeployment $Manifest $Cert)) {
                    Write-Host "deployment '$(Get-Prop $Manifest 'title')': LDAPS requirements not met for certificate $($Cert.Thumbprint); deployment required."
                    return $false
                }
            }
        }
    }
    catch {
        Write-Host "deployment '$(Get-Prop $Manifest 'title')': target check failed ($($_.Exception.Message)); deployment required."
        return $false
    }
    foreach ($storePath in (Get-EffectiveStorePaths $Manifest)) {
        if (-not (Test-CertInStore $storePath $Cert.Thumbprint)) {
            Write-Host "deployment '$(Get-Prop $Manifest 'title')': certificate $($Cert.Thumbprint) missing in $storePath; deployment required."
            return $false
        }
    }
    if (-not (Test-PfxExport $Manifest $Cert)) {
        Write-Host "deployment '$(Get-Prop $Manifest 'title')': PFX export does not match certificate $($Cert.Thumbprint); deployment required."
        return $false
    }
    if (-not (Test-PemExport $Manifest $Cert)) {
        Write-Host "deployment '$(Get-Prop $Manifest 'title')': PEM export does not match certificate $($Cert.Thumbprint); deployment required."
        return $false
    }
    $readPrincipals = @(Get-EffectiveReadPrincipals $Manifest)
    $fullPrincipals = @(Get-StringList $Manifest 'key_acl_fullcontrol')
    if (-not (Test-EffectiveAcl $Manifest $Cert $Resolved.StorePath $readPrincipals $fullPrincipals)) {
        Write-Host "deployment '$(Get-Prop $Manifest 'title')': private-key ACLs do not match the desired principals; deployment required."
        return $false
    }
    foreach ($storePath in (Get-EffectiveStorePaths $Manifest)) {
        $store = Open-CertStore $storePath 'ReadOnly'
        try {
            $copy = $store.Certificates | Where-Object Thumbprint -eq $Cert.Thumbprint | Select-Object -First 1
        }
        finally {
            $store.Close()
        }
        if ($copy -and -not (Test-EffectiveAcl $Manifest $copy ('Cert:\' + $storePath) $readPrincipals $fullPrincipals)) {
            Write-Host "deployment '$(Get-Prop $Manifest 'title')': private-key ACLs in $storePath do not match; deployment required."
            return $false
        }
    }
    return $true
}

function Apply-Deployment {
    param([string]$ManifestPath, $Manifest, $Resolved)
    $Cert = $Resolved.Cert
    $title = [string](Get-Prop $Manifest 'title')
    $kind = Get-Prop $Manifest 'kind'
    $secrets = @(Get-ManifestSecrets $Manifest)

    if (Test-Deployment $ManifestPath $Manifest $Resolved) {
        Write-Output "deployment '$title' ($kind): certificate $($Cert.Thumbprint) already deployed; no change, hooks skipped."
        return
    }

    $readPrincipals = @(Get-EffectiveReadPrincipals $Manifest)
    $fullPrincipals = @(Get-StringList $Manifest 'key_acl_fullcontrol')
    $context = Get-HookContext $Manifest $ManifestPath $Cert $Resolved.StorePath

    Invoke-HookScript (Get-Prop $Manifest 'pre_hook') $context $secrets

    $changed = $false
    foreach ($storePath in (Get-EffectiveStorePaths $Manifest)) {
        if (Copy-CertToStore $Cert $storePath) {
            $changed = $true
            Write-Output "deployment '$title': copied certificate $($Cert.Thumbprint) into $storePath."
        }
    }

    # Private-key ACLs on the source copy and every target copy.
    $aclTargets = @()
    $aclTargets += [pscustomobject]@{ Cert = $Cert; StorePath = $Resolved.StorePath }
    foreach ($storePath in (Get-EffectiveStorePaths $Manifest)) {
        if (('Cert:\' + $storePath) -ne $Resolved.StorePath) {
            $store = Open-CertStore $storePath 'ReadOnly'
            try {
                $copy = $store.Certificates | Where-Object Thumbprint -eq $Cert.Thumbprint | Select-Object -First 1
            }
            finally {
                $store.Close()
            }
            if ($copy) {
                $aclTargets += [pscustomobject]@{ Cert = $copy; StorePath = ('Cert:\' + $storePath) }
            }
        }
    }
    if ($readPrincipals.Count -gt 0 -or $fullPrincipals.Count -gt 0) {
        foreach ($aclTarget in $aclTargets) {
            $keyFile = Get-CertKeyFilePath $aclTarget.Cert $aclTarget.StorePath
            if (Set-PrivateKeyAcl $keyFile $readPrincipals $fullPrincipals) {
                $changed = $true
                Write-Output "deployment '$title': private-key ACLs updated for $($aclTarget.StorePath)."
            }
        }
    }

    if (-not (Test-PfxExport $Manifest $Cert)) {
        Write-PfxExport $Manifest $Cert $secrets
        $changed = $true
    }
    if (-not (Test-PemExport $Manifest $Cert)) {
        Write-PemExport $Manifest $Cert $secrets
        $changed = $true
    }

    switch ($kind) {
        'iis' {
            if (Apply-IISDeployment $Manifest $Cert) { $changed = $true }
        }
        'exchange' {
            if (Apply-ExchangeDeployment $Manifest $Cert) { $changed = $true }
        }
        'rds' {
            if (Apply-RDSDeployment $Manifest $Cert) { $changed = $true }
        }
        'ldaps' {
            if (Apply-LdapsDeployment $Manifest $Cert) { $changed = $true }
        }
        'script' {
            Invoke-HookScript (Get-Prop $Manifest 'script_target') $context $secrets
            $changed = $true
        }
    }

    Invoke-HookScript (Get-Prop $Manifest 'post_hook') $context $secrets

    $appliedPath = Find-AppliedPath $ManifestPath
    Set-Content -LiteralPath $appliedPath -Value (Get-CombinedHash $ManifestPath $Manifest $Cert) -Encoding Ascii
    Write-Output "deployment '$title' ($kind) applied for certificate $($Cert.Thumbprint) (changed=$changed)."
}

# ------------------------------------------------------------------
# Main
# ------------------------------------------------------------------

try {
    switch ($Mode) {
        'Test' {
            if (-not $ManifestPath) { throw "-ManifestPath is required in Test mode." }
            $manifest = Get-JsonFile $ManifestPath
            $resolved = Resolve-Certificate $manifest $Thumbprint $FriendlyName $CommonName
            if (Test-Deployment $ManifestPath $manifest $resolved) { exit 0 } else { exit 1 }
        }
        'Apply' {
            if (-not $ManifestPath) { throw "-ManifestPath is required in Apply mode." }
            $manifest = Get-JsonFile $ManifestPath
            $resolved = Resolve-Certificate $manifest $Thumbprint $FriendlyName $CommonName
            Apply-Deployment $ManifestPath $manifest $resolved
            exit 0
        }
        'DeploySet' {
            if (-not $SetPath) { throw "-SetPath is required in DeploySet mode." }
            $set = Get-JsonFile $SetPath
            $manifests = @(Get-Prop $set 'manifests')
            if ($manifests.Count -eq 0) {
                throw "Deployment set $SetPath lists no manifests; nothing to deploy."
            }
            $setFriendlyName = $FriendlyName
            if (-not $setFriendlyName) { $setFriendlyName = Get-Prop $set 'friendly_name' }
            $setCommonName = $CommonName
            if (-not $setCommonName) { $setCommonName = Get-Prop $set 'common_name' }
            foreach ($setManifestPath in $manifests) {
                $manifest = Get-JsonFile ([string]$setManifestPath)
                $resolved = Resolve-Certificate $manifest $Thumbprint $setFriendlyName $setCommonName
                Apply-Deployment ([string]$setManifestPath) $manifest $resolved
            }
            exit 0
        }
    }
}
catch {
    $message = $_.Exception.Message
    # Best-effort redaction if a manifest is available.
    try {
        $secrets = @()
        if ($ManifestPath -and (Test-Path -LiteralPath $ManifestPath)) {
            $secrets = @(Get-ManifestSecrets (Get-JsonFile $ManifestPath))
        }
        $message = Redact-Line $message $secrets
    }
    catch {
        # Keep the original message.
    }
    Write-Output "win-acme deployment failed: $message"
    exit 1
}
