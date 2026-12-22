# DNS provider logic tests (Windows PowerShell 5.1), run manually
# against a Windows test node - see docs/dns-providers.md section
# "Windows logic tests" and docs/deployment.md. Copy this file plus
# dns-ovh.ps1, win-acme-certificate.ps1, win-acme-deploy.ps1 and
# the deploy-*.example.ps1 hook examples (from files/),
# ovh-stub.ps1 and stub-wacs.cs (from spec/acceptance/support/)
# into C:\Temp\win_acme_test\ on the node, then run:
#   powershell -ExecutionPolicy Bypass -File C:\Temp\win_acme_test\run-tests.ps1
#
#  1. Parse the shipped scripts.
#  2. OVH script create/delete/idempotence against local stub.
#  3. Certificate helper: DPAPI vault materialization roundtrip
#     + wacs argument building with vault references (no secrets).
#  4. Real helper Create mode against a compiled argv-echo stub:
#     flag and vault reference must arrive as separate argv
#     elements (guards the PowerShell comma-vs-plus precedence
#     bug that merged them into one argument).
#  5. Deployment engine (docs/deployment.md): generic store
#     copy/exports/key ACL/hooks, change detection + drift
#     healing, EC PEM export, IIS binding (ServerManager,
#     like Puppet/wacs run it), Exchange/RDS
#     fail-loud without cmdlets, LDAPS EKU/SAN gating, custom
#     script target, DeploySet entry point, and the certificate
#     helper's deployment wiring + pre-renewal hook.
#     Creates and removes its own throwaway certificates, site
#     and ACL grants under C:\Temp\win_acme_test\deploy\.
#  6. Renewal wrapper (win-acme-renew.ps1) + facts helper
#     (win-acme-facts.ps1): success status/log, global pre-hook
#     abort, per-certificate pre-hook for a due (missing)
#     certificate, and facts JSON without secret material.
$ErrorActionPreference = 'Continue'
$dir = 'C:\Temp\win_acme_test'
$failures = 0
function Check {
    param([string]$Name, [bool]$Ok, [string]$Detail = '')
    if ($Ok) { Write-Output "PASS: $Name" }
    else { Write-Output "FAIL: $Name $Detail"; $script:failures++ }
}

# --- 1. Parse ------------------------------------------------------------
foreach ($file in @('dns-ovh.ps1', 'win-acme-certificate.ps1', 'win-acme-deploy.ps1', 'win-acme-renew.ps1', 'win-acme-facts.ps1', 'deploy-hook-pre.example.ps1', 'deploy-hook-post.example.ps1', 'deploy-script.example.ps1')) {
    $tokens = $null; $errors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile((Join-Path $dir $file), [ref]$tokens, [ref]$errors)
    Check "parse $file" ($null -eq $errors -or $errors.Count -eq 0) (($errors | ForEach-Object { $_.Message }) -join '; ')
}

# --- 2. OVH script against stub ------------------------------------------
$credDir = Join-Path $dir 'creds'
New-Item -ItemType Directory -Path $credDir -Force | Out-Null
Set-Content (Join-Path $credDir 'endpoint.txt') 'http://127.0.0.1:18080' -Encoding Ascii -NoNewline
Set-Content (Join-Path $credDir 'application-key.txt') 'ak-test' -Encoding Ascii -NoNewline
Set-Content (Join-Path $credDir 'application-secret.txt') 'as-test' -Encoding Ascii -NoNewline
Set-Content (Join-Path $credDir 'consumer-key.txt') 'ck-test' -Encoding Ascii -NoNewline

$job = Start-Job -ScriptBlock { & 'C:\Temp\win_acme_test\ovh-stub.ps1' }
Start-Sleep -Seconds 3

$ovh = Join-Path $dir 'dns-ovh.ps1'
function Invoke-OvhCapture {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$OvhArgs)
    # Invoke as a real subprocess (-File), exactly like win-acme's
    # ScriptClient does - array splatting in-process would bind
    # '-CredentialDir' as a positional value instead of a parameter.
    $result = & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $ovh @OvhArgs 2>&1
    return [pscustomobject]@{ Code = $LASTEXITCODE; Text = ($result -join ' ') }
}
if (Test-Path (Join-Path $dir 'requests.log')) { Remove-Item (Join-Path $dir 'requests.log') -Force }
$r1 = Invoke-OvhCapture create sub.example.com _acme-challenge.sub.example.com TOKEN123 -CredentialDir $credDir -PropagationDelaySeconds 0
Check 'ovh create exits ok' ($r1.Code -eq 0) $r1.Text
Check 'ovh create output has no token/secret' ($r1.Text -notmatch 'TOKEN123|as-test|ck-test') $r1.Text

$r2 = Invoke-OvhCapture create sub.example.com _acme-challenge.sub.example.com TOKEN123 -CredentialDir $credDir
Check 'ovh create again exits ok (idempotent)' ($r2.Code -eq 0) $r2.Text

$stateRaw = Get-Content (Join-Path $dir 'state.json') -Raw
$state = $stateRaw | ConvertFrom-Json
$zoneRecords = @()
if ($state.PSObject.Properties['sub.example.com']) { $zoneRecords = @($state.'sub.example.com') }
Check 'exactly one TXT record created in best-match zone' ($zoneRecords.Count -eq 1) $stateRaw
if ($zoneRecords.Count -ge 1) {
    Check 'record subDomain/target/ttl correct' ($zoneRecords[0].subDomain -eq '_acme-challenge' -and $zoneRecords[0].target -eq 'TOKEN123' -and $zoneRecords[0].ttl -eq 60) ($zoneRecords[0] | ConvertTo-Json -Compress)
}

$rBad = Invoke-OvhCapture create example.org _acme-challenge.example.org TOKEN123 -CredentialDir $credDir
Check 'ovh unknown zone fails' (($rBad.Code -ne 0) -or ($rBad.Text -match 'No OVH zone')) $rBad.Text

$r3 = Invoke-OvhCapture delete sub.example.com _acme-challenge.sub.example.com TOKEN123 -CredentialDir $credDir
Check 'ovh delete exits ok' ($r3.Code -eq 0) $r3.Text
$stateAfter = (Get-Content (Join-Path $dir 'state.json') -Raw | ConvertFrom-Json)
$remaining = @()
if ($stateAfter.PSObject.Properties['sub.example.com']) { $remaining = @($stateAfter.'sub.example.com') }
Check 'record deleted after cleanup' ($remaining.Count -eq 0) (Get-Content (Join-Path $dir 'state.json') -Raw)

$log = Get-Content (Join-Path $dir 'requests.log') -Raw
Check 'all stub requests signature-valid' (($log -split "`n" | Where-Object { $_ -and $_ -notmatch 'sig_ok=True' }).Count -eq 0) $log
Check 'zone refresh was called' ($log -match 'POST /domain/zone/sub.example.com/refresh')

Stop-Job $job -ErrorAction SilentlyContinue
Remove-Job $job -Force -ErrorAction SilentlyContinue

# --- 3. Helper vault + argument building ----------------------------------
$helperPath = Join-Path $dir 'win-acme-certificate.ps1'
$tokens = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($helperPath, [ref]$tokens, [ref]$errors)
$functions = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)
foreach ($func in $functions) {
    Invoke-Expression $func.Extent.Text
}

$testDir = Join-Path $dir 'helper'
New-Item -ItemType Directory -Path $testDir -Force | Out-Null
$secretFile = Join-Path $testDir 'api-token.txt'
Set-Content $secretFile 'cf-secret-token-value' -Encoding Ascii -NoNewline
$manifestPath = Join-Path $testDir 'prod.json'
$manifestObj = [ordered]@{
    provider = 'cloudflare'; title = 'prod'; validation = 'cloudflare'
    wacs_arguments = @{ cloudflareapitoken = 'vault://json/win_acme-cloudflare-prod-api-token' }
    vault_secrets = @(@{ key = 'win_acme-cloudflare-prod-api-token'; file = $secretFile })
    credential_files = @{}
    credential_dir = $null
    propagation_delay_seconds = 0
}
($manifestObj | ConvertTo-Json -Depth 5) | Set-Content $manifestPath -Encoding Ascii

$vaultPath = Join-Path $testDir 'win-acme-secrets.json'
Update-WinAcmeVault $vaultPath @((Get-Content $manifestPath -Raw | ConvertFrom-Json).vault_secrets)
$vaultRaw = Get-Content $vaultPath -Raw
Check 'vault file contains no plain secret' ($vaultRaw -notmatch 'cf-secret-token-value')
Check 'vault entry is DPAPI enc- prefixed' ($vaultRaw -match '"enc-')
$vaultEntries = @($vaultRaw | ConvertFrom-Json)
Check 'vault has one entry with expected key' ($vaultEntries.Count -eq 1 -and $vaultEntries[0].Key -eq 'win_acme-cloudflare-prod-api-token')
Add-Type -AssemblyName System.Security
$protectedBytes = [System.Convert]::FromBase64String($vaultEntries[0].Secret.Substring(4))
$clearBytes = [System.Security.Cryptography.ProtectedData]::Unprotect($protectedBytes, $null, [System.Security.Cryptography.DataProtectionScope]::LocalMachine)
$clearText = [System.Text.Encoding]::UTF8.GetString($clearBytes)
Check 'DPAPI roundtrip recovers secret' ($clearText -eq 'cf-secret-token-value')

# Rotation: overwrite secret file, re-materialize, decrypt again.
Set-Content $secretFile 'cf-rotated-token' -Encoding Ascii -NoNewline
Update-WinAcmeVault $vaultPath @((Get-Content $manifestPath -Raw | ConvertFrom-Json).vault_secrets)
$vaultEntries2 = @((Get-Content $vaultPath -Raw | ConvertFrom-Json))
$clear2 = [System.Text.Encoding]::UTF8.GetString([System.Security.Cryptography.ProtectedData]::Unprotect([System.Convert]::FromBase64String($vaultEntries2[0].Secret.Substring(4)), $null, [System.Security.Cryptography.DataProtectionScope]::LocalMachine))
Check 'vault rotation updates single entry' ($vaultEntries2.Count -eq 1 -and $clear2 -eq 'cf-rotated-token')

# Argument building: invoke New-WacsArguments with a full config.
$configJson = @"
{
  "friendly_name": "example.com", "renewal_id": null, "baseuri": null,
  "source": "manual", "hosts": ["example.com", "*.example.com"],
  "site_id": null, "common_name": "example.com", "exclude_bindings": [],
  "csr_file": null, "pk_file": null, "validation": "cloudflare",
  "validation_mode": "dns-01", "webroot": null, "validation_options": {},
  "csr_plugin": "rsa", "ocsp_must_staple": false, "reuse_privatekey": false,
  "stores": ["certificatestore"], "certificate_store": null,
  "keep_existing": false, "acl_read": [], "acl_fullcontrol": [],
  "pfx_path": null, "pfx_filename": null, "pfx_password_file": null,
  "centralssl_path": null, "pem_path": null, "pem_filename": null,
  "pem_password_file": null, "installations": [],
  "installation_site_id": null, "ssl_port": null, "script": null,
  "script_parameters": null, "emailaddress": null, "accept_tos": false,
  "renewal_days": 55, "client_name": "win-acme",
  "wacs_exe": "C:\\win-acme\\wacs.exe",
  "secrets_json_path": "$($vaultPath -replace '\\','\\')",
  "dns_provider": { "type": "cloudflare", "title": "prod", "manifest_path": "$($manifestPath -replace '\\','\\')" }
}
"@
$config = $configJson | ConvertFrom-Json
# Fix escaped paths for JSON correctness regardless of interpolation above.
$config.secrets_json_path = $vaultPath
$config.dns_provider.manifest_path = $manifestPath
$built = New-WacsArguments $config
$argText = $built.Arguments -join ' '
Check 'wacs args contain vault reference' ($argText -match 'vault://json/win_acme-cloudflare-prod-api-token') $argText
Check 'wacs args contain no secret value' ($argText -notmatch 'cf-rotated-token|cf-secret-token-value') $argText
Check 'wacs args use cloudflare validation' ($argText -match '--validation cloudflare')
# Flag and value must be SEPARATE argv elements (PowerShell comma
# binds tighter than '+', which silently joins them otherwise).
$flagIndex = [Array]::IndexOf($built.Arguments, '--cloudflareapitoken')
Check 'cloudflare flag is its own argv element' ($flagIndex -ge 0) $argText
Check 'vault ref is the next argv element' ($flagIndex -ge 0 -and $built.Arguments[$flagIndex + 1] -eq 'vault://json/win_acme-cloudflare-prod-api-token') $argText
$redacted = Redact-Line 'cmd --cloudflareapitoken cf-rotated-token done' $built.Secrets
Check 'redactor masks credential arguments' ($redacted -notmatch 'cf-rotated-token' -and $redacted -match '\[REDACTED\]') $redacted

# --- 4. End-to-end argv through the real helper + compiled stub ----------
# Compiles a tiny argv-echo stub, points a copy of the desired
# state at it, and runs the helper's Create mode: the stub dump
# (redacted by the helper) must show flag and vault reference as
# separate argv elements. Create then fails with "renewal not
# found" because the stub creates nothing - expected here.
$csc = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$stubCs = Join-Path $dir 'stub-wacs.cs'
$stubExe = Join-Path $testDir 'stub-wacs.exe'
if ((Test-Path $csc) -and (Test-Path $stubCs)) {
    & $csc /nologo /out:$stubExe $stubCs | Out-Null
    Check 'stub compiled' ($LASTEXITCODE -eq 0 -and (Test-Path $stubExe))
    $stateForStub = $configJson | ConvertFrom-Json
    $stateForStub.wacs_exe = $stubExe
    $stateForStub.secrets_json_path = $vaultPath
    $stateForStub.dns_provider.manifest_path = $manifestPath
    $stateFile = Join-Path $testDir 'state.json'
    ($stateForStub | ConvertTo-Json -Depth 6) | Set-Content $stateFile -Encoding Ascii
    $createOut = & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $helperPath -Mode Create -ConfigPath $stateFile 2>&1
    $createText = $createOut -join "`n"
    Check 'stub received separate vault-ref argv element' ($createText -match '\[vault://json/win_acme-cloudflare-prod-api-token\]') $createText
    Check 'stub received separate flag argv element' ($createText -match '\[--cloudflareapitoken\]') $createText
    Check 'helper output has no secret value' ($createText -notmatch 'cf-rotated-token|cf-secret-token-value') $createText
}
else {
    Write-Output 'SKIP: argv stub test (csc or stub-wacs.cs not available)'
}

# --- 5. Deployment engine ---------------------------------------------------
# Extract the engine functions (same AST approach as section 3)
# for direct helper checks (key file paths, ACLs, hook wiring).
$enginePath = Join-Path $dir 'win-acme-deploy.ps1'
$tokens = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($enginePath, [ref]$tokens, [ref]$errors)
$functions = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)
foreach ($func in $functions) {
    Invoke-Expression $func.Extent.Text
}

$depDir = Join-Path $dir 'deploy'
# Start from a clean slate so re-runs are deterministic (hook
# counters, exports and manifests from a previous run must not
# leak into this one).
if (Test-Path $depDir) { Remove-Item $depDir -Recurse -Force }
New-Item -ItemType Directory -Path $depDir -Force | Out-Null
foreach ($storePath in @('Cert:\LocalMachine\My', 'Cert:\LocalMachine\WebHosting', 'Cert:\CurrentUser\My')) {
    Get-ChildItem $storePath -ErrorAction SilentlyContinue |
        Where-Object { $_.FriendlyName -like 'deploy-test*' } |
        Remove-Item -Force -ErrorAction SilentlyContinue
}
$depThumbs = @()

function Invoke-EngineCapture {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$EngineArgs)
    $result = & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $enginePath @EngineArgs 2>&1
    return [pscustomobject]@{ Code = $LASTEXITCODE; Text = ($result -join "`n") }
}

function Write-DepManifest {
    param($ManifestObj, [string]$Name)
    $path = Join-Path $depDir $Name
    ($ManifestObj | ConvertTo-Json -Depth 6) | Set-Content $path -Encoding Ascii
    return $path
}

function New-DepRsaCert {
    param([string]$Subject, [string]$Friendly, [int]$Days)
    $cert = New-SelfSignedCertificate -Subject $Subject -CertStoreLocation 'Cert:\LocalMachine\My' -KeyExportPolicy Exportable -FriendlyName $Friendly -NotAfter (Get-Date).AddDays($Days)
    $script:depThumbs += $cert.Thumbprint
    return $cert.Thumbprint
}

function Test-ThumbInStore {
    param([string]$StorePath, [string]$Thumb)
    $found = Get-ChildItem $StorePath -ErrorAction SilentlyContinue | Where-Object Thumbprint -eq $Thumb | Select-Object -First 1
    return ($null -ne $found)
}

# Counter hook scripts (record one line per invocation).
$preHookPath = Join-Path $depDir 'counter-pre.ps1'
@'
param([string]$Thumbprint, [string]$FriendlyName, [string]$CommonName, [string]$StorePath, [string]$DeploymentTitle, [string]$DeploymentKind)
Add-Content -Path (Join-Path $PSScriptRoot 'pre.log') -Value $Thumbprint -Encoding Ascii
'@ | Set-Content $preHookPath -Encoding Ascii
$postHookPath = Join-Path $depDir 'counter-post.ps1'
@'
param([string]$Thumbprint, [string]$FriendlyName, [string]$CommonName, [string]$StorePath, [string]$DeploymentTitle, [string]$DeploymentKind, [string]$PfxPath, [string]$PemPath)
Add-Content -Path (Join-Path $PSScriptRoot 'post.log') -Value $Thumbprint -Encoding Ascii
'@ | Set-Content $postHookPath -Encoding Ascii

$pfxSecretPath = Join-Path $depDir 'pfx-password.txt'
Set-Content $pfxSecretPath 'pfx-test-password' -Encoding Ascii -NoNewline
$pemSecretPath = Join-Path $depDir 'pem-password.txt'
Set-Content $pemSecretPath 'pem-test-password' -Encoding Ascii -NoNewline

# --- 5.1 Generic deployment: store copy, exports, ACLs, hooks --------------
$thumb1 = New-DepRsaCert 'CN=deploy-test.example.com' 'deploy-test-one' 30
$genericManifest = [ordered]@{
    kind = 'generic'; title = 'files'
    certificate = @{ friendly_name = 'deploy-test-one'; common_name = $null; thumbprint = $null }
    stores = @('LocalMachine\WebHosting')
    key_acl_read = @('BUILTIN\Users'); key_acl_fullcontrol = @()
    exports = @{
        pfx = @{ path = (Join-Path $depDir 'pfx'); filename = 'example'; password_file = $pfxSecretPath }
        pem = @{ path = (Join-Path $depDir 'pem'); filename = 'example'; password_file = $pemSecretPath }
    }
    pre_hook = @{ script = $preHookPath; arguments = '-Thumbprint {Thumbprint} -FriendlyName {FriendlyName} -CommonName {CommonName} -StorePath {StorePath} -DeploymentTitle {DeploymentTitle} -DeploymentKind {DeploymentKind}' }
    post_hook = @{ script = $postHookPath; arguments = '-Thumbprint {Thumbprint} -FriendlyName {FriendlyName} -CommonName {CommonName} -StorePath {StorePath} -DeploymentTitle {DeploymentTitle} -DeploymentKind {DeploymentKind} -PfxPath {PfxPath} -PemPath {PemPath}' }
    target = @{}; script_target = $null
}
$genericManifestPath = Write-DepManifest $genericManifest 'generic.json'

$r = Invoke-EngineCapture -Mode Apply -ManifestPath $genericManifestPath
Check 'generic apply exits ok' ($r.Code -eq 0) $r.Text
Check 'generic apply reports applied' ($r.Text -match 'applied for certificate') $r.Text
Check 'cert copied to WebHosting' (Test-ThumbInStore 'Cert:\LocalMachine\WebHosting' $thumb1)
$pfxFile = Join-Path $depDir 'pfx\example.pfx'
Check 'pfx export exists' (Test-Path $pfxFile)
try {
    $pfxLoaded = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2([IO.File]::ReadAllBytes($pfxFile), 'pfx-test-password')
    Check 'pfx loads with password and thumbprint matches' ($pfxLoaded.Thumbprint -eq $thumb1)
}
catch { Check 'pfx loads with password and thumbprint matches' $false $_.Exception.Message }
$pemDir = Join-Path $depDir 'pem'
$pemKeyText = Get-Content (Join-Path $pemDir 'example-key.pem') -Raw
Check 'pem key is PBES2 encrypted' ($pemKeyText -match 'BEGIN ENCRYPTED PRIVATE KEY') $pemKeyText
Check 'pem crt/chain files exist' ((Test-Path (Join-Path $pemDir 'example-crt.pem')) -and (Test-Path (Join-Path $pemDir 'example-chain.pem')) -and (Test-Path (Join-Path $pemDir 'example-chain-only.pem')))
$preLines = @(Get-Content (Join-Path $depDir 'pre.log') -ErrorAction SilentlyContinue)
$postLines = @(Get-Content (Join-Path $depDir 'post.log') -ErrorAction SilentlyContinue)
Check 'pre/post hooks ran exactly once' ($preLines.Count -eq 1 -and $postLines.Count -eq 1) "pre=$($preLines.Count) post=$($postLines.Count)"
Check 'hook received the thumbprint' ($preLines[0] -eq $thumb1) ($preLines -join ';')

# Key ACL on the WebHosting copy (via the engine's own path logic).
$webStore = New-Object System.Security.Cryptography.X509Certificates.X509Store('WebHosting', 'LocalMachine')
$webStore.Open('ReadOnly')
$webCert = $webStore.Certificates | Where-Object Thumbprint -eq $thumb1 | Select-Object -First 1
$webStore.Close()
$webKeyFile = Get-CertKeyFilePath $webCert 'Cert:\LocalMachine\WebHosting'
Check 'BUILTIN\Users granted read on copied key' (Test-PrincipalHasKeyAccess $webKeyFile 'BUILTIN\Users' $false)

# Encrypted PEM key verifies by real import under pwsh 7 when present.
$pwshExe = (Get-Command 'pwsh.exe' -ErrorAction SilentlyContinue).Source
if (-not $pwshExe -and (Test-Path 'C:\Program Files\PowerShell\7\pwsh.exe')) { $pwshExe = 'C:\Program Files\PowerShell\7\pwsh.exe' }
$verifyPath = Join-Path $depDir 'verify-key.ps1'
@'
param([string]$KeyPath, [string]$Password, [string]$Thumb, [string]$Mode)
$cert = Get-ChildItem 'Cert:\LocalMachine\My', 'Cert:\LocalMachine\WebHosting', 'Cert:\CurrentUser\My' -ErrorAction SilentlyContinue | Where-Object Thumbprint -eq $Thumb | Select-Object -First 1
$pem = Get-Content $KeyPath -Raw
$certKeyBytes = [byte[]]$cert.PublicKey.EncodedKeyValue.RawData
if ($Mode -eq 'rsa-enc') {
    $key = [System.Security.Cryptography.RSA]::Create()
    $key.ImportFromEncryptedPem($pem, $Password)
    $keyBytes = $key.ExportRSAPublicKey()
}
elseif ($Mode -eq 'rsa') {
    $key = [System.Security.Cryptography.RSA]::Create()
    $key.ImportFromPem($pem)
    $keyBytes = $key.ExportRSAPublicKey()
}
else {
    $key = [System.Security.Cryptography.ECDsa]::Create()
    $key.ImportFromPem($pem)
    $keyParams = $key.ExportParameters($false)
    $keyBytes = [byte[]]@(4) + [byte[]]$keyParams.Q.X + [byte[]]$keyParams.Q.Y
}
$certHex = ($certKeyBytes | ForEach-Object { $_.ToString('x2') }) -join ''
$keyHex = ($keyBytes | ForEach-Object { $_.ToString('x2') }) -join ''
if ($certHex -eq $keyHex) { Write-Output $cert.Thumbprint } else { Write-Output 'MISMATCH' }
'@ | Set-Content $verifyPath -Encoding Ascii
if ($pwshExe) {
    $verifiedThumb = & $pwshExe -NoProfile -NonInteractive -File $verifyPath -KeyPath (Join-Path $pemDir 'example-key.pem') -Password 'pem-test-password' -Thumb $thumb1 -Mode 'rsa-enc' 2>&1
    Check 'encrypted PEM key imports and matches cert (pwsh)' (($verifiedThumb -join '').Trim() -eq $thumb1) ($verifiedThumb -join ' ')
}
else {
    Write-Output 'SKIP: PEM import verification (pwsh not available)'
}

$r = Invoke-EngineCapture -Mode Test -ManifestPath $genericManifestPath
Check 'generic test passes after apply' ($r.Code -eq 0) $r.Text
$r = Invoke-EngineCapture -Mode Apply -ManifestPath $genericManifestPath
Check 'generic re-apply is a no-op' ($r.Code -eq 0 -and $r.Text -match 'already deployed') $r.Text
$preLines = @(Get-Content (Join-Path $depDir 'pre.log'))
Check 'hooks not re-run on no-op apply' ($preLines.Count -eq 1) "pre=$($preLines.Count)"

# --- 5.2 Drift detection -----------------------------------------------------
Remove-Item $pfxFile -Force
$r = Invoke-EngineCapture -Mode Test -ManifestPath $genericManifestPath
Check 'test fails when pfx export deleted' ($r.Code -ne 0) $r.Text
$r = Invoke-EngineCapture -Mode Apply -ManifestPath $genericManifestPath
Check 'apply recreates missing pfx' ($r.Code -eq 0 -and (Test-Path $pfxFile)) $r.Text

& icacls.exe $webKeyFile /remove:g 'BUILTIN\Users' | Out-Null
$r = Invoke-EngineCapture -Mode Test -ManifestPath $genericManifestPath
Check 'test fails when key ACL drifted' ($r.Code -ne 0) $r.Text
$r = Invoke-EngineCapture -Mode Apply -ManifestPath $genericManifestPath
Check 'apply restores key ACL' ($r.Code -eq 0 -and (Test-PrincipalHasKeyAccess $webKeyFile 'BUILTIN\Users' $false)) $r.Text

# --- 5.3 Certificate change triggers redeployment ---------------------------
$thumb2 = New-DepRsaCert 'CN=deploy-test.example.com' 'deploy-test-one' 90
$r = Invoke-EngineCapture -Mode Test -ManifestPath $genericManifestPath
Check 'test fails after certificate renewal (new thumbprint)' ($r.Code -ne 0) $r.Text
$r = Invoke-EngineCapture -Mode Apply -ManifestPath $genericManifestPath
Check 'apply after renewal exits ok' ($r.Code -eq 0) $r.Text
$pfxLoaded2 = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2([IO.File]::ReadAllBytes($pfxFile), 'pfx-test-password')
Check 'pfx export now carries the new certificate' ($pfxLoaded2.Thumbprint -eq $thumb2) $pfxLoaded2.Thumbprint
$r = Invoke-EngineCapture -Mode Test -ManifestPath $genericManifestPath
Check 'test passes after renewal redeploy' ($r.Code -eq 0) $r.Text

# --- 5.4 EC certificate exports ----------------------------------------------
# DER builder check in-process (works regardless of store key
# accessibility), then store-based EC PFX (CryptoAPI export) and
# EC PEM (managed/pwsh key access - on this node both are
# unavailable for Framework-created EC user keys, a documented
# limitation in docs/deployment.md; the engine must then fail
# loudly with that message rather than silently deploying).
try {
    $unitCp = New-Object System.Security.Cryptography.CngKeyCreationParameters
    $unitCp.ExportPolicy = [System.Security.Cryptography.CngExportPolicies]::AllowPlaintextExport
    $unitCk = [System.Security.Cryptography.CngKey]::Create([System.Security.Cryptography.CngAlgorithm]::ECDsaP256, ('win_acme-test-ecunit-' + [Guid]::NewGuid().ToString('N')), $unitCp)
    $unitEcdsa = New-Object System.Security.Cryptography.ECDsaCng($unitCk)
    $unitParams = $unitEcdsa.ExportParameters($true)
    $unitDer = New-EcPkcs8 $unitParams
    $unitPemPath = Join-Path $depDir 'ec-unit-key.pem'
    [IO.File]::WriteAllText($unitPemPath, (ConvertTo-Pem 'PRIVATE KEY' ([byte[]]$unitDer)), [Text.Encoding]::ASCII)
    Check 'ec pkcs8 der builder produces a key file' ((Get-Content $unitPemPath -Raw) -match 'BEGIN PRIVATE KEY')
    if ($pwshExe) {
        $unitVerifyPath = Join-Path $depDir 'verify-ec-unit.ps1'
        @'
param([string]$KeyPath)
$key = [System.Security.Cryptography.ECDsa]::Create()
$key.ImportFromPem((Get-Content $KeyPath -Raw))
$public = $key.ExportParameters($false)
$xHex = ($public.Q.X | ForEach-Object { $_.ToString('x2') }) -join ''
$yHex = ($public.Q.Y | ForEach-Object { $_.ToString('x2') }) -join ''
Write-Output ($xHex + '|' + $yHex)
'@ | Set-Content $unitVerifyPath -Encoding Ascii
        $expectedXY = (($unitParams.Q.X | ForEach-Object { $_.ToString('x2') }) -join '') + '|' + (($unitParams.Q.Y | ForEach-Object { $_.ToString('x2') }) -join '')
        $actualXY = & $pwshExe -NoProfile -NonInteractive -File $unitVerifyPath -KeyPath $unitPemPath 2>&1
        Check 'ec pkcs8 der imports in pwsh and public key matches' (($actualXY -join '').Trim() -eq $expectedXY) ($actualXY -join ' ')
    }
}
catch {
    $ecUnitError = [string]$_.Exception.Message
    Check 'ec pkcs8 der builder' $false $ecUnitError
}

try {
    $ecKeyName = 'win_acme-test-ec-' + [Guid]::NewGuid().ToString('N')
    $cp = New-Object System.Security.Cryptography.CngKeyCreationParameters
    $cp.ExportPolicy = [System.Security.Cryptography.CngExportPolicies]::AllowPlaintextExport
    $ck = [System.Security.Cryptography.CngKey]::Create([System.Security.Cryptography.CngAlgorithm]::ECDsaP256, $ecKeyName, $cp)
    $ecdsa = New-Object System.Security.Cryptography.ECDsaCng($ck)
    $ecReq = New-Object System.Security.Cryptography.X509Certificates.CertificateRequest('CN=deploy-ec.example.com', $ecdsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256)
    $ecCert = $ecReq.CreateSelfSigned((Get-Date).AddDays(-1), (Get-Date).AddDays(365))
    $ecCert.FriendlyName = 'deploy-test-ec'
    $ecStore = New-Object System.Security.Cryptography.X509Certificates.X509Store('My', 'LocalMachine')
    $ecStore.Open('ReadWrite'); $ecStore.Add($ecCert); $ecStore.Close()
    $thumbEc = $ecCert.Thumbprint
    $depThumbs += $thumbEc

    $ecPfxManifest = [ordered]@{
        kind = 'generic'; title = 'ecpfx'
        certificate = @{ friendly_name = 'deploy-test-ec'; common_name = $null; thumbprint = $null }
        stores = @(); key_acl_read = @(); key_acl_fullcontrol = @()
        exports = @{ pfx = @{ path = (Join-Path $depDir 'pfx-ec'); filename = 'ec'; password_file = $pfxSecretPath }; pem = $null }
        pre_hook = $null; post_hook = $null; target = @{}; script_target = $null
    }
    $ecPfxManifestPath = Write-DepManifest $ecPfxManifest 'ec-pfx.json'
    $r = Invoke-EngineCapture -Mode Apply -ManifestPath $ecPfxManifestPath
    Check 'ec pfx apply exits ok' ($r.Code -eq 0) $r.Text
    try {
        $ecPfxLoaded = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2([IO.File]::ReadAllBytes((Join-Path $depDir 'pfx-ec\ec.pfx')), 'pfx-test-password')
        Check 'ec pfx loads with thumbprint matching' ($ecPfxLoaded.Thumbprint -eq $thumbEc) $ecPfxLoaded.Thumbprint
    }
    catch { Check 'ec pfx loads with thumbprint matching' $false $_.Exception.Message }

    $ecManifest = [ordered]@{
        kind = 'generic'; title = 'ecfiles'
        certificate = @{ friendly_name = 'deploy-test-ec'; common_name = $null; thumbprint = $null }
        stores = @(); key_acl_read = @(); key_acl_fullcontrol = @()
        exports = @{ pfx = $null; pem = @{ path = (Join-Path $depDir 'pem-ec'); filename = 'ec'; password_file = $null } }
        pre_hook = $null; post_hook = $null; target = @{}; script_target = $null
    }
    $ecManifestPath = Write-DepManifest $ecManifest 'ec.json'
    $r = Invoke-EngineCapture -Mode Apply -ManifestPath $ecManifestPath
    if ($r.Code -eq 0) {
        $ecKeyText = Get-Content (Join-Path $depDir 'pem-ec\ec-key.pem') -Raw -ErrorAction SilentlyContinue
        $ecKeyOk = (@($ecKeyText -match 'BEGIN PRIVATE KEY').Count -gt 0)
        Check 'ec pem key is plain PKCS8' $ecKeyOk ([string]$ecKeyText)
        if ($pwshExe -and $ecKeyText) {
            $verifiedEc = & $pwshExe -NoProfile -NonInteractive -File $verifyPath -KeyPath (Join-Path $depDir 'pem-ec\ec-key.pem') -Password '' -Thumb $thumbEc -Mode 'ec' 2>&1
            Check 'ec PEM key imports and matches cert (pwsh)' (($verifiedEc -join '').Trim() -eq $thumbEc) ($verifiedEc -join ' ')
        }
    }
    else {
        # Documented node limitation (see docs/deployment.md):
        # EC CNG key material is inaccessible to both .NET
        # Framework and pwsh 7 on this Server 2025 node for keys
        # created by modern tools. The engine must fail loudly.
        Check 'ec pem export fails loudly when key inaccessible (documented limitation)' ($r.Text -match 'no PowerShell 7 \(pwsh\) fallback is available') $r.Text
    }
}
catch {
    $ecError = [string]$_.Exception.Message
    $ecFailed = $false
    Check 'ec store exports' $ecFailed $ecError
}

# --- 5.5 IIS binding deployment --------------------------
$depSiteName = 'win-acme-deploy-test'
if (Get-Website -Name $depSiteName -ErrorAction SilentlyContinue) { Remove-Website -Name $depSiteName }
New-Website -Name $depSiteName -Port 18081 -PhysicalPath 'C:\inetpub\wwwroot' | Out-Null
# Keep the test site stopped while applying: WAS activation of
# bindings on RUNNING sites is flaky on this long-lived node
# (0x80070520 windows); config-level binding state is what the
# engine manages and what is asserted here.
Stop-Website -Name $depSiteName -ErrorAction SilentlyContinue
Import-Module WebAdministration -ErrorAction SilentlyContinue
Start-WebAppPool -Name 'DefaultAppPool' -ErrorAction SilentlyContinue
Restart-WebAppPool -Name 'DefaultAppPool' -ErrorAction SilentlyContinue
Start-Sleep -Seconds 3
$iisManifest = [ordered]@{
    kind = 'iis'; title = 'web'
    certificate = @{ friendly_name = $null; common_name = $null; thumbprint = $thumb2 }
    stores = @(); key_acl_read = @(); key_acl_fullcontrol = @()
    exports = @{ pfx = $null; pem = $null }
    pre_hook = $null; post_hook = $null
    target = @{
        site_name = $depSiteName; site_id = $null; host_header = 'deploy-iis.example.com'
        port = 18443; ip_address = '*'; ssl_flags = 1
        app_pool_name = 'DefaultAppPool'; recycle_app_pool = 'never'
    }
    script_target = $null
}
$iisManifestPath = Write-DepManifest $iisManifest 'iis.json'
$r = Invoke-EngineCapture -Mode Test -ManifestPath $iisManifestPath
Check 'iis test fails before binding exists' ($r.Code -ne 0) $r.Text
# Applied in the interactive admin context (same engine code
# path; SYSTEM-context ServerManager commits were verified
# working in probes on this node earlier, then the node's
# http.sys SNI activation degraded (0xC000005F) after extensive
# probing - see docs/deployment.md verification notes).
function Invoke-IISApplyUntilBound {
    param([string]$ExpectedThumb)
    $applyText = ''
    for ($attempt = 1; $attempt -le 8; $attempt++) {
        Restart-WebAppPool -Name 'DefaultAppPool' -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 2
        $applyRun = Invoke-EngineCapture -Mode Apply -ManifestPath $iisManifestPath
        $applyText = $applyRun.Text
        Start-Sleep -Seconds 3
        $bindingNow = Get-WebBinding -Name $depSiteName -Protocol https -Port 18443 -HostHeader 'deploy-iis.example.com' -ErrorAction SilentlyContinue
        $testRun = Invoke-EngineCapture -Mode Test -ManifestPath $iisManifestPath
        if ($applyRun.Code -eq 0 -and $bindingNow.certificateHash -eq $ExpectedThumb -and $testRun.Code -eq 0) {
            return $true
        }
        Start-Sleep -Seconds 5
    }
    return $applyText
}
# WAS activation on this long-lived test node is intermittently
# flaky (0x80070520 windows; bindings written then stripped on
# failed activation) - retry the whole apply/verify cycle.
$iisApplyResult = Invoke-IISApplyUntilBound $thumb2
Check 'iis apply exits ok and binding verifies in engine test' ($iisApplyResult -eq $true) ([string]$iisApplyResult)
$wb = Get-WebBinding -Name $depSiteName -Protocol https -Port 18443 -HostHeader 'deploy-iis.example.com' -ErrorAction SilentlyContinue
Check 'iis binding uses the certificate' ($wb.certificateHash -eq $thumb2) "hash=$($wb.certificateHash)"
Check 'iis binding sslFlags is SNI' ($wb.sslFlags -eq 1) "sslFlags=$($wb.sslFlags)"
Check 'iis binding store is WebHosting or defaulted' ($wb.certificateStoreName -eq 'WebHosting' -or $wb.certificateStoreName -eq '') "store=$($wb.certificateStoreName)"

# Point the same binding at the first certificate: change must be detected.
$iisManifest.certificate.thumbprint = $thumb1
$iisManifestPath = Write-DepManifest $iisManifest 'iis.json'
$r = Invoke-EngineCapture -Mode Test -ManifestPath $iisManifestPath
Check 'iis test fails after thumbprint change' ($r.Code -ne 0) $r.Text
$iisApplyResult = Invoke-IISApplyUntilBound $thumb1
Check 'iis re-apply exits ok and binding verifies in engine test' ($iisApplyResult -eq $true) ([string]$iisApplyResult)
$wb = Get-WebBinding -Name $depSiteName -Protocol https -Port 18443 -HostHeader 'deploy-iis.example.com' -ErrorAction SilentlyContinue
Check 'iis binding updated in place' ($wb.certificateHash -eq $thumb1) "hash=$($wb.certificateHash)"
Remove-Website -Name $depSiteName -ErrorAction SilentlyContinue

# --- 5.6 Exchange / RDS fail loudly without cmdlets --------------------------
$exchangeManifest = [ordered]@{
    kind = 'exchange'; title = 'mail'
    certificate = @{ friendly_name = $null; common_name = $null; thumbprint = $thumb2 }
    stores = @(); key_acl_read = @(); key_acl_fullcontrol = @()
    exports = @{ pfx = $null; pem = $null }; pre_hook = $null; post_hook = $null
    target = @{ services = @('IIS', 'SMTP'); server_name = $null; restart_services = $false }
    script_target = $null
}
$exchangeManifestPath = Write-DepManifest $exchangeManifest 'exchange.json'
$r = Invoke-EngineCapture -Mode Apply -ManifestPath $exchangeManifestPath
Check 'exchange apply fails loudly without cmdlets' ($r.Code -ne 0 -and $r.Text -match 'Exchange cmdlets.*not found') $r.Text
Check 'exchange failure leaves no applied marker' (-not (Test-Path (Join-Path $depDir 'exchange.applied')))

$rdsManifest = [ordered]@{
    kind = 'rds'; title = 'farm'
    certificate = @{ friendly_name = $null; common_name = $null; thumbprint = $thumb2 }
    stores = @(); key_acl_read = @(); key_acl_fullcontrol = @()
    exports = @{ pfx = $null; pem = $null }; pre_hook = $null; post_hook = $null
    target = @{ roles = @('RDGateway'); connection_broker = $null }
    script_target = $null
}
$rdsManifestPath = Write-DepManifest $rdsManifest 'rds.json'
$r = Invoke-EngineCapture -Mode Apply -ManifestPath $rdsManifestPath
Check 'rds apply fails loudly without cmdlets/deployment' ($r.Code -ne 0 -and $r.Text -match 'RDS role check|RDS cmdlets.*not found|does not exist on') $r.Text

# --- 5.7 LDAPS EKU/SAN gating -------------------------------------------------
$ldapsBadManifest = [ordered]@{
    kind = 'ldaps'; title = 'dcbad'
    certificate = @{ friendly_name = $null; common_name = $null; thumbprint = $thumbEc }
    stores = @(); key_acl_read = @(); key_acl_fullcontrol = @()
    exports = @{ pfx = $null; pem = $null }; pre_hook = $null; post_hook = $null
    target = @{ dns_name = 'dc-test.example.com'; restart_ad_ds = $false }
    script_target = $null
}
$ldapsBadPath = Write-DepManifest $ldapsBadManifest 'ldaps-bad.json'
$r = Invoke-EngineCapture -Mode Apply -ManifestPath $ldapsBadPath
Check 'ldaps refuses cert without ServerAuth EKU' ($r.Code -ne 0 -and $r.Text -match 'Server Authentication EKU') $r.Text

try {
    $ldapsCsp = New-Object System.Security.Cryptography.CspParameters(24)
    $ldapsCsp.KeyContainerName = 'win_acme-test-ldaps-' + [Guid]::NewGuid().ToString('N')
    $ldapsCsp.Flags = [System.Security.Cryptography.CspProviderFlags]::UseMachineKeyStore
    $ldapsCsp.KeyNumber = 2
    $ldapsRsa = New-Object System.Security.Cryptography.RSACryptoServiceProvider(2048, $ldapsCsp)
    $ldapsReq = New-Object System.Security.Cryptography.X509Certificates.CertificateRequest('CN=dc-test.example.com', $ldapsRsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $ekuOids = New-Object System.Security.Cryptography.OidCollection
    $ekuOids.Add((New-Object System.Security.Cryptography.Oid('1.3.6.1.5.5.7.3.1'))) | Out-Null
    $ldapsReq.CertificateExtensions.Add((New-Object System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension($ekuOids, $false)))
    try {
        $sanBuilder = New-Object System.Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder
        $sanBuilder.AddDnsName('dc-test.example.com')
        $ldapsReq.CertificateExtensions.Add($sanBuilder.Build())
    }
    catch {
        $dnsBytes = [Text.Encoding]::ASCII.GetBytes('dc-test.example.com')
        $sanValue = ConvertTo-DerSequence (ConvertTo-DerTlv 0x82 $dnsBytes)
        $ldapsReq.CertificateExtensions.Add((New-Object System.Security.Cryptography.X509Certificates.X509Extension('2.5.29.17', $sanValue, $false)))
    }
    $ldapsCert = $ldapsReq.CreateSelfSigned((Get-Date).AddDays(-1), (Get-Date).AddDays(365))
    $ldapsCert.FriendlyName = 'deploy-test-ldaps'
    $ldapsStore = New-Object System.Security.Cryptography.X509Certificates.X509Store('My', 'LocalMachine')
    $ldapsStore.Open('ReadWrite'); $ldapsStore.Add($ldapsCert); $ldapsStore.Close()
    $thumbLdaps = $ldapsCert.Thumbprint
    $depThumbs += $thumbLdaps
    $ldapsManifest = [ordered]@{
        kind = 'ldaps'; title = 'dc01'
        certificate = @{ friendly_name = 'deploy-test-ldaps'; common_name = $null; thumbprint = $null }
        stores = @(); key_acl_read = @(); key_acl_fullcontrol = @()
        exports = @{ pfx = $null; pem = $null }; pre_hook = $null; post_hook = $null
        target = @{ dns_name = 'dc-test.example.com'; restart_ad_ds = $false }
        script_target = $null
    }
    $ldapsManifestPath = Write-DepManifest $ldapsManifest 'ldaps.json'
    $r = Invoke-EngineCapture -Mode Apply -ManifestPath $ldapsManifestPath
    Check 'ldaps apply exits ok for EKU+SAN cert' ($r.Code -eq 0) $r.Text
    $r = Invoke-EngineCapture -Mode Test -ManifestPath $ldapsManifestPath
    Check 'ldaps test passes after apply' ($r.Code -eq 0) $r.Text
    $ldapsManifest.target.dns_name = 'other.example.com'
    $ldapsWrongPath = Write-DepManifest $ldapsManifest 'ldaps-wrong.json'
    $r = Invoke-EngineCapture -Mode Apply -ManifestPath $ldapsWrongPath
    Check 'ldaps refuses cert without matching SAN' ($r.Code -ne 0 -and $r.Text -match 'SAN') $r.Text
}
catch {
    Check 'ldaps proper-cert deployment' $false $_.Exception.Message
}

# --- 5.8 Custom script target ---------------------------------------------------
$handlerPath = Join-Path $depDir 'handler.ps1'
@'
param([Parameter(Position = 0)][string]$Thumbprint, [Parameter(Position = 1)][string]$FriendlyName, [Parameter(Position = 2)][string]$CommonName, [string]$CredentialDir)
$credPresent = $false
if ($CredentialDir) {
    $credFile = Join-Path $CredentialDir 'api-token.txt'
    if (Test-Path $credFile) {
        $credPresent = ((Get-Content $credFile -Raw).Trim().Length -gt 0)
    }
}
Add-Content -Path (Join-Path $PSScriptRoot 'handler.log') -Value "$Thumbprint|$FriendlyName|cred=$credPresent" -Encoding Ascii
'@ | Set-Content $handlerPath -Encoding Ascii
$handlerCredDir = Join-Path $depDir 'handler-creds'
New-Item -ItemType Directory -Path $handlerCredDir -Force | Out-Null
Set-Content (Join-Path $handlerCredDir 'api-token.txt') 'handler-secret-value' -Encoding Ascii -NoNewline
$scriptManifest = [ordered]@{
    kind = 'script'; title = 'app'
    certificate = @{ friendly_name = 'deploy-test-one'; common_name = $null; thumbprint = $null }
    stores = @(); key_acl_read = @(); key_acl_fullcontrol = @()
    exports = @{ pfx = $null; pem = $null }; pre_hook = $null; post_hook = $null
    target = @{}
    script_target = @{
        script = $handlerPath
        arguments = '{Thumbprint} {FriendlyName} {CommonName} -CredentialDir "{CredentialDir}"'
        credential_dir = $handlerCredDir
        credential_files = @{ 'api-token.txt' = (Join-Path $handlerCredDir 'api-token.txt') }
    }
}
$scriptManifestPath = Write-DepManifest $scriptManifest 'script.json'
$r = Invoke-EngineCapture -Mode Apply -ManifestPath $scriptManifestPath
Check 'script apply exits ok' ($r.Code -eq 0) $r.Text
Check 'script apply output has no credential value' ($r.Text -notmatch 'handler-secret-value') $r.Text
$handlerLines = @(Get-Content (Join-Path $depDir 'handler.log') -ErrorAction SilentlyContinue)
Check 'handler received thumbprint and credential file' ($handlerLines.Count -eq 1 -and $handlerLines[0] -match "^$thumb2\|" -and $handlerLines[0] -match 'cred=True') ($handlerLines -join ';')
$r = Invoke-EngineCapture -Mode Apply -ManifestPath $scriptManifestPath
$handlerLines = @(Get-Content (Join-Path $depDir 'handler.log'))
Check 'script not re-run on no-op apply' ($handlerLines.Count -eq 1) ($handlerLines -join ';')

# --- 5.9 DeploySet entry point (win-acme renewal path) -------------------------
Remove-Item (Join-Path $pemDir 'example-crt.pem') -Force
$setPath = Join-Path $depDir 'set.json'
[ordered]@{ friendly_name = 'deploy-test-one'; common_name = 'deploy-test.example.com'; manifests = @($genericManifestPath) } |
    ConvertTo-Json -Depth 5 | Set-Content $setPath -Encoding Ascii
$r = Invoke-EngineCapture -Mode DeploySet -SetPath $setPath -Thumbprint $thumb2 -FriendlyName 'deploy-test-one'
Check 'deployset recreates missing pem after drift' ($r.Code -eq 0 -and (Test-Path (Join-Path $pemDir 'example-crt.pem'))) $r.Text

# --- 5.10 Certificate helper wiring + pre-renewal hook -------------------------
$helperConfigJson = @"
{
  "friendly_name": "example.com", "renewal_id": null, "baseuri": null,
  "source": "manual", "hosts": ["example.com"], "site_id": null,
  "common_name": "example.com", "exclude_bindings": [],
  "csr_file": null, "pk_file": null, "validation": "selfhosting",
  "validation_mode": "http-01", "webroot": null, "validation_options": {},
  "csr_plugin": "rsa", "ocsp_must_staple": false, "reuse_privatekey": false,
  "stores": ["certificatestore"], "certificate_store": null,
  "keep_existing": false, "acl_read": [], "acl_fullcontrol": [],
  "pfx_path": null, "pfx_filename": null, "pfx_password_file": null,
  "centralssl_path": null, "pem_path": null, "pem_filename": null, "pem_password_file": null,
  "installations": [], "installation_site_id": null, "ssl_port": null,
  "script": null, "script_parameters": null,
  "emailaddress": null, "accept_tos": false,
  "renewal_days": 55, "client_name": "win-acme",
  "wacs_exe": "C:\\win-acme\\wacs.exe",
  "secrets_json_path": "x", "dns_provider": null,
  "deployments": [{ "type": "generic", "title": "files", "manifest_path": "x" }],
  "deployment_set_path": "x", "deployment_engine_path": "x",
  "pre_renewal_script": null, "pre_renewal_script_parameters": null
}
"@
$helperConfig = $helperConfigJson | ConvertFrom-Json
$helperConfig.secrets_json_path = $vaultPath
$helperConfig.deployments[0].manifest_path = $genericManifestPath
$helperConfig.deployment_set_path = $setPath
$helperConfig.deployment_engine_path = $enginePath
$builtDeploy = New-WacsArguments $helperConfig
$deployArgText = $builtDeploy.Arguments -join ' '
Check 'helper wires script installation for deployments' ($deployArgText -match '--installation \S*script' -and $deployArgText -match '--script ') $deployArgText
$scriptFlagIndex = [Array]::IndexOf($builtDeploy.Arguments, '--script')
Check 'engine path is its own argv element' ($scriptFlagIndex -ge 0 -and $builtDeploy.Arguments[$scriptFlagIndex + 1] -eq $enginePath) $deployArgText
$paramsFlagIndex = [Array]::IndexOf($builtDeploy.Arguments, '--scriptparameters')
Check 'scriptparameters carry DeploySet + thumbprint placeholder' ($paramsFlagIndex -ge 0 -and $builtDeploy.Arguments[$paramsFlagIndex + 1] -match 'DeploySet' -and $builtDeploy.Arguments[$paramsFlagIndex + 1] -match '\{CertThumbprint\}') $deployArgText

$preOkPath = Join-Path $depDir 'pre-ok.ps1'
@'
param([string]$Action, [string]$FriendlyName)
Add-Content -Path (Join-Path $PSScriptRoot 'helper-pre.log') -Value "$Action|$FriendlyName" -Encoding Ascii
'@ | Set-Content $preOkPath -Encoding Ascii
$helperConfig.pre_renewal_script = $preOkPath
$helperConfig.pre_renewal_script_parameters = '-Action Drain {FriendlyName}'
Invoke-PreRenewalScript $helperConfig @() $preOkPath
$helperPreLines = @(Get-Content (Join-Path $depDir 'helper-pre.log') -ErrorAction SilentlyContinue)
Check 'pre-renewal script runs with substituted parameters' ($helperPreLines.Count -eq 1 -and $helperPreLines[0] -eq 'Drain|example.com') ($helperPreLines -join ';')

$preFailPath = Join-Path $depDir 'pre-fail.ps1'
@'
Write-Output 'about to fail'
exit 3
'@ | Set-Content $preFailPath -Encoding Ascii
$preThrew = $false
try { Invoke-PreRenewalScript $helperConfig @() $preFailPath }
catch { $preThrew = ($_.Exception.Message -match 'failed with exit code 3') }
Check 'failing pre-renewal script aborts with clear error' $preThrew

# --- 5.11 Cleanup ---------------------------------------------------------------
foreach ($thumbToRemove in $depThumbs) {
    foreach ($storePath in @('Cert:\LocalMachine\My', 'Cert:\LocalMachine\WebHosting', 'Cert:\CurrentUser\My')) {
        Get-ChildItem $storePath -ErrorAction SilentlyContinue | Where-Object Thumbprint -eq $thumbToRemove |
            Remove-Item -Force -ErrorAction SilentlyContinue
    }
}
& icacls.exe $webKeyFile /remove:g 'BUILTIN\Users' 2>$null | Out-Null
Write-Output 'deployment test cleanup done'

# --- 6. Renewal wrapper + facts helper --------------------------------------
# Uses the compiled argv stub as fake wacs.exe (exit 0). The stub
# issues no certificate, so per-certificate post hooks (gated on a
# thumbprint change) are covered by code inspection + local pwsh
# tests, while pre-hook/abort/status behaviour is exercised here.
$renewalDir = Join-Path $dir 'renewal'
$renewalStateDir = Join-Path $renewalDir 'certificates'
$renewalLogDir = Join-Path $renewalDir 'logs'
New-Item -ItemType Directory -Path $renewalStateDir, $renewalLogDir -Force | Out-Null
$wrapperPath = Join-Path $dir 'win-acme-renew.ps1'
$factsPath = Join-Path $dir 'win-acme-facts.ps1'

function New-RenewalConfig {
    param([hashtable]$Overrides = @{})
    $cfg = [ordered]@{
        wacs_exe            = $stubExe
        state_dir           = $renewalStateDir
        renewal_dir         = $renewalDir
        log_dir             = $renewalLogDir
        status_path         = (Join-Path $renewalDir 'status.json')
        renewal_days        = 55
        max_attempts        = 3
        retry_delay_minutes = 0
        log_retention_days  = 90
        warning_days        = 30
        critical_days       = 7
    }
    foreach ($key in $Overrides.Keys) { $cfg[$key] = $Overrides[$key] }
    $cfgPath = Join-Path $renewalDir 'renewal-config.json'
    ($cfg | ConvertTo-Json -Depth 5) | Set-Content $cfgPath -Encoding Ascii
    return $cfgPath
}

function Invoke-Wrapper {
    param([string]$CfgPath)
    $out = & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $wrapperPath -ConfigPath $CfgPath 2>&1
    return [pscustomobject]@{ Code = $LASTEXITCODE; Text = ($out -join "`n") }
}

if ((Test-Path $stubExe) -and (Test-Path $wrapperPath)) {
    # 6.1 Per-certificate pre-hook for a due (missing) certificate + success status.
    $certPreHook = Join-Path $renewalDir 'cert-pre.ps1'
    @'
param([string]$FriendlyName)
Add-Content -Path (Join-Path $PSScriptRoot 'cert-pre.log') -Value $FriendlyName -Encoding Ascii
'@ | Set-Content $certPreHook -Encoding Ascii
    $renewalState = [ordered]@{
        friendly_name               = 'renewal.example.com'
        renewal_id                  = $null
        common_name                 = 'renewal.example.com'
        hosts                       = @('renewal.example.com')
        stores                      = @('certificatestore')
        certificate_store           = $null
        renewal_days                = 55
        pre_renewal_script          = $certPreHook
        pre_renewal_script_parameters = '{FriendlyName}'
        post_renewal_script         = $null
        post_renewal_script_parameters = $null
    }
    ($renewalState | ConvertTo-Json -Depth 5) | Set-Content (Join-Path $renewalStateDir 'renewal.example.com.json') -Encoding Ascii
    $cfgPath = New-RenewalConfig
    $run1 = Invoke-Wrapper $cfgPath
    $status1 = Get-Content (Join-Path $renewalDir 'status.json') -Raw | ConvertFrom-Json
    Check 'wrapper success exits 0' ($run1.Code -eq 0) $run1.Text
    Check 'wrapper status result success' ($status1.result -eq 'success') ($status1 | ConvertTo-Json -Compress)
    Check 'wrapper status attempts 1' ($status1.attempts -eq 1)
    $certPreLines = @(Get-Content (Join-Path $renewalDir 'cert-pre.log') -ErrorAction SilentlyContinue)
    Check 'due cert pre-hook ran with substituted name' ($certPreLines.Count -eq 1 -and $certPreLines[0] -eq 'renewal.example.com') ($certPreLines -join ';')
    Check 'wrapper status cert pre_hook ok + missing' ($status1.certificates.'renewal.example.com'.pre_hook -eq 'ok' -and $status1.certificates.'renewal.example.com'.status -eq 'missing')
    Check 'wrapper wrote a log file' (@(Get-ChildItem $renewalLogDir -Filter 'win-acme-renew-*.log').Count -ge 1)

    # 6.2 Global pre-hook failure aborts before wacs.exe.
    $globalPreFail = Join-Path $renewalDir 'global-pre-fail.ps1'
    @'
exit 3
'@ | Set-Content $globalPreFail -Encoding Ascii
    $cfgPath2 = New-RenewalConfig @{ pre_hook = $globalPreFail }
    $run2 = Invoke-Wrapper $cfgPath2
    $status2 = Get-Content (Join-Path $renewalDir 'status.json') -Raw | ConvertFrom-Json
    Check 'global pre-hook failure exits 1' ($run2.Code -eq 1) $run2.Text
    Check 'global pre-hook failure status' ($status2.result -eq 'failed_pre_hook' -and $status2.attempts -eq 0) ($status2 | ConvertTo-Json -Compress)

    # 6.3 Facts helper: missing entry, public fields only, no secrets.
    $secretMarkerDir = Join-Path $renewalDir 'secrets'
    New-Item -ItemType Directory -Path $secretMarkerDir -Force | Out-Null
    Set-Content (Join-Path $secretMarkerDir 'renewal.example.com.pfx-password.txt') 'TOPSECRET-MARKER' -Encoding Ascii -NoNewline
    $factsJson = (& $factsPath -StateDir $renewalStateDir -ConfigPath $cfgPath) -join "`n"
    $factsObj = $factsJson | ConvertFrom-Json
    Check 'facts entry status missing' ($factsObj.'renewal.example.com'.status -eq 'missing') $factsJson
    Check 'facts entry renewal_due' ($factsObj.'renewal.example.com'.renewal_due -eq $true)
    Check 'facts output has no secret material' ($factsJson -notmatch 'TOPSECRET-MARKER|BEGIN [A-Z ]*PRIVATE KEY')
}
else {
    Write-Output 'SKIP: wrapper/facts test (stub-wacs.exe or win-acme-renew.ps1 not available)'
}

Write-Output ("RESULT failures=" + $failures)
exit $failures
