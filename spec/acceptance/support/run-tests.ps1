# DNS provider logic tests (Windows PowerShell 5.1), run manually
# against a Windows test node - see docs/dns-providers.md section
# "Windows logic tests". Copy this file plus dns-ovh.ps1,
# win-acme-certificate.ps1, ovh-stub.ps1 and stub-wacs.cs from
# spec/acceptance/support/ (scripts from files/) into
# C:\Temp\win_acme_test\ on the node, then run:
#   powershell -ExecutionPolicy Bypass -File C:\Temp\win_acme_test\run-tests.ps1
#
#  1. Parse both shipped scripts.
#  2. OVH script create/delete/idempotence against local stub.
#  3. Certificate helper: DPAPI vault materialization roundtrip
#     + wacs argument building with vault references (no secrets).
#  4. Real helper Create mode against a compiled argv-echo stub:
#     flag and vault reference must arrive as separate argv
#     elements (guards the PowerShell comma-vs-plus precedence
#     bug that merged them into one argument).
$ErrorActionPreference = 'Continue'
$dir = 'C:\Temp\win_acme_test'
$failures = 0
function Check {
    param([string]$Name, [bool]$Ok, [string]$Detail = '')
    if ($Ok) { Write-Output "PASS: $Name" }
    else { Write-Output "FAIL: $Name $Detail"; $script:failures++ }
}

# --- 1. Parse ------------------------------------------------------------
foreach ($file in @('dns-ovh.ps1', 'win-acme-certificate.ps1')) {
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

Write-Output ("RESULT failures=" + $failures)
exit $failures
