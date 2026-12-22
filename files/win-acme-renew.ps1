# win-acme unattended renewal wrapper, deployed by the private
# win_acme::renewal class and invoked by the managed scheduled
# task (see manifests/install.pp and docs/renewal-monitoring.md).
#
# The wrapper runs `wacs.exe --renew` (due certificates only -
# never --force) with the safety properties the bare scheduled
# task cannot provide:
#
#   * single-instance lock: a second concurrent run exits 75
#     (EX_TEMPFAIL) without touching the status file, so a hung
#     or manually started renewal is never raced;
#   * bounded retries with backoff: wacs.exe --renew is retried
#     up to renewal-config.json `max_attempts` times with
#     `retry_delay_minutes` between attempts. Renewal is
#     idempotent (already-renewed certificates are skipped by
#     win-acme), and the delay keeps retries clear of ACME
#     failed-validation rate limits;
#   * global pre/post renewal hooks (node-local scripts from
#     the Puppet-managed renewal config): the pre hook failing
#     aborts the run before wacs.exe is invoked; the post hook
#     always runs after the wacs attempts (success or failure)
#     so notification/cleanup hooks fire either way;
#   * per-certificate pre/post renewal hooks from the
#     win_acme::certificate desired-state files: pre hooks run
#     only for certificates that are due (missing, or expiring
#     within their renewal window), post hooks only when the
#     certificate thumbprint actually changed during the run -
#     services are never touched for certificates that were
#     not renewed. A per-certificate hook failure is recorded
#     and fails the run, but does not stop other certificates;
#   * timestamped log file plus a machine-readable status file
#     (.puppet\renewal\status.json) consumed by the
#     win_acme_renewal_status Facter fact and the
#     win_acme::status Bolt task.
#
# Exit codes: 0 = renewal succeeded (and hooks, if any, passed);
# the wacs.exe exit code = renewal failed after all attempts;
# 1 = global pre-renewal hook failed (wacs.exe not invoked);
# 75 = another renewal is already running (skipped).
#
# Secret handling: this wrapper never reads the Puppet secret
# files under .puppet\secrets\; wacs.exe --renew resolves its
# own DPAPI-encrypted renewal store by itself. Every line it
# forwards (wacs output, hook output, its own log) passes a
# redactor for credential-shaped arguments as defence in
# depth. Hooks must read their own credentials from node-local
# files and must never print secrets (see
# docs/renewal-monitoring.md).
param(
    [string]$ConfigPath
)

$ErrorActionPreference = 'Stop'

function Get-Prop {
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    $prop = $Object.PSObject.Properties[$Name]
    if ($null -eq $prop) { return $null }
    return $prop.Value
}

function Get-ConfigValue {
    param($Config, [string]$Name, $Default)
    $value = Get-Prop $Config $Name
    if ($null -eq $value) { return $Default }
    return $value
}

function Redact-Line {
    param([string]$Line)
    if (-not $Line) { return $Line }
    # Generic credential-shaped arguments: the value after such
    # a switch is never legitimate log content (same defence in
    # depth as win-acme-certificate.ps1).
    $Line = $Line -replace '(--[a-z0-9-]*(pfxpassword|pempassword|token|secret|password|apikey|api-key|credential)[a-z0-9-]*\s+)\S+', '$1[REDACTED]'
    $Line = $Line -replace '(BEGIN [A-Z ]*PRIVATE KEY)', '[REDACTED PRIVATE KEY BLOCK]'
    return $Line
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

# ---- configuration --------------------------------------------

# The script is deployed to <install_dir>\.puppet\, next to the
# renewal\ sub-directory holding its config, log and status.
$scriptDir = $PSScriptRoot
if (-not $scriptDir) { $scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path }
$installDir = Split-Path -Parent $scriptDir
if (-not $ConfigPath) {
    $ConfigPath = Join-Path $installDir '.puppet\renewal\renewal-config.json'
}

$config = $null
if (Test-Path -LiteralPath $ConfigPath) {
    $config = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json
}

$wacsExe = [string](Get-ConfigValue $config 'wacs_exe' (Join-Path $installDir 'wacs.exe'))
$stateDir = [string](Get-ConfigValue $config 'state_dir' (Join-Path $installDir '.puppet\certificates'))
$renewalDir = [string](Get-ConfigValue $config 'renewal_dir' (Join-Path $installDir '.puppet\renewal'))
$logDir = [string](Get-ConfigValue $config 'log_dir' (Join-Path $renewalDir 'logs'))
$statusPath = [string](Get-ConfigValue $config 'status_path' (Join-Path $renewalDir 'status.json'))
$lockPath = Join-Path $renewalDir 'renewal.lock'
$globalRenewalDays = [int](Get-ConfigValue $config 'renewal_days' 55)
$maxAttempts = [int](Get-ConfigValue $config 'max_attempts' 3)
$retryDelayMinutes = [int](Get-ConfigValue $config 'retry_delay_minutes' 15)
$logRetentionDays = [int](Get-ConfigValue $config 'log_retention_days' 90)
$warningDays = [int](Get-ConfigValue $config 'warning_days' 30)
$criticalDays = [int](Get-ConfigValue $config 'critical_days' 7)
$globalPreHook = Get-Prop $config 'pre_hook'
$globalPreHookArguments = [string](Get-Prop $config 'pre_hook_arguments')
$globalPostHook = Get-Prop $config 'post_hook'
$globalPostHookArguments = [string](Get-Prop $config 'post_hook_arguments')

if ($maxAttempts -lt 1) { $maxAttempts = 1 }
if ($retryDelayMinutes -lt 0) { $retryDelayMinutes = 0 }
if ($criticalDays -gt $warningDays) { $criticalDays = $warningDays }

# ---- logging ---------------------------------------------------

$runLogPath = Join-Path $logDir ("win-acme-renew-{0:yyyyMMdd}.log" -f (Get-Date))

function Write-RenewLog {
    param([string]$Message)
    $line = "{0:yyyy-MM-ddTHH:mm:ss} {1}" -f (Get-Date), (Redact-Line $Message)
    # Write-Host (information stream), NOT Write-Output: several
    # functions below both log and return a value, and output-
    # stream log lines would pollute - and falsify - that return
    # value (a captured log line makes any result non-empty and
    # therefore "truthy"). The log file below is authoritative;
    # the host display is for interactive/task-history viewers.
    Write-Host $line
    try {
        if (-not (Test-Path -LiteralPath $logDir)) {
            New-Item -ItemType Directory -Path $logDir -Force | Out-Null
        }
        Add-Content -LiteralPath $runLogPath -Value $line -Encoding Ascii
    }
    catch {
        Write-Output "win-acme-renew: could not write log file ${runLogPath}: $($_.Exception.Message)"
    }
}

# ---- hooks -----------------------------------------------------

function Invoke-RenewalHook {
    param(
        [string]$Label,
        [string]$Script,
        [string]$ArgumentsTemplate,
        [hashtable]$Context
    )
    if (-not $Script) { return $true }
    if (-not (Test-Path -LiteralPath $Script)) {
        Write-RenewLog "${Label}: hook script not found: $Script (managed outside Puppet)"
        return $false
    }
    $argumentsText = $ArgumentsTemplate
    foreach ($key in $Context.Keys) {
        $argumentsText = $argumentsText.Replace('{' + $key + '}', [string]$Context[$key])
    }
    $hookArgs = @(Split-ArgumentString $argumentsText)
    Write-RenewLog "${Label}: running hook: $Script $argumentsText"
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        if ($Script -match '\.ps1$') {
            $rawOutput = & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File $Script @hookArgs 2>&1
        }
        else {
            $rawOutput = & $Script @hookArgs 2>&1
        }
        $exitCode = $LASTEXITCODE
    }
    catch {
        Write-RenewLog "${Label}: hook could not be started: $($_.Exception.Message)"
        $ErrorActionPreference = $previousPreference
        return $false
    }
    $ErrorActionPreference = $previousPreference
    foreach ($line in @($rawOutput)) {
        $text = Redact-Line ([string]$line)
        if ($text) { Write-RenewLog "  ${Label}: $text" }
    }
    if ($exitCode -ne 0) {
        Write-RenewLog "${Label}: hook failed with exit code $exitCode."
        return $false
    }
    return $true
}

# ---- certificate resolution (public data only) ----------------
#
# Mirrors the matching used by win-acme-deploy.ps1 (friendly
# name, then common name; newest NotAfter wins) over the usual
# search stores. Only public certificate properties are read -
# never private-key material, never secret files.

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

function Get-CertStatus {
    param($Cert, [int]$WarningDays, [int]$CriticalDays)
    if (-not $Cert) { return 'missing' }
    $days = [int][math]::Floor(($Cert.NotAfter.ToUniversalTime() - [DateTime]::UtcNow).TotalDays)
    if ($days -lt 0) { return 'expired' }
    if ($days -le $CriticalDays) { return 'critical' }
    if ($days -le $WarningDays) { return 'warning' }
    return 'ok'
}

function Get-DaysToExpiry {
    param($Cert)
    if (-not $Cert) { return $null }
    return [int][math]::Floor(($Cert.NotAfter.ToUniversalTime() - [DateTime]::UtcNow).TotalDays)
}

function ConvertTo-FriendlyState {
    param([string]$StatePath)
    try {
        return (Get-Content -LiteralPath $StatePath -Raw | ConvertFrom-Json)
    }
    catch {
        Write-RenewLog "could not parse certificate state file $StatePath : $($_.Exception.Message)"
        return $null
    }
}

# ---- main ------------------------------------------------------

$startedAt = Get-Date
$lockStream = $null
$alreadyRunning = $false
$statusCertificates = [ordered]@{}
$hookFailures = @()
$globalPreResult = 'skipped'
$globalPostResult = 'skipped'
$wacsExitCode = $null
$attempts = 0
$result = 'failed'
$finalExitCode = 1

try {
    if (-not (Test-Path -LiteralPath $renewalDir)) {
        New-Item -ItemType Directory -Path $renewalDir -Force | Out-Null
    }
    if (-not (Test-Path -LiteralPath $logDir)) {
        New-Item -ItemType Directory -Path $logDir -Force | Out-Null
    }

    # Prune aged logs (best effort; never fail the run for it).
    try {
        $cutoff = (Get-Date).AddDays(-$logRetentionDays)
        Get-ChildItem -Path $logDir -Filter 'win-acme-renew-*.log' -File -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -lt $cutoff } | ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force }
    }
    catch {
        Write-RenewLog "log pruning failed (continuing): $($_.Exception.Message)"
    }

    # Single-instance lock: an already-open handle means a
    # renewal is in progress. Exiting 75 keeps the previous
    # run's status file authoritative.
    try {
        $lockStream = New-Object System.IO.FileStream($lockPath, [System.IO.FileMode]::OpenOrCreate, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
    }
    catch {
        # Skip the run entirely: exit 75 and leave the previous
        # run's status file untouched (the finally block checks
        # $alreadyRunning). Throwing keeps the finally semantics
        # identical to a normal exit path.
        Write-RenewLog "another win-acme renewal is already running; skipping this run (lock: $lockPath)."
        $alreadyRunning = $true
        $finalExitCode = 75
        throw 'already-running'
    }

    Write-RenewLog "win-acme renewal run starting (config: $ConfigPath, wacs: $wacsExe)."

    if (-not (Test-Path -LiteralPath $wacsExe)) {
        throw "win-acme executable not found: $wacsExe. Install it with the win_acme Puppet class first."
    }

    $globalContext = @{
        Date            = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ssZ')
        WacsExitCode    = ''
        Attempts        = ''
        DurationSeconds = ''
    }

    # Global pre-renewal hook: failing it aborts before any
    # certificate is touched.
    if ($globalPreHook) {
        if (Invoke-RenewalHook 'global pre-renewal hook' ([string]$globalPreHook) $globalPreHookArguments $globalContext) {
            $globalPreResult = 'ok'
        }
        else {
            $globalPreResult = 'failed'
            $hookFailures += 'global pre-renewal hook failed; renewal aborted before wacs.exe was invoked.'
            $result = 'failed_pre_hook'
            $finalExitCode = 1
            throw 'global pre-renewal hook failed'
        }
    }

    # Per-certificate state + snapshots ("before").
    $certStates = @()
    if (Test-Path -LiteralPath $stateDir) {
        foreach ($stateFile in (Get-ChildItem -Path $stateDir -Filter '*.json' -File -ErrorAction SilentlyContinue | Sort-Object Name)) {
            $state = ConvertTo-FriendlyState $stateFile.FullName
            if ($state) { $certStates += $state }
        }
    }
    Write-RenewLog "found $($certStates.Count) Puppet-managed certificate renewal(s) in $stateDir."

    $beforeThumbprints = @{}
    foreach ($state in $certStates) {
        $friendlyName = [string](Get-Prop $state 'friendly_name')
        if (-not $friendlyName) { continue }
        $cert = Resolve-Certificate $state
        $beforeThumbprints[$friendlyName] = if ($cert) { $cert.Thumbprint } else { $null }
        $renewalDays = Get-Prop $state 'renewal_days'
        if ($null -eq $renewalDays) { $renewalDays = $globalRenewalDays }
        $due = $null -eq $cert -or $cert.NotAfter -le (Get-Date).AddDays([double]$renewalDays)
        $entry = [ordered]@{
            status         = Get-CertStatus $cert $warningDays $criticalDays
            days_to_expiry = Get-DaysToExpiry $cert
            not_after      = if ($cert) { $cert.NotAfter.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } else { $null }
            thumbprint     = if ($cert) { $cert.Thumbprint } else { $null }
            renewed        = $false
            renewal_due    = [bool]$due
            pre_hook       = 'skipped'
            post_hook      = 'skipped'
        }
        $statusCertificates[$friendlyName] = $entry

        $preHook = Get-Prop $state 'pre_renewal_script'
        if ($due -and $preHook) {
            $commonName = Get-Prop $state 'common_name'
            if (-not $commonName) {
                $hosts = @(Get-Prop $state 'hosts')
                if ($hosts.Count -gt 0) { $commonName = $hosts[0] }
            }
            $context = @{
                FriendlyName = $friendlyName
                CommonName   = [string]$commonName
                RenewalId    = [string](Get-Prop $state 'renewal_id')
                DaysToExpiry = if ($null -eq $entry.days_to_expiry) { '' } else { [string]$entry.days_to_expiry }
            }
            $label = "${friendlyName} pre-renewal hook"
            if (Invoke-RenewalHook $label ([string]$preHook) ([string](Get-Prop $state 'pre_renewal_script_parameters')) $context) {
                $entry['pre_hook'] = 'ok'
            }
            else {
                $entry['pre_hook'] = 'failed'
                $hookFailures += "${friendlyName}: pre-renewal hook failed (renewal continues for other certificates)."
            }
        }
    }

    # wacs.exe --renew with bounded retries. win-acme itself
    # only renews due certificates, so a retry after a partial
    # failure is safe; the configured delay keeps failed
    # attempts clear of ACME rate limits.
    while ($attempts -lt $maxAttempts) {
        $attempts++
        Write-RenewLog "running: $wacsExe --renew (attempt $attempts of $maxAttempts)."
        $previousPreference = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            $rawOutput = & $wacsExe --renew 2>&1
            $wacsExitCode = $LASTEXITCODE
        }
        catch {
            Write-RenewLog "wacs.exe could not be started: $($_.Exception.Message)"
            $wacsExitCode = 1
            $rawOutput = @()
        }
        $ErrorActionPreference = $previousPreference
        foreach ($line in @($rawOutput)) {
            $text = Redact-Line ([string]$line)
            if ($text) { Write-RenewLog "  wacs: $text" }
        }
        if ($wacsExitCode -eq 0) { break }
        Write-RenewLog "wacs.exe --renew failed with exit code $wacsExitCode (attempt $attempts of $maxAttempts)."
        if ($attempts -lt $maxAttempts -and $retryDelayMinutes -gt 0) {
            Write-RenewLog "retrying in $retryDelayMinutes minute(s)."
            Start-Sleep -Seconds ($retryDelayMinutes * 60)
        }
    }

    $renewalSucceeded = ($wacsExitCode -eq 0)

    # Per-certificate post hooks: only for certificates whose
    # thumbprint changed during this run, and only after a
    # successful renewal.
    foreach ($state in $certStates) {
        $friendlyName = [string](Get-Prop $state 'friendly_name')
        if (-not $friendlyName -or -not $statusCertificates.Contains($friendlyName)) { continue }
        $entry = $statusCertificates[$friendlyName]
        $cert = Resolve-Certificate $state
        if ($cert) {
            $entry['thumbprint'] = $cert.Thumbprint
            $entry['not_after'] = $cert.NotAfter.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
            $entry['days_to_expiry'] = Get-DaysToExpiry $cert
            $entry['status'] = Get-CertStatus $cert $warningDays $criticalDays
        }
        else {
            $entry['status'] = 'missing'
            $entry['days_to_expiry'] = $null
        }
        $changed = $renewalSucceeded -and $cert -and ($cert.Thumbprint -ne $beforeThumbprints[$friendlyName])
        $entry['renewed'] = [bool]$changed
        $postHook = Get-Prop $state 'post_renewal_script'
        if ($changed -and $postHook) {
            $commonName = Get-Prop $state 'common_name'
            if (-not $commonName) {
                $hosts = @(Get-Prop $state 'hosts')
                if ($hosts.Count -gt 0) { $commonName = $hosts[0] }
            }
            $context = @{
                FriendlyName    = $friendlyName
                CommonName      = [string]$commonName
                RenewalId       = [string](Get-Prop $state 'renewal_id')
                CertThumbprint  = $cert.Thumbprint
                CertSubject     = $cert.Subject
                CertNotAfter    = $entry.not_after
                DaysToExpiry    = [string]$entry.days_to_expiry
            }
            $label = "${friendlyName} post-renewal hook"
            if (Invoke-RenewalHook $label ([string]$postHook) ([string](Get-Prop $state 'post_renewal_script_parameters')) $context) {
                $entry['post_hook'] = 'ok'
            }
            else {
                $entry['post_hook'] = 'failed'
                $hookFailures += "${friendlyName}: post-renewal hook failed."
            }
        }
    }

    # Global post hook runs after success and after failure alike.
    if ($globalPostHook) {
        $globalContext.WacsExitCode = [string]$wacsExitCode
        $globalContext.Attempts = [string]$attempts
        $globalContext.DurationSeconds = [string][int]((Get-Date) - $startedAt).TotalSeconds
        if (Invoke-RenewalHook 'global post-renewal hook' ([string]$globalPostHook) $globalPostHookArguments $globalContext) {
            $globalPostResult = 'ok'
        }
        else {
            $globalPostResult = 'failed'
            $hookFailures += 'global post-renewal hook failed.'
        }
    }

    if ($renewalSucceeded -and $hookFailures.Count -eq 0) {
        $result = 'success'
        $finalExitCode = 0
    }
    elseif ($renewalSucceeded) {
        $result = 'success_with_hook_failures'
        $finalExitCode = 1
    }
    else {
        $result = 'failed'
        $finalExitCode = $wacsExitCode
        if ($null -eq $finalExitCode) { $finalExitCode = 1 }
    }
}
catch {
    if ($alreadyRunning) {
        # Skipped run: status file stays with the run in progress.
    }
    elseif ($result -eq 'failed_pre_hook') {
        Write-RenewLog "renewal run aborted by global pre-renewal hook."
    }
    else {
        Write-RenewLog "renewal run failed: $($_.Exception.Message)"
        if (-not $wacsExitCode -and $hookFailures.Count -eq 0) { $hookFailures += $_.Exception.Message }
    }
}
finally {
    $durationSeconds = [int]((Get-Date) - $startedAt).TotalSeconds

    if (-not $alreadyRunning) {
        # Rebuild the certificates object for JSON: ordered
        # dictionaries convert cleanly, but an empty one must stay
        # an object, not an array or string.
        $certificatesObject = [pscustomobject]@{}
        foreach ($key in $statusCertificates.Keys) {
            $certificatesObject | Add-Member -NotePropertyName $key -NotePropertyValue $statusCertificates[$key]
        }

        $status = [ordered]@{
            started_at       = $startedAt.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
            finished_at      = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
            duration_seconds = $durationSeconds
            result           = $result
            wacs_exit_code   = $wacsExitCode
            attempts         = $attempts
            pre_hook         = $globalPreResult
            post_hook        = $globalPostResult
            hook_failures    = @($hookFailures)
            certificates     = $certificatesObject
        }
        try {
            if (-not (Test-Path -LiteralPath $renewalDir)) {
                New-Item -ItemType Directory -Path $renewalDir -Force | Out-Null
            }
            $tempStatusPath = $statusPath + '.new'
            ($status | ConvertTo-Json -Depth 6) | Set-Content -LiteralPath $tempStatusPath -Encoding Ascii
            if (Test-Path -LiteralPath $statusPath) {
                Move-Item -LiteralPath $tempStatusPath -Destination $statusPath -Force
            }
            else {
                Rename-Item -LiteralPath $tempStatusPath -NewName (Split-Path -Path $statusPath -Leaf)
            }
        }
        catch {
            Write-Output "win-acme-renew: could not write status file ${statusPath}: $($_.Exception.Message)"
        }

        Write-RenewLog "renewal run finished: result=$result wacs_exit_code=$wacsExitCode attempts=$attempts duration=${durationSeconds}s."
    }

    if ($lockStream) {
        $lockStream.Dispose()
        $lockStream = $null
    }
}

exit $finalExitCode
