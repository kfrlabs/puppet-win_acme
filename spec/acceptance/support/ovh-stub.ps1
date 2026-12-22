# Local OVH API stub (test only): implements /auth/time,
# /domain/zone, record CRUD and refresh with real OVH SHA1
# signature verification. State persisted to state.json, every
# signed request appended to requests.log in the test directory.
$ErrorActionPreference = 'Stop'
$dir = 'C:\Temp\win_acme_test'
$appSecret = 'as-test'
$consumer = 'ck-test'
$timestamp = '1700000000'
$recordsFile = Join-Path $dir 'state.json'
$logFile = Join-Path $dir 'requests.log'
if (Test-Path $recordsFile) { Remove-Item $recordsFile -Force }
'{}' | Set-Content $recordsFile -Encoding Ascii

function Get-State {
    $raw = (Get-Content $recordsFile -Raw).Trim()
    if (-not $raw) { return @{} }
    $obj = $raw | ConvertFrom-Json
    $state = @{}
    foreach ($prop in $obj.PSObject.Properties) {
        $list = @()
        foreach ($rec in @($prop.Value)) {
            $list += [pscustomobject]@{
                id = [int]$rec.id; fieldType = [string]$rec.fieldType
                subDomain = [string]$rec.subDomain; target = [string]$rec.target; ttl = [int]$rec.ttl
            }
        }
        $state[$prop.Name] = $list
    }
    return $state
}

function Save-State {
    param($State)
    $out = [ordered]@{}
    foreach ($key in $State.Keys) { $out[$key] = @($State[$key]) }
    ($out | ConvertTo-Json -Depth 5 -Compress) | Set-Content $recordsFile -Encoding Ascii
}

function Test-Signature {
    param($Request, [string]$Method, [string]$Url, [string]$Body)
    if ($Request.Headers['X-Ovh-Application'] -ne 'ak-test') { return $false }
    if ($Request.Headers['X-Ovh-Consumer'] -ne $consumer) { return $false }
    if ($Request.Headers['X-Ovh-Timestamp'] -ne $timestamp) { return $false }
    $input = $appSecret + $consumer + $Method + $Url + $Body + $timestamp
    $sha1 = [System.Security.Cryptography.SHA1]::Create()
    try {
        $bytes = $sha1.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($input))
        $expected = '$1$' + (($bytes | ForEach-Object { $_.ToString('x2') }) -join '')
    }
    finally { $sha1.Dispose() }
    return ($Request.Headers['X-Ovh-Signature'] -eq $expected)
}

$listener = New-Object System.Net.HttpListener
$listener.Prefixes.Add('http://127.0.0.1:18080/')
$listener.Start()
Write-Output 'stub listening'
while ($true) {
    $context = $listener.GetContext()
    $request = $context.Request
    $response = $context.Response
    $method = $request.HttpMethod
    $path = $request.Url.AbsolutePath
    $url = 'http://127.0.0.1:18080' + $request.Url.PathAndQuery
    $body = ''
    if ($request.HasEntityBody) {
        $reader = New-Object System.IO.StreamReader($request.InputStream)
        $body = $reader.ReadToEnd()
        $reader.Dispose()
    }
    function Send-Json {
        param([int]$Code, $Object)
        $response.StatusCode = $Code
        $response.ContentType = 'application/json'
        if ($null -ne $Object) {
            # -InputObject preserves arrays (piping unwraps them).
            $bytes = [System.Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $Object -Depth 5 -Compress))
            $response.ContentLength64 = $bytes.Length
            $response.OutputStream.Write($bytes, 0, $bytes.Length)
        }
        $response.OutputStream.Dispose()
        $response.Close()
    }
    try {
        if ($path -eq '/auth/time') {
            $response.StatusCode = 200
            $response.ContentType = 'application/json'
            $bytes = [System.Text.Encoding]::UTF8.GetBytes($timestamp)
            $response.ContentLength64 = $bytes.Length
            $response.OutputStream.Write($bytes, 0, $bytes.Length)
            $response.OutputStream.Dispose()
            $response.Close()
            continue
        }
        $sigOk = Test-Signature $request $method $url $body
        Add-Content $logFile "$method $path sig_ok=$sigOk" -Encoding Ascii
        if (-not $sigOk) { Send-Json 403 @{ message = 'invalid signature' }; continue }
        $parts = @($path.Trim('/') -split '/')
        $state = Get-State
        if ($method -eq 'GET' -and $path -eq '/domain/zone') {
            Send-Json 200 @('example.com', 'sub.example.com'); continue
        }
        if ($parts.Count -ge 4 -and $parts[0] -eq 'domain' -and $parts[1] -eq 'zone') {
            $zone = $parts[2]
            if (-not $state.ContainsKey($zone)) { $state[$zone] = @() }
            if ($method -eq 'GET' -and $parts[3] -eq 'record' -and $parts.Count -eq 4) {
                $query = $request.QueryString
                $ids = @($state[$zone] | Where-Object {
                    ($query['fieldType'] -eq $null -or $_.fieldType -eq $query['fieldType']) -and
                    ($query['subDomain'] -eq $null -or $_.subDomain -eq $query['subDomain']) -and
                    ($query['target'] -eq $null -or $_.target -eq $query['target'])
                } | ForEach-Object { $_.id })
                Send-Json 200 $ids; continue
            }
            if ($method -eq 'POST' -and $parts[3] -eq 'record') {
                $rec = $body | ConvertFrom-Json
                $newId = 100 + @($state[$zone]).Count
                $state[$zone] = @($state[$zone]) + [pscustomobject]@{
                    id = $newId; fieldType = [string]$rec.fieldType
                    subDomain = [string]$rec.subDomain; target = [string]$rec.target; ttl = [int]$rec.ttl
                }
                Save-State $state
                Send-Json 200 @{ id = $newId }; continue
            }
            if ($method -eq 'DELETE' -and $parts[3] -eq 'record' -and $parts.Count -eq 5) {
                $rid = [int]$parts[4]
                $state[$zone] = @($state[$zone] | Where-Object { $_.id -ne $rid })
                Save-State $state
                $response.StatusCode = 204
                $response.OutputStream.Dispose()
                $response.Close()
                continue
            }
            if ($method -eq 'POST' -and $parts[3] -eq 'refresh') {
                Send-Json 200 @{}; continue
            }
        }
        Send-Json 404 @{ message = 'not found' }
    }
    catch {
        try { Send-Json 500 @{ message = $_.Exception.Message } } catch { }
    }
}
