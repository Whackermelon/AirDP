param()

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$env:COR_ENABLE_PROFILING = $null
$env:COR_PROFILER = $null
$env:COR_PROFILER_PATH = $null
$env:COR_PROFILER_PATH_64 = $null
$utf8 = New-Object System.Text.UTF8Encoding($false)
try { [Console]::OutputEncoding = $utf8 } catch {}
try { [Console]::InputEncoding = $utf8 } catch {}
try { Remove-Item -Path 'HKCU:\Software\Classes\CLSID\{cf0d821e-299b-5307-a3d8-b283c03916db}' -Recurse -Force -ErrorAction SilentlyContinue } catch {}
try { Get-ChildItem -LiteralPath ([System.IO.Path]::GetTempPath()) -Filter 'airdp_exec_*.txt' -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue } catch {}

$modDir = Join-Path $PSScriptRoot 'modules'
$initLines = @()
$prof = [string]$env:USERPROFILE
if ($prof) { $initLines += "try { Set-Location -LiteralPath " + ("'" + ($prof -replace "'", "''") + "'") + " } catch {}" }
foreach ($mn in @('PowerView.ps1', 'PowerUp.ps1')) {
    $gz = Join-Path $modDir ($mn + '.gz')
    $mp = Join-Path $modDir $mn
    if (Test-Path -LiteralPath $gz) {
        $qgz = "'" + ($gz -replace "'", "''") + "'"
        $initLines += "try { `$b=[System.IO.File]::ReadAllBytes($qgz); `$in=New-Object System.IO.MemoryStream(,`$b); `$zs=New-Object System.IO.Compression.GZipStream(`$in,[System.IO.Compression.CompressionMode]::Decompress); `$sr=New-Object System.IO.StreamReader(`$zs,[System.Text.Encoding]::UTF8); `$t=`$sr.ReadToEnd(); `$sr.Close(); `$zs.Close(); `$in.Close(); . ([ScriptBlock]::Create(`$t)) *> `$null } catch {}"
    } elseif (Test-Path -LiteralPath $mp) {
        $qmp = "'" + ($mp -replace "'", "''") + "'"
        $initLines += "try { . $qmp *> `$null } catch {}"
    }
}
$initLines += "try { Import-Module ActiveDirectory -ErrorAction SilentlyContinue } catch {}"
$initLines += "try { Import-Module GroupPolicy -ErrorAction SilentlyContinue } catch {}"
$workerInit = $initLines -join "`n"

$workerScript = @'
$ErrorActionPreference = 'Continue'
$utf8 = New-Object System.Text.UTF8Encoding($false)
$cmd = [string]$__airdp_cmd
$jobId = [string]$__airdp_id
$safeId = $jobId -replace '\\','\\\\' -replace '"','\"'
$streamLock = $__airdp_lock
$ok = $true
$rc = 0
$errB64 = ''
function Write-StreamLine {
    param([string]$Text)
    if ($null -eq $Text) { return }
    try {
        $b64 = [Convert]::ToBase64String($utf8.GetBytes($Text))
        $line = '{"id":"' + $safeId + '","type":"stream","data":"' + $b64 + '"}'
        if ($null -ne $streamLock) { [System.Threading.Monitor]::Enter($streamLock) }
        try {
            [Console]::Out.WriteLine($line)
            [Console]::Out.Flush()
        } finally {
            if ($null -ne $streamLock) { [System.Threading.Monitor]::Exit($streamLock) }
        }
    } catch {}
}
try {
    if ($cmd.Trim() -match '^(?i)(exit|logout)(\s+(-?\d+))?\s*$') {
        if ($Matches[3]) { $rc = [int]$Matches[3] }
    } else {
        $sb = [ScriptBlock]::Create($cmd)
        $global:LASTEXITCODE = 0
        try {
            . $sb *>&1 | Out-String -Stream | ForEach-Object { Write-StreamLine ([string]$_ + "`r`n") }
        } catch {
            $errB64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes([string]$_.Exception.Message))
            $ok = $false
            if ($rc -eq 0) { $rc = 1 }
        }
        if ($null -ne $LASTEXITCODE) { $rc = [int]$LASTEXITCODE }
    }
} catch {
    $ok = $false
    $rc = 1
    $errB64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes([string]$_.Exception.Message))
}
$res = @{ id = $jobId; ok = $ok; rc = $rc; err = $errB64; cwd = (Get-Location).Path; streamed = $true } | ConvertTo-Json -Compress -Depth 4
Write-Output $res
'@

$workerRunspace = [runspacefactory]::CreateRunspace()
$workerRunspace.Open()
$wps = [powershell]::Create()
$wps.Runspace = $workerRunspace
[void]$wps.AddScript($workerInit).Invoke()
$wps.Dispose()

$respLock = New-Object System.Object
try { $workerRunspace.SessionStateProxy.SetVariable('__airdp_lock', $respLock) } catch {}
$execPs = $null
$execAsync = $null
$execMeta = $null
$execBusy = $false
$execQueue = New-Object System.Collections.Queue

function Write-OutLine {
    param($Obj)
    $line = ($Obj | ConvertTo-Json -Compress -Depth 6)
    [System.Threading.Monitor]::Enter($respLock)
    try {
        [Console]::Out.WriteLine($line)
        [Console]::Out.Flush()
    } finally {
        [System.Threading.Monitor]::Exit($respLock)
    }
}

function Start-ExecJob {
    param([hashtable]$Req)
    try {
        $workerRunspace.SessionStateProxy.SetVariable('__airdp_cmd', [string]$Req.cmd)
        $workerRunspace.SessionStateProxy.SetVariable('__airdp_id', [string]$Req.id)
    } catch {}
    $ps = $null
    try {
        $ps = [powershell]::Create()
        $ps.Runspace = $workerRunspace
        [void]$ps.AddScript($workerScript)
        $async = $ps.BeginInvoke()
        $script:execPs = $ps
        $script:execAsync = $async
        $script:execMeta = $Req
        $script:execBusy = $true
    } catch {
        if ($ps) { try { $ps.Dispose() } catch {} }
        $errB64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes([string]$_.Exception.Message))
        Write-OutLine @{ id = [string]$Req.id; ok = $false; rc = 1; err = $errB64; cwd = ''; streamed = $true }
        $script:execBusy = $false
        $script:execPs = $null
        $script:execAsync = $null
        $script:execMeta = $null
    }
}

function Complete-ExecJob {
    if (-not $script:execBusy) { return }
    if ($null -eq $script:execAsync) { return }
    if (-not $script:execAsync.IsCompleted) { return }
    $text = ''
    try {
        $out = $script:execPs.EndInvoke($script:execAsync)
        $text = ($out | Out-String).Trim()
    } catch { $text = '' }
    $resp = $null
    if ($text) {
        try { $resp = $text | ConvertFrom-Json } catch {}
    }
    if ($null -eq $resp) {
        $errB64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes('worker error: ' + $text))
        $resp = @{ ok = $false; rc = 1; err = $errB64; cwd = ''; streamed = $true }
    }
    $meta = $script:execMeta
    Write-OutLine @{
        id = [string]$meta.id
        ok = [bool]$resp.ok
        rc = [int]$resp.rc
        err = [string]$resp.err
        cwd = [string]$resp.cwd
        streamed = $true
    }
    try { $script:execPs.Dispose() } catch {}
    $script:execPs = $null
    $script:execAsync = $null
    $script:execMeta = $null
    $script:execBusy = $false
    if ($script:execQueue.Count -gt 0) {
        Start-ExecJob -Req ($script:execQueue.Dequeue())
    }
}

function Cancel-ExecJob {
    param([string]$TargetId)
    $errB64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes('commande annulée'))
    if ($script:execBusy -and $script:execMeta -and ([string]$script:execMeta.id -eq $TargetId)) {
        $meta = $script:execMeta
        try { $script:execPs.Stop() } catch {}
        try { if ($script:execAsync) { [void]$script:execAsync.AsyncWaitHandle.WaitOne(3000) } } catch {}
        Write-OutLine @{ id = [string]$meta.id; ok = $false; rc = 130; err = $errB64; cwd = ''; streamed = $true; cancelled = $true }
        try { $script:execPs.Dispose() } catch {}
        $script:execPs = $null
        $script:execAsync = $null
        $script:execMeta = $null
        $script:execBusy = $false
        if ($script:execQueue.Count -gt 0) {
            Start-ExecJob -Req ($script:execQueue.Dequeue())
        }
        return $true
    }
    $found = $false
    if ($script:execQueue.Count -gt 0) {
        $kept = New-Object System.Collections.Queue
        while ($script:execQueue.Count -gt 0) {
            $q = $script:execQueue.Dequeue()
            if ([string]$q.id -eq $TargetId) {
                Write-OutLine @{ id = [string]$q.id; ok = $false; rc = 130; err = $errB64; cwd = ''; streamed = $true; cancelled = $true }
                $found = $true
            } else {
                $kept.Enqueue($q)
            }
        }
        $script:execQueue = $kept
    }
    return $found
}

function Process-Line {
    param([string]$Line)
    $req = $null
    try { $req = $Line | ConvertFrom-Json } catch { return }
    $id = [string]$req.id
    $rtype = 'exec'
    if ($null -ne $req.type) { $rtype = [string]$req.type }

    if ($rtype -eq 'ping') {
        Write-OutLine @{ id = $id; ok = $true; rc = 0; out = ''; err = ''; cwd = '' }
        return
    }
    if ($rtype -eq 'clip_get') {
        $t = ''
        try { $t = [string](Get-Clipboard -Raw -ErrorAction Stop) } catch { $t = '' }
        if ($null -eq $t) { $t = '' }
        $b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($t))
        Write-OutLine @{ id = $id; ok = $true; rc = 0; out = $b64; err = ''; cwd = '' }
        return
    }
    if ($rtype -eq 'clip_set') {
        $ok = $true; $errMsg = ''
        try { Set-Clipboard -Value ([string]$req.text) -ErrorAction Stop } catch { $ok = $false; $errMsg = [string]$_.Exception.Message }
        $errB64 = ''
        if ($errMsg) { $errB64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($errMsg)) }
        Write-OutLine @{ id = $id; ok = $ok; rc = 0; out = ''; err = $errB64; cwd = '' }
        return
    }
    if ($rtype -eq 'clip_files_get') {
        $t = ''
        try { $t = (@(Get-Clipboard -Format FileDropList -ErrorAction Stop) | ForEach-Object { $_.ToString() }) -join "`n" } catch { $t = '' }
        if ($null -eq $t) { $t = '' }
        $b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($t))
        Write-OutLine @{ id = $id; ok = $true; rc = 0; out = $b64; err = ''; cwd = '' }
        return
    }
    if ($rtype -eq 'clip_files_set') {
        $ok = $true; $errMsg = ''
        try {
            $paths = @(([string]$req.text) -split "`r?`n" | Where-Object { $_ -and $_.Trim() -ne '' })
            if ($paths.Count -gt 0) { Set-Clipboard -Path $paths -ErrorAction Stop }
        } catch { $ok = $false; $errMsg = [string]$_.Exception.Message }
        $errB64 = ''
        if ($errMsg) { $errB64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($errMsg)) }
        Write-OutLine @{ id = $id; ok = $ok; rc = 0; out = ''; err = $errB64; cwd = '' }
        return
    }
    if ($rtype -eq 'cancel') {
        $target = [string]$req.target_id
        $cancelled = Cancel-ExecJob -TargetId $target
        Write-OutLine @{ id = $id; ok = $true; rc = 0; out = ''; err = ''; cwd = ''; cancelled = $cancelled }
        return
    }
    $jobReq = @{ id = $id; cmd = [string]$req.cmd }
    if (-not $script:execBusy) {
        Start-ExecJob -Req $jobReq
    } else {
        $script:execQueue.Enqueue($jobReq)
    }
}

$lineQueue = New-Object 'System.Collections.Concurrent.BlockingCollection[string]'
$eofMarker = '__AIRDP_EOF_' + [guid]::NewGuid().ToString('N') + '__'
$readerRunspace = [runspacefactory]::CreateRunspace()
$readerRunspace.Open()
$readerPs = [powershell]::Create()
$readerPs.Runspace = $readerRunspace
[void]$readerPs.AddScript({
    param([System.Collections.Concurrent.BlockingCollection[string]]$Q, [string]$Eof)
    while ($true) {
        $ln = [Console]::In.ReadLine()
        if ($null -eq $ln) { try { $Q.Add($Eof) } catch {}; try { $Q.CompleteAdding() } catch {}; break }
        try { $Q.Add($ln) } catch { break }
    }
}).AddArgument($lineQueue).AddArgument($eofMarker)
[void]$readerPs.BeginInvoke()

while ($true) {
    Complete-ExecJob
    $line = $null
    $got = $false
    try { $got = $lineQueue.TryTake([ref]$line, 2) } catch { $got = $false }
    if ($got) {
        if ($line -eq $eofMarker) { break }
        if ($line.Trim().Length -gt 0) { Process-Line -Line $line }
    }
}
