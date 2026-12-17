param(
    [string]$Share = "\\tsclient\airdp",
    [int]$PollMs = 40
)

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$env:COR_ENABLE_PROFILING = $null
$env:COR_PROFILER = $null
$env:COR_PROFILER_PATH = $null
$env:COR_PROFILER_PATH_64 = $null
$utf8 = New-Object System.Text.UTF8Encoding($false)

$ctlDir  = Join-Path $Share 'ctl'
$chanDir = Join-Path $ctlDir 'chan'
$respDir = Join-Path $chanDir 'resp'
$reqFile = Join-Path $chanDir 'req.dat'
$hbFile  = Join-Path $ctlDir 'hb.txt'

New-Item -ItemType Directory -Force -Path $chanDir, $respDir | Out-Null

$modDir = Join-Path $PSScriptRoot 'modules'
$initLines = @()
$prof = [string]$env:USERPROFILE
if ($prof) { $initLines += "try { Set-Location -LiteralPath " + ("'" + ($prof -replace "'", "''") + "'") + " } catch {}" }
foreach ($mn in @('PowerView.ps1', 'PowerUp.ps1')) {
    $mp = Join-Path $modDir $mn
    if (Test-Path -LiteralPath $mp) {
        $qmp = "'" + ($mp -replace "'", "''") + "'"
        $initLines += "try { . $qmp *> `$null } catch {}"
    }
}
$initLines += "try { Import-Module ActiveDirectory -ErrorAction SilentlyContinue } catch {}"
$initLines += "try { Import-Module GroupPolicy -ErrorAction SilentlyContinue } catch {}"
$workerInit = $initLines -join "`n"

$workerScript = @'
$ErrorActionPreference = 'Continue'
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('airdp_' + [guid]::NewGuid().ToString('N') + '.txt')
$cmd = [string]$__airdp_cmd
$ok = $true
$rc = 0
$err = ''
$outB64 = ''
try {
    if ($cmd.Trim() -match '^(?i)(exit|logout)(\s+(-?\d+))?\s*$') {
        if ($Matches[3]) { $rc = [int]$Matches[3] }
    } else {
        $sb = [ScriptBlock]::Create($cmd)
        $global:LASTEXITCODE = 0
        try {
            . $sb *> $tmp
        } catch {
            try { ($_ | Out-String) | Out-File -FilePath $tmp -Append -Encoding utf8 } catch {}
        }
        $text = ''
        if (Test-Path -LiteralPath $tmp) {
            try {
                $sr = [System.IO.File]::OpenText($tmp)
                $text = $sr.ReadToEnd()
                $sr.Close()
            } catch {}
            try { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue } catch {}
        }
        $outB64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($text))
        if ($null -ne $LASTEXITCODE) { $rc = [int]$LASTEXITCODE }
    }
} catch {
    $ok = $false
    $rc = 1
    $err = [string]$_.Exception.Message
}
$res = @{ ok = $ok; rc = $rc; out = $outB64; err = $err; cwd = (Get-Location).Path } | ConvertTo-Json -Compress -Depth 4
Write-Output $res
'@

$workerRunspace = [runspacefactory]::CreateRunspace()
$workerRunspace.Open()
$wps = [powershell]::Create()
$wps.Runspace = $workerRunspace
[void]$wps.AddScript($workerInit).Invoke()
$wps.Dispose()

$respStreams = @{}
$execPs = $null
$execAsync = $null
$execMeta = $null
$execBusy = $false
$execQueue = New-Object System.Collections.Queue

function Write-Heartbeat {
    try { [System.IO.File]::WriteAllText($hbFile, [DateTime]::UtcNow.ToString('o'), $utf8) } catch {}
}

function Write-Response {
    param([string]$Reply, [hashtable]$Obj)
    if (-not $Reply) { $Reply = 'default' }
    $line = ($Obj | ConvertTo-Json -Compress -Depth 6) + "`n"
    $bytes = $utf8.GetBytes($line)
    $rp = Join-Path $respDir ($Reply + '.dat')
    $fs = $null
    if ($respStreams.ContainsKey($Reply)) { $fs = $respStreams[$Reply] }
    if ($null -eq $fs) {
        try {
            $fs = New-Object System.IO.FileStream($rp, [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write, [System.IO.FileShare]::ReadWrite)
            $respStreams[$Reply] = $fs
        } catch { return }
    }
    try {
        $fs.Write($bytes, 0, $bytes.Length)
        $fs.Flush()
    } catch {
        try { $fs.Close() } catch {}
        $respStreams.Remove($Reply)
        try {
            $fs = New-Object System.IO.FileStream($rp, [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write, [System.IO.FileShare]::ReadWrite)
            $respStreams[$Reply] = $fs
            $fs.Write($bytes, 0, $bytes.Length)
            $fs.Flush()
        } catch {}
    }
}

function Start-ExecJob {
    param([hashtable]$Req)
    try { $workerRunspace.SessionStateProxy.SetVariable('__airdp_cmd', [string]$Req.cmd) } catch {}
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
        $msg = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes([string]$_.Exception.Message))
        $resp = @{ id = [string]$Req.id; ok = $false; rc = 1; out = ''; err = $msg; cwd = '' }
        Write-Response -Reply ([string]$Req.reply) -Obj $resp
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
        $resp = @{ ok = $false; rc = 1; out = ''; err = $errB64; cwd = '' }
    }
    $meta = $script:execMeta
    $obj = @{
        id = [string]$meta.id
        ok = [bool]$resp.ok
        rc = [int]$resp.rc
        out = [string]$resp.out
        err = [string]$resp.err
        cwd = [string]$resp.cwd
    }
    Write-Response -Reply ([string]$meta.reply) -Obj $obj
    try { $script:execPs.Dispose() } catch {}
    $script:execPs = $null
    $script:execAsync = $null
    $script:execMeta = $null
    $script:execBusy = $false
    if ($script:execQueue.Count -gt 0) {
        $next = $script:execQueue.Dequeue()
        Start-ExecJob -Req $next
    }
}

Write-Heartbeat
$lastHb = [DateTime]::UtcNow
$reqPos = 0L
$reqBuf = ''
$nl = "`n"

while ($true) {
    Complete-ExecJob

    $now = [DateTime]::UtcNow
    if (($now - $lastHb).TotalSeconds -ge 1.0) {
        Write-Heartbeat
        $lastHb = $now
    }

    $len = -1L
    try {
        $fi = Get-Item -LiteralPath $reqFile -ErrorAction Stop
        $len = [int64]$fi.Length
    } catch { $len = -1L }

    if ($len -gt $reqPos) {
        $got = 0
        try {
            $fsr = New-Object System.IO.FileStream($reqFile, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
            try {
                [void]$fsr.Seek($reqPos, [System.IO.SeekOrigin]::Begin)
                $toRead = [int]($len - $reqPos)
                if ($toRead -gt 0) {
                    $buf = New-Object byte[] $toRead
                    $got = $fsr.Read($buf, 0, $toRead)
                    if ($got -gt 0) {
                        $reqPos += $got
                        $reqBuf += $utf8.GetString($buf, 0, $got)
                    }
                }
            } finally { $fsr.Close() }
        } catch {}

        if ($got -gt 0) {
            while ($true) {
                $idx = $reqBuf.IndexOf($nl)
                if ($idx -lt 0) { break }
                $line = $reqBuf.Substring(0, $idx)
                $reqBuf = $reqBuf.Substring($idx + 1)
                if ($line.Trim().Length -eq 0) { continue }

                $req = $null
                try { $req = $line | ConvertFrom-Json } catch { continue }
                $id = [string]$req.id
                $reply = [string]$req.reply
                $rtype = 'exec'
                if ($null -ne $req.type) { $rtype = [string]$req.type }

                if ($rtype -eq 'ping') {
                    $resp = @{ id = $id; ok = $true; rc = 0; out = ''; err = ''; cwd = '' }
                    Write-Response -Reply $reply -Obj $resp
                    Write-Heartbeat
                    $lastHb = [DateTime]::UtcNow
                    continue
                }
                if ($rtype -eq 'clip_get') {
                    $t = ''
                    try { $t = [string](Get-Clipboard -Raw -ErrorAction Stop) } catch { $t = '' }
                    if ($null -eq $t) { $t = '' }
                    $b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($t))
                    $resp = @{ id = $id; ok = $true; rc = 0; out = $b64; err = ''; cwd = '' }
                    Write-Response -Reply $reply -Obj $resp
                    Write-Heartbeat
                    $lastHb = [DateTime]::UtcNow
                    continue
                }
                if ($rtype -eq 'clip_set') {
                    $ok = $true
                    $errMsg = ''
                    try { Set-Clipboard -Value ([string]$req.text) -ErrorAction Stop } catch { $ok = $false; $errMsg = [string]$_.Exception.Message }
                    $errB64 = ''
                    if ($errMsg) { $errB64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($errMsg)) }
                    $resp = @{ id = $id; ok = $ok; rc = 0; out = ''; err = $errB64; cwd = '' }
                    Write-Response -Reply $reply -Obj $resp
                    Write-Heartbeat
                    $lastHb = [DateTime]::UtcNow
                    continue
                }

                if ($rtype -eq 'clip_files_get') {
                    $t = ''
                    try { $t = (@(Get-Clipboard -Format FileDropList -ErrorAction Stop) | ForEach-Object { $_.ToString() }) -join "`n" } catch { $t = '' }
                    if ($null -eq $t) { $t = '' }
                    $b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($t))
                    $resp = @{ id = $id; ok = $true; rc = 0; out = $b64; err = ''; cwd = '' }
                    Write-Response -Reply $reply -Obj $resp
                    Write-Heartbeat
                    $lastHb = [DateTime]::UtcNow
                    continue
                }
                if ($rtype -eq 'clip_files_set') {
                    $ok = $true
                    $errMsg = ''
                    try {
                        $paths = @(([string]$req.text) -split "`r?`n" | Where-Object { $_ -and $_.Trim() -ne '' })
                        if ($paths.Count -gt 0) { Set-Clipboard -Path $paths -ErrorAction Stop }
                    } catch { $ok = $false; $errMsg = [string]$_.Exception.Message }
                    $errB64 = ''
                    if ($errMsg) { $errB64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($errMsg)) }
                    $resp = @{ id = $id; ok = $ok; rc = 0; out = ''; err = $errB64; cwd = '' }
                    Write-Response -Reply $reply -Obj $resp
                    Write-Heartbeat
                    $lastHb = [DateTime]::UtcNow
                    continue
                }

                $jobReq = @{ id = $id; reply = $reply; cmd = [string]$req.cmd }
                if (-not $script:execBusy) {
                    Start-ExecJob -Req $jobReq
                } else {
                    $script:execQueue.Enqueue($jobReq)
                }
            }
            continue
        }
    }

    Start-Sleep -Milliseconds $PollMs
}
