param([switch]$Plain)

$ErrorActionPreference = 'SilentlyContinue'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$stageRaw = ''
try {
    $sf = Join-Path $root 'stage.txt'
    if (Test-Path -LiteralPath $sf) {
        $stageRaw = ((Get-Content -LiteralPath $sf -ErrorAction SilentlyContinue | Select-Object -First 1) + '').Trim()
    }
} catch {}
if (-not $stageRaw) { $stageRaw = '%TEMP%\airdp' }
$stage = [Environment]::ExpandEnvironmentVariables($stageRaw)
$stageModules = Join-Path $stage 'modules'
New-Item -ItemType Directory -Force -Path $stage, $stageModules | Out-Null
try {
    Get-Process -Name 'airdp-native' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Get-Process -Name 'airdp-agentd' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 250
    Remove-Item -LiteralPath (Join-Path $env:TEMP 'airdp-agentd.lock') -Force -ErrorAction SilentlyContinue
} catch {}

function Copy-IfNeeded {
    param([string]$Src, [string]$Dst)
    try {
        if (-not (Test-Path -LiteralPath $Src)) { return }
        $need = $true
        if (Test-Path -LiteralPath $Dst) {
            try {
                $a = Get-Item -LiteralPath $Src
                $b = Get-Item -LiteralPath $Dst
                if ($a.Length -eq $b.Length -and $a.LastWriteTimeUtc -le $b.LastWriteTimeUtc) { $need = $false }
            } catch {}
        }
        if ($need) { Copy-Item -LiteralPath $Src -Destination $Dst -Force }
    } catch {}
}

$stageWorker = Join-Path $stage 'airdp-psworker.ps1'
$shareTools = Join-Path $root 'tools'
Copy-IfNeeded (Join-Path $root 'airdp-psworker.ps1') $stageWorker
Copy-IfNeeded (Join-Path $root 'InvisiShellProfiler.dll') (Join-Path $stage 'InvisiShellProfiler.dll')
try { Get-ChildItem -LiteralPath $stageModules -Filter '*.ps1' -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue } catch {}
foreach ($m in @('PowerView.ps1.gz', 'PowerUp.ps1.gz')) {
    Copy-IfNeeded (Join-Path (Join-Path $root 'modules') $m) (Join-Path $stageModules $m)
}

function Get-Sha256Hex {
    param([string]$Path)
    try { return (Get-FileHash -Algorithm SHA256 -LiteralPath $Path -ErrorAction Stop).Hash.ToUpper() } catch { return '' }
}

function Ensure-ToolExe {
    param([string]$BaseName)
    $target = Join-Path $stage $BaseName
    $targetGz = Join-Path $stage ($BaseName + '.gz')
    $targetSha = Join-Path $stage ($BaseName + '.sha256')
    $shareBase = Join-Path $shareTools $BaseName
    Copy-IfNeeded ($shareBase + '.gz') $targetGz
    Copy-IfNeeded ($shareBase + '.sha256') $targetSha
    $expected = ''
    try {
        if (Test-Path -LiteralPath $targetSha) {
            $expected = ((Get-Content -LiteralPath $targetSha -ErrorAction SilentlyContinue | Select-Object -First 1) + '').Trim().ToUpper()
        }
    } catch {}
    if (Test-Path -LiteralPath $target) {
        $actual = Get-Sha256Hex $target
        if ($actual -and (-not $expected -or $actual -eq $expected)) { return $target }
    }
    if (Test-Path -LiteralPath $targetGz) {
        try {
            $in = [System.IO.File]::OpenRead($targetGz)
            $out = [System.IO.File]::Create($target)
            $gz = New-Object System.IO.Compression.GZipStream($in, [System.IO.Compression.CompressionMode]::Decompress)
            try { $gz.CopyTo($out) } finally { $out.Close(); $gz.Close(); $in.Close() }
            $actual = Get-Sha256Hex $target
            if ($actual -and (-not $expected -or $actual -eq $expected)) { return $target }
        } catch {}
    }
    if (Test-Path -LiteralPath $shareBase) {
        Copy-IfNeeded $shareBase $target
        $actual = Get-Sha256Hex $target
        if ($actual -and (-not $expected -or $actual -eq $expected)) { return $target }
    }
    return ''
}

$agentExe = Ensure-ToolExe 'airdp-agentd.exe'
if (-not $agentExe) { exit 1 }
$null = Ensure-ToolExe 'airdp-native.exe'
$configPath = Join-Path $root 'agent.json'
$argList = @()
if (Test-Path -LiteralPath $configPath) {
    $argList = @('-config', ('"' + $configPath + '"'))
}
$argString = ($argList -join ' ')
$stagedDll = Join-Path $stage 'InvisiShellProfiler.dll'
$localDll = 'C:\AD\Tools\InviShell\InShellProf.dll'
if (-not (Test-Path -LiteralPath $localDll)) { $localDll = $stagedDll }

if ((-not $Plain) -and (Test-Path -LiteralPath $localDll)) {
    try {
        $clsid = '{cf0d821e-299b-5307-a3d8-b283c03916db}'
        $rp = "HKCU:\Software\Classes\CLSID\$clsid\InprocServer32"
        New-Item -Path "HKCU:\Software\Classes\CLSID\$clsid" -Force | Out-Null
        New-Item -Path $rp -Force | Out-Null
        Set-Item -Path $rp -Value $localDll -Force
    } catch {}
    try {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $agentExe
        $psi.Arguments = $argString
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $psi.EnvironmentVariables['COR_ENABLE_PROFILING'] = '1'
        $psi.EnvironmentVariables['COR_PROFILER'] = '{cf0d821e-299b-5307-a3d8-b283c03916db}'
        $psi.EnvironmentVariables['COR_PROFILER_PATH'] = $localDll
        $psi.EnvironmentVariables['COR_PROFILER_PATH_64'] = $localDll
        [System.Diagnostics.Process]::Start($psi) | Out-Null
        exit 0
    } catch {}
}
try {
    Start-Process -FilePath $agentExe -ArgumentList $argList -WindowStyle Hidden
} catch {}
