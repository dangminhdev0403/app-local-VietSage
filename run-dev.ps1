<#
.SYNOPSIS
  Chạy hoặc build VietSage Trạm lễ tân ở chế độ Local Dev (mặc định Portless + auto rebuild & restart khi sửa code).
.EXAMPLE
  .\run-dev.ps1
  .\run-dev.ps1 -Once
  .\run-dev.ps1 -BaseUrl http://localhost:3000
  .\run-dev.ps1 -Release -BuildOnly
#>
[CmdletBinding()]
param(
    [string]$BaseUrl = "https://vietsage.localhost",
    [int]$Port = 18765,
    [string]$RuntimeDir = "",
    [string]$CaFile = "",
    [switch]$Release,
    [switch]$BuildOnly,
    [switch]$Once
)

$ErrorActionPreference = "Stop"

if (-not $RuntimeDir) {
    $RuntimeDir = Join-Path $PSScriptRoot ".runtime-dev"
}
New-Item -ItemType Directory -Force -Path $RuntimeDir | Out-Null

if (-not $CaFile) {
    $defaultPortlessCa = Join-Path $env:USERPROFILE ".portless\ca.pem"
    if (Test-Path $defaultPortlessCa) {
        $CaFile = $defaultPortlessCa
    }
}

$env:VIETSAGE_LOCAL_DEV = "1"
$env:VIETSAGE_SCANNER_LOCAL_TEST = "1"
$env:VIETSAGE_BASE_URL = $BaseUrl
$env:VIETSAGE_LISTEN_PORT = "$Port"
$env:VIETSAGE_RUNTIME_DIR = $RuntimeDir
if ($CaFile) {
    $env:VIETSAGE_CA_FILE = $CaFile
} else {
    Remove-Item Env:\VIETSAGE_CA_FILE -ErrorAction SilentlyContinue
}

$profileDir = if ($Release) { "release" } else { "debug" }
$builtExe = Join-Path $PSScriptRoot "target\$profileDir\vietsage-station.exe"
$liveExe = Join-Path $PSScriptRoot "target\$profileDir\vietsage-station-live.exe"

function Get-SourceFingerprint {
    $items = New-Object System.Collections.Generic.List[string]
    $srcDir = Join-Path $PSScriptRoot "src"
    if (Test-Path $srcDir) {
        Get-ChildItem -Path $srcDir -Recurse -File -Filter "*.rs" |
            Sort-Object FullName |
            ForEach-Object {
                $items.Add("$($_.FullName)|$($_.LastWriteTimeUtc.Ticks)|$($_.Length)")
            }
    }
    foreach ($name in @("Cargo.toml", "Cargo.lock")) {
        $p = Join-Path $PSScriptRoot $name
        if (Test-Path $p) {
            $f = Get-Item $p
            $items.Add("$($f.FullName)|$($f.LastWriteTimeUtc.Ticks)|$($f.Length)")
        }
    }
    return ($items -join "`n")
}

function Invoke-DevBuild {
    $cargoArgs = @("build")
    if ($Release) {
        $cargoArgs += "--release"
    }
    $cargoArgs += @("--features", "local-dev")

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    & cargo @cargoArgs
    $code = $LASTEXITCODE
    $sw.Stop()

    if ($code -eq 0) {
        Write-Host ("[{0}] Build thanh cong ({1:N1}s)" -f (Get-Date -Format "HH:mm:ss"), $sw.Elapsed.TotalSeconds) -ForegroundColor Green
        return $true
    }
    Write-Host ("[{0}] Build loi (exit {1}) - sua file va luu de tu build lai." -f (Get-Date -Format "HH:mm:ss"), $code) -ForegroundColor Red
    return $false
}

function Stop-DevProcess {
    param([System.Diagnostics.Process]$Process)
    if ($null -eq $Process) {
        return
    }
    try {
        if (-not $Process.HasExited) {
            & taskkill /PID $Process.Id /T /F 2>$null | Out-Null
            $deadline = (Get-Date).AddSeconds(3)
            while (-not $Process.HasExited -and (Get-Date) -lt $deadline) {
                Start-Sleep -Milliseconds 50
            }
        }
    } catch {
        # Process already exited
    }
}

function Wait-PortFree {
    param([int]$ListenPort)
    $deadline = (Get-Date).AddSeconds(3)
    while ((Get-Date) -lt $deadline) {
        $inUse = $false
        try {
            $client = New-Object System.Net.Sockets.TcpClient
            $async = $client.BeginConnect("127.0.0.1", $ListenPort, $null, $null)
            if ($async.AsyncWaitHandle.WaitOne(100)) {
                $client.EndConnect($async)
                $inUse = $true
            }
            $client.Close()
        } catch {
            $inUse = $false
        }
        if (-not $inUse) {
            return
        }
        Start-Sleep -Milliseconds 80
    }
}

function Start-DevProcess {
    param([System.Diagnostics.Process]$CurrentProcess)

    Stop-DevProcess -Process $CurrentProcess
    Wait-PortFree -ListenPort $Port

    # Shadow copy tranh khoa file target\...\vietsage-station.exe khi cargo build lai luc app dang chay
    $copied = $false
    for ($i = 0; $i -lt 10; $i++) {
        try {
            Copy-Item -Path $builtExe -Destination $liveExe -Force
            $copied = $true
            break
        } catch {
            Start-Sleep -Milliseconds 120
        }
    }
    if (-not $copied) {
        throw "Khong the cap nhat $liveExe (file dang bi khoa)."
    }

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $liveExe
    $psi.WorkingDirectory = $PSScriptRoot
    $psi.UseShellExecute = $false
    $proc = [System.Diagnostics.Process]::Start($psi)
    Write-Host ("[{0}] Da khoi chay VietSage Local Dev (PID {1})" -f (Get-Date -Format "HH:mm:ss"), $proc.Id) -ForegroundColor Cyan
    return $proc
}

Write-Host "=== VietSage Station · LOCAL DEV ===" -ForegroundColor Green
Write-Host "  Base URL    : $env:VIETSAGE_BASE_URL"
Write-Host "  Listen Port : $env:VIETSAGE_LISTEN_PORT"
Write-Host "  Runtime Dir : $env:VIETSAGE_RUNTIME_DIR"
if ($env:VIETSAGE_CA_FILE) {
    Write-Host "  CA File     : $env:VIETSAGE_CA_FILE"
}

Push-Location $PSScriptRoot
$runningProc = $null
try {
    if ($BuildOnly) {
        if (-not (Invoke-DevBuild)) {
            exit 1
        }
        exit 0
    }

    if ($Once) {
        if (-not (Invoke-DevBuild)) {
            exit 1
        }
        $runningProc = Start-DevProcess -CurrentProcess $null
        $runningProc.WaitForExit()
        exit $runningProc.ExitCode
    }

    # Auto-watch mode (mac dinh)
    Write-Host "  Auto-reload : BAT (theo doi src\*.rs, Cargo.toml - nhan R de reload tay, Ctrl+C de dung)" -ForegroundColor Yellow

    $lastFingerprint = Get-SourceFingerprint
    if (Invoke-DevBuild) {
        $runningProc = Start-DevProcess -CurrentProcess $null
    }

    while ($true) {
        Start-Sleep -Milliseconds 350

        $manualReload = $false
        try {
            if ([Console]::KeyAvailable) {
                $key = [Console]::ReadKey($true)
                if ($key.Key -eq [ConsoleKey]::R) {
                    $manualReload = $true
                }
            }
        } catch {
            # Non-interactive host
        }

        $currentFingerprint = Get-SourceFingerprint
        if ($manualReload -or ($currentFingerprint -ne $lastFingerprint)) {
            if (-not $manualReload) {
                # Debounce nhe de gom nhieu file luu cung luc (format/save-all)
                Start-Sleep -Milliseconds 300
                $currentFingerprint = Get-SourceFingerprint
                $lastFingerprint = $currentFingerprint
                Write-Host ("`n[{0}] Phat hien thay doi ma nguon -> dang build lai..." -f (Get-Date -Format "HH:mm:ss")) -ForegroundColor Yellow
            } else {
                Write-Host ("`n[{0}] Reload thu cong -> dang build lai..." -f (Get-Date -Format "HH:mm:ss")) -ForegroundColor Yellow
            }

            if (Invoke-DevBuild) {
                $runningProc = Start-DevProcess -CurrentProcess $runningProc
            }
        }
    }
} finally {
    Stop-DevProcess -Process $runningProc
    Pop-Location
}
