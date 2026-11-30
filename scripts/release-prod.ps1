<#
.SYNOPSIS
  Build ban Production (khong local-dev) va chuan bi / day ban cap nhat cho VietSage Tram le tan.
.DESCRIPTION
  Script nay CHI chay cho ban Production:
    - Tu choi chay neu VIETSAGE_LOCAL_DEV=1.
    - Build `cargo build --release --locked` KHONG bat feature `local-dev`.
    - Cap nhat thu muc `dist\` (giu nguyen `camera_settings.json` va `go2rtc.yaml` hien co).
    - Tao thu muc `dist\release\v<Version>\` gom `latest.json` (SHA-256 + size) va cac tep phan phoi.
    - Khi truyen `-Publish`, commit version bump, tao tag `v<Version>` va push len `origin`
      de GitHub Actions hoac `gh release` phat hanh ban cap nhat.
.EXAMPLE
  .\scripts\release-prod.ps1 -Bump patch -Notes "Sua loi quet CCCD"
  .\scripts\release-prod.ps1 -Version 1.0.1 -Notes "Them tu dong cap nhat" -Publish
  .\scripts\release-prod.ps1 -Version 1.0.1 -Publish -UploadViaGh
#>
[CmdletBinding()]
param(
    [string]$Version = "",
    [ValidateSet("patch", "minor", "major", "current")]
    [string]$Bump = "patch",
    [string]$Notes = "",
    [switch]$Mandatory,
    [switch]$SkipTests,
    [switch]$Publish,
    [switch]$UploadViaGh,
    [string]$AssetBaseUrl = "https://github.com/dangminhdev0403/app-local-VietSage/releases/download"
)

$ErrorActionPreference = "Stop"

if ($env:VIETSAGE_LOCAL_DEV -eq "1") {
    throw "Tu choi build/day cap nhat khi VIETSAGE_LOCAL_DEV=1. Hay dung phien terminal sach cho Production."
}

$cargoBin = Join-Path $env:USERPROFILE ".cargo\bin"
if (-not (Get-Command cargo -ErrorAction SilentlyContinue) -and (Test-Path $cargoBin)) {
    $env:PATH = "$cargoBin;$env:PATH"
}

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
Push-Location $RepoRoot

try {
    $cargoTomlPath = Join-Path $RepoRoot "Cargo.toml"
    $cargoTomlRaw = Get-Content -Path $cargoTomlPath -Raw -Encoding UTF8

    if ($cargoTomlRaw -notmatch '(?m)^version\s*=\s*"([^"]+)"') {
        throw "Khong doc duoc version trong Cargo.toml."
    }
    $currentVersion = $Matches[1]

    if ($Version) {
        $targetVersion = $Version.Trim().TrimStart("v", "V")
    } elseif ($Bump -eq "current") {
        $targetVersion = $currentVersion
    } else {
        if ($currentVersion -notmatch '^(\d+)\.(\d+)\.(\d+)(?:[-+].*)?$') {
            throw "Phien ban hien tai ($currentVersion) khong dung dinh dang SemVer MAJOR.MINOR.PATCH."
        }
        $maj = [int]$Matches[1]
        $min = [int]$Matches[2]
        $pat = [int]$Matches[3]
        switch ($Bump) {
            "major" { $maj += 1; $min = 0; $pat = 0 }
            "minor" { $min += 1; $pat = 0 }
            "patch" { $pat += 1 }
        }
        $targetVersion = "$maj.$min.$pat"
    }

    if ($targetVersion -notmatch '^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$') {
        throw "Phien ban muc tieu khong hop le: $targetVersion"
    }

    if ($Publish) {
        $dirty = & git status --porcelain
        if ($LASTEXITCODE -ne 0) {
            throw "Khong kiem tra duoc trang thai git."
        }
        if ($dirty) {
            throw "Working tree dang co thay doi chua commit. Hay commit code truoc khi chay -Publish."
        }
        $existingTag = & git tag -l "v$targetVersion"
        if ($existingTag) {
            throw "Tag v$targetVersion da ton tai."
        }
    }

    if ($targetVersion -ne $currentVersion) {
        Write-Host "==> Cap nhat Cargo.toml version: $currentVersion -> $targetVersion" -ForegroundColor Cyan
        $updatedToml = [regex]::Replace(
            $cargoTomlRaw,
            '(?m)^(version\s*=\s*)"[^"]+"',
            "`$1`"$targetVersion`"",
            1
        )
        [System.IO.File]::WriteAllText($cargoTomlPath, $updatedToml, (New-Object System.Text.UTF8Encoding($false)))
    } else {
        Write-Host "==> Giu nguyen phien ban: v$targetVersion" -ForegroundColor Cyan
    }

    if (-not $SkipTests) {
        Write-Host "==> Chay kiem thu truoc khi phat hanh (cargo test)..." -ForegroundColor Cyan
        & cargo test
        if ($LASTEXITCODE -ne 0) {
            throw "cargo test that bai (exit $LASTEXITCODE). Huy phat hanh."
        }
    }

    Write-Host "==> Build Production Release (khong local-dev)..." -ForegroundColor Cyan
    & cargo build --release
    if ($LASTEXITCODE -ne 0) {
        throw "cargo build --release that bai (exit $LASTEXITCODE)."
    }

    $releaseExe = Join-Path $RepoRoot "target\release\vietsage-station.exe"
    if (-not (Test-Path $releaseExe)) {
        throw "Khong tim thay $releaseExe sau khi build."
    }

    # Dong bo thu muc dist/ (khong bao gio ghi de camera_settings.json va go2rtc.yaml da co)
    $distDir = Join-Path $RepoRoot "dist"
    New-Item -ItemType Directory -Force -Path $distDir | Out-Null
    Copy-Item -Path $releaseExe -Destination (Join-Path $distDir "vietsage-station.exe") -Force

    foreach ($sub in @("models", "assets", "go2rtc")) {
        New-Item -ItemType Directory -Force -Path (Join-Path $distDir $sub) | Out-Null
    }
    Copy-Item -Path (Join-Path $RepoRoot "models\yolo26n.onnx") -Destination (Join-Path $distDir "models\yolo26n.onnx") -Force
    foreach ($asset in @("bus-simulated.mp4", "bus.jpg", "vietsage-logo.png")) {
        $srcAsset = Join-Path $RepoRoot "assets\$asset"
        if (Test-Path $srcAsset) {
            Copy-Item -Path $srcAsset -Destination (Join-Path $distDir "assets\$asset") -Force
        }
    }
    $localGo2rtcExe = Join-Path $RepoRoot "go2rtc\go2rtc.exe"
    if (Test-Path $localGo2rtcExe) {
        Copy-Item -Path $localGo2rtcExe -Destination (Join-Path $distDir "go2rtc\go2rtc.exe") -Force
    }

    # Chuan bi goi phat hanh trong dist/release/v<Version>/
    $tagName = "v$targetVersion"
    $stageDir = Join-Path $RepoRoot "dist\release\$tagName"
    if (Test-Path $stageDir) {
        Remove-Item -Path $stageDir -Recurse -Force
    }
    New-Item -ItemType Directory -Force -Path $stageDir | Out-Null

    $distSpecs = @(
        @{ RelPath = "vietsage-station.exe"; Src = $releaseExe; AssetName = "vietsage-station.exe"; Required = $true },
        @{ RelPath = "models/yolo26n.onnx"; Src = (Join-Path $RepoRoot "models\yolo26n.onnx"); AssetName = "yolo26n.onnx"; Required = $true },
        @{ RelPath = "assets/bus-simulated.mp4"; Src = (Join-Path $RepoRoot "assets\bus-simulated.mp4"); AssetName = "bus-simulated.mp4"; Required = $true },
        @{ RelPath = "assets/bus.jpg"; Src = (Join-Path $RepoRoot "assets\bus.jpg"); AssetName = "bus.jpg"; Required = $true },
        @{ RelPath = "assets/vietsage-logo.png"; Src = (Join-Path $RepoRoot "assets\vietsage-logo.png"); AssetName = "vietsage-logo.png"; Required = $true },
        @{ RelPath = "go2rtc/go2rtc.exe"; Src = $localGo2rtcExe; AssetName = "go2rtc.exe"; Required = $false }
    )

    $baseClean = $AssetBaseUrl.TrimEnd("/")
    $manifestFiles = New-Object System.Collections.Generic.List[object]
    $uploadAssets = New-Object System.Collections.Generic.List[string]

    foreach ($spec in $distSpecs) {
        if (-not (Test-Path $spec.Src)) {
            if ($spec.Required) {
                throw "Thieu tep bat buoc cho ban phat hanh: $($spec.Src)"
            }
            continue
        }
        $dstFile = Join-Path $stageDir $spec.AssetName
        Copy-Item -Path $spec.Src -Destination $dstFile -Force
        $hash = (Get-FileHash -Path $dstFile -Algorithm SHA256).Hash.ToLowerInvariant()
        $size = (Get-Item $dstFile).Length
        $manifestFiles.Add([ordered]@{
            path   = $spec.RelPath
            url    = "$baseClean/$tagName/$($spec.AssetName)"
            sha256 = $hash
            size   = $size
        })
        $uploadAssets.Add($dstFile)
    }

    $manifestObj = [ordered]@{
        version             = $targetVersion
        publishedAt         = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        notes               = $(if ($Notes) { $Notes } else { $null })
        mandatory           = [bool]$Mandatory
        minSupportedVersion = "1.0.0"
        files               = $manifestFiles
    }
    $manifestJson = $manifestObj | ConvertTo-Json -Depth 5
    $manifestPath = Join-Path $stageDir "latest.json"
    [System.IO.File]::WriteAllText($manifestPath, $manifestJson, (New-Object System.Text.UTF8Encoding($false)))
    $uploadAssets.Add($manifestPath)

    Write-Host "==> Da dong goi xong tai: $stageDir" -ForegroundColor Green

    if ($Publish) {
        $hasChanges = & git status --porcelain Cargo.toml Cargo.lock
        if ($hasChanges) {
            & git add Cargo.toml Cargo.lock
            & git commit -m "chore(release): bump version to $tagName"
            if ($LASTEXITCODE -ne 0) {
                throw "git commit that bai."
            }
        }
        $tagMsg = if ($Notes) { $Notes } else { "Release $tagName" }
        & git tag -a $tagName -m $tagMsg
        if ($LASTEXITCODE -ne 0) {
            throw "git tag that bai."
        }
        & git push origin HEAD
        if ($LASTEXITCODE -ne 0) {
            throw "git push branch that bai."
        }
        & git push origin $tagName
        if ($LASTEXITCODE -ne 0) {
            throw "git push tag that bai."
        }
        Write-Host "==> Da day tag $tagName len origin." -ForegroundColor Green

        if ($UploadViaGh) {
            $ghNotes = if ($Notes) { $Notes } else { "Phiên bản sản xuất $tagName" }
            & gh release create $tagName @uploadAssets --title "VietSage Trạm lễ tân $tagName" --notes $ghNotes
            if ($LASTEXITCODE -ne 0) {
                throw "gh release create that bai (kiem tra 'gh auth status')."
            }
            Write-Host "==> Da tao GitHub Release $tagName va upload goi cap nhat." -ForegroundColor Green
        } else {
            Write-Host "==> GitHub Actions se tu dong build & phat hanh GitHub Release cho tag $tagName." -ForegroundColor Yellow
        }
    }
} finally {
    Pop-Location
}
