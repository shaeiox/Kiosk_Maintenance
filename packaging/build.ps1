<#
.SYNOPSIS
    Builds the self-contained Windows Maintenance Mode release bundle.

.DESCRIPTION
    Runs automated tests, invokes PyInstaller with packaging/kiosk_maintenance.spec
    and copies deployment scripts and configuration templates into
    dist/KioskMaintenance so the folder can be deployed offline onto air-gapped
    Windows 10 Enterprise kiosks.
#>
[CmdletBinding()]
param(
    [string]$PythonExe = "python",
    [switch]$SkipTests
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot
try {
    if (-not $SkipTests) {
        Write-Host "==> Running test suite..." -ForegroundColor Cyan
        & $PythonExe -m pytest -q
        if ($LASTEXITCODE -ne 0) {
            throw "pytest failed with exit code $LASTEXITCODE"
        }
    }

    Write-Host "==> Building executables with PyInstaller..." -ForegroundColor Cyan
    & $PythonExe -m PyInstaller --noconfirm --clean "packaging\kiosk_maintenance.spec"
    if ($LASTEXITCODE -ne 0) {
        throw "PyInstaller failed with exit code $LASTEXITCODE"
    }

    $BundleDir = Join-Path $RepoRoot "dist\KioskMaintenance"
    foreach ($file in @(
        "packaging\install.ps1",
        "packaging\uninstall.ps1",
        "packaging\recovery.ps1",
        "packaging\setshortcut.ps1",
        "packaging\applyAPP.ps1",
        "packaging\config.example.json",
        "packaging\commands.example.json",
        "README.md"
    )) {
        Copy-Item -Path (Join-Path $RepoRoot $file) -Destination $BundleDir -Force
    }

    Write-Host "==> Bundle ready at $BundleDir" -ForegroundColor Green
}
finally {
    Pop-Location
}
