#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Uninstalls Windows Maintenance Mode cleanly without affecting the custom kiosk shell.

.DESCRIPTION
    Removes the Scheduled Task, stops any running UI/Launcher processes, stops and
    removes the Windows Service and deletes C:\Program Files\KioskMaintenance.
    Audit logs and credentials under C:\ProgramData\KioskMaintenance are preserved
    by default for security auditability unless -PurgeData is specified.
#>
[CmdletBinding()]
param(
    [string]$InstallDir = "$env:ProgramFiles\KioskMaintenance",
    [string]$DataDir = "$env:ProgramData\KioskMaintenance",
    [switch]$PurgeData
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ServiceName = "KioskMaintenance"
$TaskName = "KioskMaintenanceLauncher"
$EventSource = "KioskMaintenance"

Write-Host "==> Removing Scheduled Task '$TaskName'..." -ForegroundColor Cyan
Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue

Write-Host "==> Stopping session processes..." -ForegroundColor Cyan
foreach ($procName in @("KioskMaintenanceUI", "KioskMaintenanceLauncher")) {
    Get-Process -Name $procName -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
}

Write-Host "==> Stopping and removing service '$ServiceName'..." -ForegroundColor Cyan
$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($null -ne $svc) {
    if ($svc.Status -ne "Stopped") {
        Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 2
    }
    $ServiceExe = Join-Path $InstallDir "KioskMaintenanceService.exe"
    if (Test-Path $ServiceExe) {
        & $ServiceExe remove
    }
    else {
        & sc.exe delete $ServiceName | Out-Null
    }
}

if (Test-Path $InstallDir) {
    Write-Host "==> Removing $InstallDir..." -ForegroundColor Cyan
    Remove-Item -Path $InstallDir -Recurse -Force
}

if ($PurgeData) {
    if ([System.Diagnostics.EventLog]::SourceExists($EventSource)) {
        [System.Diagnostics.EventLog]::DeleteEventSource($EventSource)
    }
    if (Test-Path $DataDir) {
        Write-Host "==> Purging data directory $DataDir..." -ForegroundColor Yellow
        Remove-Item -Path $DataDir -Recurse -Force
    }
}
else {
    Write-Host "==> Preserved audit logs and credentials in $DataDir (pass -PurgeData to delete)." -ForegroundColor Yellow
}

Write-Host "==> Uninstallation complete. Kiosk shell settings were not modified." -ForegroundColor Green
