#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Out-of-band break-glass recovery tool for Windows Maintenance Mode.

.DESCRIPTION
    Operates completely independently of the custom kiosk shell and the
    Maintenance UI (usable over WinRM, OpenSSH, fleet management agents, or a
    local Administrator Ctrl+Alt+Del -> Task Manager console). Ensures that any
    failure or lockout in Maintenance Mode never jeopardises primary access to
    the kiosk device.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("Status", "RestartService", "ResetLockout", "ResetAdminPassword", "DisableMaintenance")]
    [string]$Action,

    [string]$Username = "admin",
    [string]$InstallDir = "$env:ProgramFiles\KioskMaintenance",
    [string]$DataDir = "$env:ProgramData\KioskMaintenance"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ServiceName = "KioskMaintenance"
$TaskName = "KioskMaintenanceLauncher"
$AdminExe = Join-Path $InstallDir "KioskMaintenanceAdmin.exe"
$ConfigFile = Join-Path $DataDir "config.json"

switch ($Action) {
    "Status" {
        Get-Service -Name $ServiceName -ErrorAction SilentlyContinue | Format-Table -AutoSize
        Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue | Format-Table TaskName, State -AutoSize
        if (Test-Path $AdminExe) {
            & $AdminExe --data-dir $DataDir --config $ConfigFile doctor
        }
    }
    "RestartService" {
        Restart-Service -Name $ServiceName -Force
        Write-Host "Service '$ServiceName' restarted." -ForegroundColor Green
    }
    "ResetLockout" {
        # In-memory lockouts are cleared cleanly by restarting the service while preserving audit logs.
        Restart-Service -Name $ServiceName -Force
        Write-Host "Service '$ServiceName' restarted; temporary brute-force lockouts cleared." -ForegroundColor Green
    }
    "ResetAdminPassword" {
        if (-not (Test-Path $AdminExe)) {
            throw "Admin CLI not found at $AdminExe"
        }
        & $AdminExe --data-dir $DataDir --config $ConfigFile user enable $Username
        & $AdminExe --data-dir $DataDir --config $ConfigFile user password $Username
        Write-Host "Credentials updated for '$Username'." -ForegroundColor Green
    }
    "DisableMaintenance" {
        Disable-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue | Out-Null
        Get-Process -Name "KioskMaintenanceUI", "KioskMaintenanceLauncher" -ErrorAction SilentlyContinue |
            Stop-Process -Force -ErrorAction SilentlyContinue
        Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
        Set-Service -Name $ServiceName -StartupType Disabled -ErrorAction SilentlyContinue
        Write-Host "Maintenance Mode disabled without touching the kiosk Winlogon shell." -ForegroundColor Yellow
    }
}
