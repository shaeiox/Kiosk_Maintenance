#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Installs and hardens Windows Maintenance Mode on a Windows 10 Enterprise kiosk.

.DESCRIPTION
    1. Copies packaged binaries to C:\Program Files\KioskMaintenance and locks ACLs.
    2. Initialises C:\ProgramData\KioskMaintenance (SYSTEM + Administrators only) and
       authorises -KioskAccount to open the named pipe.
    3. Registers the KioskMaintenance Windows Event Log source.
    4. Installs the KioskMaintenance Windows Service (LocalSystem, Automatic start,
       automatic restart on crash).
    5. Registers a least-privilege Scheduled Task (AtLogOn) for -KioskAccount so
       KioskMaintenanceLauncher.exe starts reliably even when Explorer.exe is
       replaced by a custom Winlogon shell.
    6. Optionally creates the initial dedicated maintenance administrator account.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$KioskAccount,

    [string]$InstallDir = "$env:ProgramFiles\KioskMaintenance",
    [string]$DataDir = "$env:ProgramData\KioskMaintenance",
    [string]$SourceDir = $PSScriptRoot,
    [string]$BootstrapAdmin = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ServiceName = "KioskMaintenance"
$TaskName = "KioskMaintenanceLauncher"
$EventSource = "KioskMaintenance"

foreach ($required in @(
    "KioskMaintenanceService.exe",
    "KioskMaintenanceLauncher.exe",
    "KioskMaintenanceUI.exe",
    "KioskMaintenanceAdmin.exe"
)) {
    if (-not (Test-Path (Join-Path $SourceDir $required))) {
        throw "Required binary '$required' not found in '$SourceDir'. Run packaging\build.ps1 first."
    }
}

Write-Host "==> Stopping existing service and session processes (if present)..." -ForegroundColor Cyan
$existingSvc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($null -ne $existingSvc -and $existingSvc.Status -ne "Stopped") {
    Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
}
foreach ($procName in @("KioskMaintenanceUI", "KioskMaintenanceLauncher")) {
    Get-Process -Name $procName -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
}

Write-Host "==> Installing binaries to $InstallDir..." -ForegroundColor Cyan
New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
Copy-Item -Path (Join-Path $SourceDir "*") -Destination $InstallDir -Recurse -Force

# Lock down binary directory: SYSTEM + Administrators full control, Users read & execute only.
& icacls.exe $InstallDir /inheritance:r `
    /grant:r "*S-1-5-18:(OI)(CI)F" `
    /grant:r "*S-1-5-32-544:(OI)(CI)F" `
    /grant:r "*S-1-5-32-545:(OI)(CI)RX" | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "Failed to apply ACLs to $InstallDir"
}

$AdminExe = Join-Path $InstallDir "KioskMaintenanceAdmin.exe"
$ServiceExe = Join-Path $InstallDir "KioskMaintenanceService.exe"
$LauncherExe = Join-Path $InstallDir "KioskMaintenanceLauncher.exe"
$ConfigFile = Join-Path $DataDir "config.json"

Write-Host "==> Hardening $DataDir and authorising '$KioskAccount'..." -ForegroundColor Cyan
if (-not (Test-Path $ConfigFile)) {
    & $AdminExe --data-dir $DataDir --config $ConfigFile config init --allow-account $KioskAccount
}
else {
    & $AdminExe --data-dir $DataDir --config $ConfigFile config allow-account $KioskAccount
}
if ($LASTEXITCODE -ne 0) {
    throw "Configuration initialisation failed."
}

Write-Host "==> Registering Windows Event Log source '$EventSource'..." -ForegroundColor Cyan
if (-not [System.Diagnostics.EventLog]::SourceExists($EventSource)) {
    [System.Diagnostics.EventLog]::CreateEventSource($EventSource, "Application")
}

Write-Host "==> Installing Windows Service '$ServiceName'..." -ForegroundColor Cyan
if ($null -ne (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue)) {
    & $ServiceExe --startup auto update
}
else {
    & $ServiceExe --startup auto install
}
if ($LASTEXITCODE -ne 0) {
    throw "Service installation failed."
}

# Configure automatic recovery if the service terminates unexpectedly.
& sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/15000/restart/60000 | Out-Null
& sc.exe failureflag $ServiceName 1 | Out-Null

Write-Host "==> Registering logon Scheduled Task '$TaskName' for '$KioskAccount'..." -ForegroundColor Cyan
# Works independently of Explorer.exe (compatible with custom Winlogon shells)
# and runs strictly with Limited (non-elevated) privileges in the kiosk session.
$Action = New-ScheduledTaskAction -Execute $LauncherExe -WorkingDirectory $InstallDir
$Trigger = New-ScheduledTaskTrigger -AtLogOn -User $KioskAccount
$Principal = New-ScheduledTaskPrincipal -UserId $KioskAccount -LogonType Interactive -RunLevel Limited
$Settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -MultipleInstances IgnoreNew `
    -RestartCount 3 `
    -RestartInterval (New-TimeSpan -Minutes 1)

Register-ScheduledTask `
    -TaskName $TaskName `
    -Action $Action `
    -Trigger $Trigger `
    -Principal $Principal `
    -Settings $Settings `
    -Description "Starts the non-privileged Windows Maintenance Mode hotkey listener (Ctrl+Alt+M) at kiosk logon." `
    -Force | Out-Null

if ($BootstrapAdmin -ne "") {
    Write-Host "==> Creating dedicated maintenance administrator '$BootstrapAdmin'..." -ForegroundColor Cyan
    & $AdminExe --data-dir $DataDir --config $ConfigFile user add $BootstrapAdmin --role admin
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to create maintenance administrator '$BootstrapAdmin'."
    }
}

Write-Host "==> Starting service '$ServiceName'..." -ForegroundColor Cyan
Start-Service -Name $ServiceName

Write-Host "==> Running installation health check..." -ForegroundColor Cyan
& $AdminExe --data-dir $DataDir --config $ConfigFile doctor
Write-Host "==> Installation complete." -ForegroundColor Green
