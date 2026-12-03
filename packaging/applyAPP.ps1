#Requires -Version 5.1
<#
.SYNOPSIS
    Keeps vkiosk running while cooperating with the Maintenance UI.

.DESCRIPTION
    Replacement for C:\Avid\applyAPP.ps1; the Winlogon Shell command can stay
    unchanged. Run as the kiosk user, not as SYSTEM or an elevated watchdog.
    The installed Scheduled Task owns the maintenance launcher and hotkey.
    This script never starts the Maintenance UI, changes the shortcut, edits
    the registry, or stops the kiosk, launcher or service.

    While KioskMaintenanceUI exists in this Windows session, kiosk/helper
    restarts are paused. By default ONLY the matching fullscreen.exe helper
    in this session is stopped. After Exit or a UI crash, normal supervision
    resumes. Confirm on a test VM that stopping your external fullscreen.exe
    is safe; its source/behavior is not part of this project. Stopping it may
    not undo TopMost/window styles. Use -KeepFullscreenDuringMaintenance to
    leave an existing helper running (it must then cooperate on its own).

    Process detection is UI coordination, NOT authentication or a security
    boundary. It targets the packaged KioskMaintenanceUI.exe, not python.exe.
    Do not run this alongside the old watchdog. Replace the file, then sign
    out/in to start the new loop. New copies are single-instance per session.
#>
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string]$AppPath = 'C:\vkiosk.exe',

    [ValidateNotNullOrEmpty()]
    [string]$FullscreenExe = 'C:\Avid\fullscreen.exe',

    [ValidateRange(1, 60)]
    [int]$PollSeconds = 1,

    [ValidateRange(1, 300)]
    [int]$RestartDelaySeconds = 5,

    [switch]$KeepFullscreenDuringMaintenance
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function New-KioskWatchdogState {
    param(
        [string]$KioskPath,
        [string]$HelperPath,
        [int]$SessionId,
        [int]$RetrySeconds = 5,
        [bool]$PauseHelper = $true,
        [string]$LogPath
    )

    if (-not [IO.Path]::IsPathRooted($KioskPath) -or -not [IO.Path]::IsPathRooted($HelperPath)) {
        throw 'Kiosk and fullscreen executable paths must be absolute.'
    }
    $kioskPath = [IO.Path]::GetFullPath($KioskPath)
    $helperPath = [IO.Path]::GetFullPath($HelperPath)
    $appName = [IO.Path]::GetFileNameWithoutExtension($kioskPath)
    $helperName = [IO.Path]::GetFileNameWithoutExtension($helperPath)
    $protectedNames = @(
        $appName, 'KioskMaintenanceUI', 'KioskMaintenanceLauncher',
        'KioskMaintenanceService', 'powershell', 'pwsh', 'cmd', 'explorer'
    )
    if ($helperName -in $protectedNames) {
        throw 'The fullscreen helper must be separate from the kiosk, shell and Maintenance processes.'
    }
    return @{
        AppPath = $kioskPath
        AppName = $appName
        HelperPath = $helperPath
        HelperName = $helperName
        UiName = 'KioskMaintenanceUI'
        SessionId = $SessionId
        RetrySeconds = $RetrySeconds
        PauseHelper = $PauseHelper
        LogPath = $LogPath
        MaintenanceOpen = $null
        NextStart = @{ App = 0.0; Helper = 0.0 }
        NextStop = 0.0
        NextLog = @{}
    }
}

function Get-KioskSessionProcess {
    param([string]$Name, [int]$SessionId)

    foreach ($process in @(Get-Process -Name $Name -ErrorAction SilentlyContinue)) {
        try {
            if ($process.SessionId -eq $SessionId) { $process }
        }
        catch {
            # A process can disappear between enumeration and inspection.
            continue
        }
    }
}

function Write-KioskWatchdogLog {
    param($State, [string]$Message, [string]$Key = '', [double]$NowSeconds = 0)

    # Throttle repeated errors; keep one 1 MiB log plus one rotated backup.
    if ($Key) {
        if ($State.NextLog.ContainsKey($Key) -and $NowSeconds -lt $State.NextLog[$Key]) { return }
        $State.NextLog[$Key] = $NowSeconds + 30
    }
    try {
        [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($State.LogPath))
        if ([IO.File]::Exists($State.LogPath) -and (Get-Item -LiteralPath $State.LogPath).Length -ge 1048576) {
            Move-Item -LiteralPath $State.LogPath -Destination ($State.LogPath + '.1') -Force
        }
        $line = '{0:o} [session {1}] {2}{3}' -f [DateTime]::UtcNow, $State.SessionId, $Message, [Environment]::NewLine
        [IO.File]::AppendAllText($State.LogPath, $line, [Text.UTF8Encoding]::new($false))
    }
    catch {
        # A logging/permissions failure must not terminate the kiosk watchdog.
        Write-Warning "Watchdog: $Message (could not write watchdog.log)"
    }
}

function Start-KioskChildIfMissing {
    param($State, [ValidateSet('App', 'Helper')][string]$Child, [double]$NowSeconds)

    $name = if ($Child -eq 'App') { $State.AppName } else { $State.HelperName }
    $path = if ($Child -eq 'App') { $State.AppPath } else { $State.HelperPath }
    if (@(Get-KioskSessionProcess -Name $name -SessionId $State.SessionId).Count -gt 0) { return $true }
    if ($NowSeconds -lt $State.NextStart[$Child]) { return $false }
    # Check again just before launch: the UI may have started during this cycle.
    if (@(Get-KioskSessionProcess -Name $State.UiName -SessionId $State.SessionId).Count -gt 0) { return $false }
    $State.NextStart[$Child] = $NowSeconds + $State.RetrySeconds
    try {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "Executable not found: $path"
        }
        $arguments = @{
            FilePath = $path
            WorkingDirectory = [IO.Path]::GetDirectoryName($path)
            ErrorAction = 'Stop'
        }
        if ($Child -eq 'Helper') {
            $arguments.ArgumentList = @($State.AppName)
            $arguments.WindowStyle = 'Hidden'
        }
        Start-Process @arguments | Out-Null
        Write-KioskWatchdogLog $State "Started $name."
        return $true
    }
    catch {
        Write-KioskWatchdogLog $State "Cannot start ${name}: $($_.Exception.Message)" `
            -Key "start_$Child" -NowSeconds $NowSeconds
        return $false
    }
}

function Invoke-KioskWatchdogCycle {
    param($State, [double]$NowSeconds)

    $maintenanceOpen = @(Get-KioskSessionProcess -Name $State.UiName -SessionId $State.SessionId).Count -gt 0
    if ($State.MaintenanceOpen -ne $maintenanceOpen) {
        $State.MaintenanceOpen = $maintenanceOpen
        $State.NextStop = 0.0
        $message = if ($maintenanceOpen) { 'Maintenance opened; pausing kiosk/helper restarts.' } `
            else { 'Maintenance closed; supervising the kiosk normally.' }
        Write-KioskWatchdogLog $State $message
    }
    if ($maintenanceOpen) {
        if ($State.PauseHelper -and $NowSeconds -ge $State.NextStop) {
            $State.NextStop = $NowSeconds + $State.RetrySeconds
            foreach ($helper in @(Get-KioskSessionProcess -Name $State.HelperName -SessionId $State.SessionId)) {
                try {
                    # Never use Stop-Process -Name: validate the exact helper
                    # executable and session before stopping this process only.
                    $path = $helper.Path
                    if ([string]::IsNullOrWhiteSpace($path) -or -not [string]::Equals(
                        [IO.Path]::GetFullPath($path), $State.HelperPath, [StringComparison]::OrdinalIgnoreCase
                    )) {
                        throw 'Helper path is unverified or does not match; leaving it running.'
                    }
                    # No interactive confirmation inside the hidden Winlogon
                    # shell. This does not elevate or grant additional rights.
                    Stop-Process -InputObject $helper -Force -Confirm:$false -ErrorAction Stop
                    Write-KioskWatchdogLog $State "Stopped fullscreen helper PID $($helper.Id) for Maintenance."
                }
                catch {
                    Write-KioskWatchdogLog $State "Cannot pause fullscreen: $($_.Exception.Message)" `
                        -Key 'stop_helper' -NowSeconds $NowSeconds
                }
            }
        }
        # Do not terminate vkiosk or relaunch it if it exits during Maintenance.
        return
    }
    if (Start-KioskChildIfMissing $State -Child App -NowSeconds $NowSeconds) {
        [void](Start-KioskChildIfMissing $State -Child Helper -NowSeconds $NowSeconds)
    }
}

function Start-KioskWatchdog {
    if ($env:OS -ne 'Windows_NT') { throw 'This watchdog must run in the Windows kiosk session.' }
    $sessionId = [Diagnostics.Process]::GetCurrentProcess().SessionId
    if ($sessionId -eq 0) { throw 'Run this script in the interactive kiosk session, not as a Windows service.' }
    $logRoot = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KioskMaintenance\logs'
    $state = New-KioskWatchdogState -KioskPath $AppPath -HelperPath $FullscreenExe `
        -SessionId $sessionId -RetrySeconds $RestartDelaySeconds `
        -PauseHelper (-not $KeepFullscreenDuringMaintenance) -LogPath (Join-Path $logRoot 'watchdog.log')
    $mutex = [Threading.Mutex]::new($false, 'Local\KioskMaintenance.ApplyApp')
    $owned = $false
    try {
        try { $owned = $mutex.WaitOne(0) }
        catch [Threading.AbandonedMutexException] { $owned = $true }
        if (-not $owned) {
            Write-Warning 'A new-style kiosk watchdog is already running in this session. Exiting this copy.'
            return
        }
        $clock = [Diagnostics.Stopwatch]::StartNew()
        Write-KioskWatchdogLog $state 'Watchdog started. Hotkey/launcher are managed by the installed Scheduled Task.'
        while ($true) {
            try { Invoke-KioskWatchdogCycle $state -NowSeconds $clock.Elapsed.TotalSeconds }
            catch {
                Write-KioskWatchdogLog $state "Watchdog cycle failed: $($_.Exception.Message)" `
                    -Key 'cycle' -NowSeconds $clock.Elapsed.TotalSeconds
            }
            Start-Sleep -Seconds $PollSeconds
        }
    }
    finally {
        if ($owned) { $mutex.ReleaseMutex() }
        $mutex.Dispose()
    }
}

# Dot-sourcing exposes only the functions for non-destructive regression tests.
if ($MyInvocation.InvocationName -ne '.') {
    Start-KioskWatchdog
}
