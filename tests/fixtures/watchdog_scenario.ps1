#Requires -Version 5.1
# Process doubles only: never start/stop a real kiosk or fullscreen helper.
[CmdletBinding()]
param([string]$WatchdogScript, [string]$Scenario, [string]$TestRoot)

$ErrorActionPreference = 'Stop'
. $WatchdogScript

$script:Processes = @()
$script:Started = @()
$script:Stopped = @()
$script:Messages = @()
$script:FailPath = ''
$script:MissingPaths = @()
$script:UiAppearsOnSecondQuery = $false
$script:UiQueryCount = 0
$app = Join-Path $TestRoot 'vkiosk.exe'
$helper = Join-Path $TestRoot 'fullscreen.exe'
$wrongHelper = Join-Path $TestRoot 'other-fullscreen.exe'
$session = 7

function Assert-Scenario {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw "Assertion failed: $Message" }
}

function New-FakeProcess {
    param([string]$Name, [int]$ProcessId, [int]$SessionId, [string]$Path = '')
    return [pscustomobject]@{ ProcessName = $Name; Id = $ProcessId; SessionId = $SessionId; Path = $Path }
}

function Get-Process {
    [CmdletBinding()]
    param([string]$Name)
    if ($Name -eq 'KioskMaintenanceUI' -and $script:UiAppearsOnSecondQuery) {
        $script:UiQueryCount++
        if ($script:UiQueryCount -ge 2) {
            return New-FakeProcess 'KioskMaintenanceUI' 100 $session
        }
    }
    $script:Processes | Where-Object { $_.ProcessName -eq $Name }
}

function Start-Process {
    [CmdletBinding()]
    param([string]$FilePath, [string]$WorkingDirectory, [string[]]$ArgumentList, [string]$WindowStyle)
    $script:Started += [pscustomobject]@{
        FilePath = $FilePath; WorkingDirectory = $WorkingDirectory
        Arguments = $ArgumentList; WindowStyle = $WindowStyle
    }
    if ($script:FailPath -eq $FilePath) { throw 'Simulated child start failure' }
}

function Stop-Process {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param($InputObject, [switch]$Force)
    Assert-Scenario ([bool]$Force) 'hidden shell must not wait for ownership confirmation'
    $script:Stopped += $InputObject.Id
    $script:Processes = @($script:Processes | Where-Object { $_.Id -ne $InputObject.Id })
}

function Test-Path {
    [CmdletBinding()]
    param([string]$LiteralPath, [string]$PathType)
    return $LiteralPath -notin $script:MissingPaths
}

function Write-KioskWatchdogLog {
    param($State, [string]$Message, [string]$Key, [double]$NowSeconds)
    $script:Messages += $Message
}

$state = New-KioskWatchdogState -KioskPath $app -HelperPath $helper -SessionId $session `
    -RetrySeconds 5 -LogPath (Join-Path $TestRoot 'watchdog.log')

switch ($Scenario) {
    'startup' {
        Invoke-KioskWatchdogCycle $state -NowSeconds 0
        Assert-Scenario ($script:Started.Count -eq 2) 'start kiosk and helper'
        Assert-Scenario ($script:Started[0].FilePath -eq $app) 'kiosk starts first'
        Assert-Scenario ($script:Started[1].FilePath -eq $helper) 'helper starts second'
        Assert-Scenario ($script:Started[1].WorkingDirectory -eq $TestRoot) 'explicit working directory'
        Assert-Scenario ($script:Started[1].Arguments[0] -eq 'vkiosk') 'helper receives app name'
        Assert-Scenario ($script:Started[1].WindowStyle -eq 'Hidden') 'helper is hidden'
        Assert-Scenario ($script:Stopped.Count -eq 0) 'no stop during normal startup'
    }
    'already_running' {
        $script:Processes = @(
            (New-FakeProcess 'vkiosk' 10 $session $app),
            (New-FakeProcess 'fullscreen' 11 $session $helper)
        )
        Invoke-KioskWatchdogCycle $state -NowSeconds 0
        Assert-Scenario ($script:Started.Count -eq 0) 'do not duplicate existing processes'
        Assert-Scenario ($script:Stopped.Count -eq 0) 'do not touch normal running processes'
    }
    'maintenance' {
        $script:Processes = @(
            (New-FakeProcess 'KioskMaintenanceUI' 100 $session),
            (New-FakeProcess 'vkiosk' 10 $session $app),
            (New-FakeProcess 'fullscreen' 11 $session $helper),
            (New-FakeProcess 'fullscreen' 12 99 $helper),
            (New-FakeProcess 'fullscreen' 13 $session $wrongHelper),
            (New-FakeProcess 'fullscreen' 14 $session ''),
            (New-FakeProcess 'KioskMaintenanceLauncher' 15 $session),
            (New-FakeProcess 'KioskMaintenanceService' 16 0),
            (New-FakeProcess 'powershell' 17 $session)
        )
        Invoke-KioskWatchdogCycle $state -NowSeconds 0
        Assert-Scenario ($script:Stopped.Count -eq 1 -and $script:Stopped[0] -eq 11) 'only exact helper/session stops'
        Assert-Scenario ($script:Started.Count -eq 0) 'no starts while Maintenance exists'
    }
    'resume' {
        $script:Processes = @(
            (New-FakeProcess 'KioskMaintenanceUI' 100 $session),
            (New-FakeProcess 'vkiosk' 10 $session $app),
            (New-FakeProcess 'fullscreen' 11 $session $helper)
        )
        Invoke-KioskWatchdogCycle $state -NowSeconds 0
        $script:Processes = @($script:Processes | Where-Object { $_.Id -ne 100 })
        Invoke-KioskWatchdogCycle $state -NowSeconds 1
        Assert-Scenario ($script:Started.Count -eq 1 -and $script:Started[0].FilePath -eq $helper) 'resume only helper'
        Assert-Scenario (@($script:Processes | Where-Object { $_.Id -eq 10 }).Count -eq 1) 'kiosk kept alive'
        Assert-Scenario (-not $state.MaintenanceOpen) 'no stale Maintenance flag'
    }
    'kiosk_exits_during_maintenance' {
        $script:Processes = @((New-FakeProcess 'KioskMaintenanceUI' 100 $session))
        Invoke-KioskWatchdogCycle $state -NowSeconds 0
        Assert-Scenario ($script:Started.Count -eq 0) 'defer kiosk restart until exit'
        $script:Processes = @()
        Invoke-KioskWatchdogCycle $state -NowSeconds 1
        Assert-Scenario ($script:Started.Count -eq 2) 'restore kiosk and helper after exit/crash'
    }
    'other_session' {
        $script:Processes = @(
            (New-FakeProcess 'KioskMaintenanceUI' 100 99),
            (New-FakeProcess 'vkiosk' 10 99 $app),
            (New-FakeProcess 'fullscreen' 11 99 $helper)
        )
        Invoke-KioskWatchdogCycle $state -NowSeconds 0
        Assert-Scenario ($script:Started.Count -eq 2) 'other session does not suppress this kiosk'
        Assert-Scenario ($script:Stopped.Count -eq 0) 'other session never stopped'
    }
    'keep_helper' {
        $state.PauseHelper = $false
        $script:Processes = @(
            (New-FakeProcess 'KioskMaintenanceUI' 100 $session),
            (New-FakeProcess 'fullscreen' 11 $session $helper)
        )
        Invoke-KioskWatchdogCycle $state -NowSeconds 0
        Assert-Scenario ($script:Started.Count -eq 0 -and $script:Stopped.Count -eq 0) 'opt-out leaves helper alone'
    }
    'backoff' {
        $script:FailPath = $app
        Invoke-KioskWatchdogCycle $state -NowSeconds 0
        Invoke-KioskWatchdogCycle $state -NowSeconds 1
        Assert-Scenario ($script:Started.Count -eq 1) 'no restart storm'
        Invoke-KioskWatchdogCycle $state -NowSeconds 5
        Assert-Scenario ($script:Started.Count -eq 2) 'retry after cooldown'
        Assert-Scenario (@($script:Started | Where-Object { $_.FilePath -eq $helper }).Count -eq 0) 'no helper without kiosk'
    }
    'missing_app' {
        $script:MissingPaths = @($app)
        Invoke-KioskWatchdogCycle $state -NowSeconds 0
        Assert-Scenario ($script:Started.Count -eq 0) 'missing file is not launched'
        $script:MissingPaths = @()
        Invoke-KioskWatchdogCycle $state -NowSeconds 5
        Assert-Scenario ($script:Started.Count -eq 2) 'supervision recovers when executable is available'
    }
    'helper_failure' {
        $script:FailPath = $helper
        Invoke-KioskWatchdogCycle $state -NowSeconds 0
        $script:Processes = @((New-FakeProcess 'vkiosk' 10 $session $app))
        Invoke-KioskWatchdogCycle $state -NowSeconds 1
        Assert-Scenario ($script:Started.Count -eq 2) 'failed helper has cooldown too'
        Invoke-KioskWatchdogCycle $state -NowSeconds 5
        Assert-Scenario ($script:Started.Count -eq 3) 'retry helper without relaunching kiosk'
        Assert-Scenario ($script:Stopped.Count -eq 0) 'helper failure never kills kiosk'
    }
    'ui_launch_race' {
        $script:UiAppearsOnSecondQuery = $true
        Invoke-KioskWatchdogCycle $state -NowSeconds 0
        Assert-Scenario ($script:Started.Count -eq 0) 'recheck UI before launch'
    }
    'protected_helper' {
        foreach ($name in @('vkiosk.exe', 'KioskMaintenanceUI.exe', 'KioskMaintenanceLauncher.exe',
            'KioskMaintenanceService.exe', 'powershell.exe', 'pwsh.exe', 'cmd.exe', 'explorer.exe')) {
            $rejected = $false
            try {
                $null = New-KioskWatchdogState -KioskPath $app -HelperPath (Join-Path $TestRoot $name) `
                    -SessionId $session -LogPath (Join-Path $TestRoot 'watchdog.log')
            }
            catch { $rejected = $true }
            Assert-Scenario $rejected "must reject $name as the killable helper"
        }
    }
    default { throw "Unknown test scenario: $Scenario" }
}
Write-Output 'SCENARIO_OK'
