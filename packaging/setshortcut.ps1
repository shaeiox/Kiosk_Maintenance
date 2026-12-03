#Requires -Version 5.1
<#
.SYNOPSIS
    Safely sets launcher.hotkey in an existing client configuration.

.DESCRIPTION
    Adds missing launcher/hotkey properties, preserving all other settings.
    Rejects malformed JSON and non-object sections without changing the file.
    Saves UTF-8 without a BOM, using an atomic replacement with a backup of the
    original file. Does not modify the service, Scheduled Task or kiosk shell.
    Restart the launcher with this same --config path after updating the file.

    Run elevated when editing a configuration under Program Files. Backspace
    also requires a launcher built from source that supports that key.

.EXAMPLE
    .\setshortcut.ps1 -Hotkey "Ctrl+Alt+Backspace"

.EXAMPLE
    .\setshortcut.ps1 -ConfigPath "C:\Kiosk\client.config.json" -Hotkey "Ctrl+Alt+M" -WhatIf
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [ValidateNotNullOrEmpty()]
    [string]$ConfigPath = "$env:ProgramFiles\KioskMaintenance\client.config.json",

    [ValidateLength(1, 64)]
    [ValidatePattern('^[A-Za-z]+(\+[A-Za-z]+)*\+[A-Za-z0-9]+$')]
    [string]$Hotkey = "Ctrl+Alt+Backspace"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# Resolve through PowerShell so relative paths follow the caller's current
# location, rather than .NET's separate process working directory.
$item = Get-Item -LiteralPath $ConfigPath -ErrorAction Stop
if ($item.PSIsContainer -or $item -isnot [System.IO.FileInfo]) {
    throw "ConfigPath must point to an existing JSON file."
}
$path = $item.FullName
$text = Get-Content -LiteralPath $path -Raw -Encoding UTF8 -ErrorAction Stop
if ([string]::IsNullOrWhiteSpace($text) -or -not $text.TrimStart().StartsWith('{')) {
    throw "Configuration must be a JSON object. No changes were made to '$path'."
}
try {
    $config = ConvertFrom-Json -InputObject $text -ErrorAction Stop
}
catch {
    throw "Invalid JSON in '$path'. No changes were made. $($_.Exception.Message)"
}
if ($config -isnot [System.Management.Automation.PSCustomObject]) {
    throw "Configuration must be a JSON object. No changes were made to '$path'."
}

# ConvertFrom-Json returns PSCustomObject: assignment cannot create a property
# that was omitted from the JSON. Inspect safely even under StrictMode, then
# use Add-Member to add or replace the property without losing siblings.
$launcherProperty = $config.PSObject.Properties['launcher']
if ($null -eq $launcherProperty -or $null -eq $launcherProperty.Value) {
    $config | Add-Member -MemberType NoteProperty -Name 'launcher' `
        -Value ([pscustomobject]@{}) -Force
}
elseif ($launcherProperty.Value -isnot [System.Management.Automation.PSCustomObject]) {
    throw "The 'launcher' section must be a JSON object or null. No changes were made to '$path'."
}
$launcher = $config.PSObject.Properties['launcher'].Value
$launcher | Add-Member -MemberType NoteProperty -Name 'hotkey' -Value $Hotkey -Force
$json = $config | ConvertTo-Json -Depth 100

if (-not $PSCmdlet.ShouldProcess($path, "Set launcher.hotkey to '$Hotkey' and back up the original")) {
    return
}

$suffix = [Guid]::NewGuid().ToString('N')
$backupPath = $path + '.bak-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + $suffix
$tempPath = Join-Path $item.DirectoryName ('.' + $item.Name + '.tmp-' + $suffix)
try {
    $utf8WithoutBom = [System.Text.UTF8Encoding]::new($false)
    [System.IO.File]::WriteAllText($tempPath, $json + [Environment]::NewLine, $utf8WithoutBom)
    # The sibling temporary file is on the same volume. File.Replace preserves
    # the destination metadata and creates the original-file backup atomically.
    [System.IO.File]::Replace($tempPath, $path, $backupPath)
}
finally {
    if (Test-Path -LiteralPath $tempPath) {
        Remove-Item -LiteralPath $tempPath -Force -ErrorAction SilentlyContinue
    }
}

Write-Host "Saved launcher.hotkey = $Hotkey" -ForegroundColor Green
Write-Host "Configuration: $path"
Write-Host "Original backup: $backupPath"
Write-Host 'Restart the launcher using this same --config file to apply the change.'
