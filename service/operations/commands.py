"""Allow-listed CMD and PowerShell command templates.

These templates are the *only* external programs the service is willing to
start. They are data, not code: the tokens of a CMD template are fixed and a
parameter may only appear as a whole token (``"{host}"``), while a PowerShell
script is a constant that reads its parameters from ``$env:MM_PARAM_<NAME>``
variables. Parameters are validated against their :class:`ParamSpec` before
substitution, so an operator can never inject additional commands.
"""

from __future__ import annotations

from dataclasses import dataclass

from core.models import ShellKind

#: Host name or IPv4 address. Must start with an alphanumeric character so that
#: a value can never be mistaken for a command-line switch.
HOST_PATTERN = (
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*|(?:\d{1,3}\.){3}\d{1,3})"
)
SERVICE_NAME_PATTERN = r"[A-Za-z0-9_.\- ]{1,128}"
PROCESS_NAME_PATTERN = r"[A-Za-z0-9_.\-]{1,64}"
DRIVE_PATTERN = r"[A-Za-z]:"
EVENT_LOG_PATTERN = r"(?:System|Application)"


@dataclass(frozen=True)
class CommandTemplate:
    """A parameterised, allow-listed external command."""

    shell: ShellKind
    argv: tuple[str, ...] = ()
    script: str = ""


# --------------------------------------------------------------------------- #
# CMD
# --------------------------------------------------------------------------- #
CMD_TEMPLATES: dict[str, CommandTemplate] = {
    "network.ipconfig": CommandTemplate(ShellKind.CMD, ("ipconfig.exe", "/all")),
    "network.ping": CommandTemplate(ShellKind.CMD, ("ping.exe", "-n", "4", "-w", "2000", "{host}")),
    "network.route_table": CommandTemplate(ShellKind.CMD, ("route.exe", "print")),
    "network.flush_dns": CommandTemplate(ShellKind.CMD, ("ipconfig.exe", "/flushdns")),
    "disks.chkdsk_scan": CommandTemplate(ShellKind.CMD, ("chkdsk.exe", "{drive}", "/scan")),
    "console.cmd.systeminfo": CommandTemplate(ShellKind.CMD, ("systeminfo.exe",)),
    "console.cmd.tasklist": CommandTemplate(ShellKind.CMD, ("tasklist.exe", "/v")),
    "console.cmd.driverquery": CommandTemplate(ShellKind.CMD, ("driverquery.exe", "/v")),
    "console.cmd.netstat": CommandTemplate(ShellKind.CMD, ("netstat.exe", "-ano")),
    "console.cmd.whoami": CommandTemplate(ShellKind.CMD, ("whoami.exe", "/all")),
    "console.cmd.sc_query": CommandTemplate(ShellKind.CMD, ("sc.exe", "query", "{name}")),
    "console.cmd.sc_config": CommandTemplate(ShellKind.CMD, ("sc.exe", "qc", "{name}")),
    "console.cmd.netsh_interfaces": CommandTemplate(
        ShellKind.CMD, ("netsh.exe", "interface", "ipv4", "show", "interfaces")
    ),
}

# --------------------------------------------------------------------------- #
# PowerShell
# --------------------------------------------------------------------------- #
_PS_FOOTER = "\nif (-not $?) { exit 1 }\n"


def _ps(script: str) -> CommandTemplate:
    return CommandTemplate(ShellKind.POWERSHELL, script=script + _PS_FOOTER)


POWERSHELL_TEMPLATES: dict[str, CommandTemplate] = {
    "network.test_connection": _ps(
        "Test-NetConnection -ComputerName $env:MM_PARAM_HOST -Port $env:MM_PARAM_PORT "
        "-InformationLevel Detailed | Format-List"
    ),
    "disks.physical": _ps(
        "Get-PhysicalDisk | Select-Object FriendlyName, MediaType, HealthStatus, OperationalStatus, "
        "@{N='SizeGB';E={[math]::Round($_.Size/1GB,1)}} | Format-Table -AutoSize | Out-String -Width 200"
    ),
    "disks.volume_health": _ps(
        "Get-Volume | Select-Object DriveLetter, FileSystemLabel, FileSystem, HealthStatus, "
        "@{N='SizeGB';E={[math]::Round($_.Size/1GB,1)}}, "
        "@{N='FreeGB';E={[math]::Round($_.SizeRemaining/1GB,1)}} "
        "| Format-Table -AutoSize | Out-String -Width 200"
    ),
    "console.ps.get_service": _ps("Get-Service -Name $env:MM_PARAM_NAME -ErrorAction Stop | Format-List *"),
    "console.ps.get_process": _ps(
        "Get-Process -Name $env:MM_PARAM_NAME -ErrorAction Stop | Select-Object Id, ProcessName, CPU, "
        "@{N='WS_MB';E={[math]::Round($_.WorkingSet64/1MB,1)}}, StartTime "
        "| Format-Table -AutoSize | Out-String -Width 200"
    ),
    "console.ps.get_hotfix": _ps(
        "Get-HotFix | Select-Object HotFixID, Description, InstalledOn "
        "| Format-Table -AutoSize | Out-String -Width 200"
    ),
    "console.ps.scheduled_tasks": _ps(
        "Get-ScheduledTask | Where-Object { $_.State -ne 'Disabled' } "
        "| Select-Object TaskPath, TaskName, State | Format-Table -AutoSize | Out-String -Width 200"
    ),
    "console.ps.network_adapters": _ps(
        "Get-NetAdapter | Select-Object Name, InterfaceDescription, Status, LinkSpeed, MacAddress "
        "| Format-Table -AutoSize | Out-String -Width 200"
    ),
    "console.ps.ip_addresses": _ps(
        "Get-NetIPAddress | Where-Object { $_.AddressFamily -eq 'IPv4' } | "
        "Select-Object InterfaceAlias, IPAddress, PrefixLength, PrefixOrigin "
        "| Format-Table -AutoSize | Out-String -Width 200"
    ),
    "console.ps.computer_info": _ps(
        "Get-ComputerInfo | Select-Object WindowsProductName, WindowsVersion, OsBuildNumber, "
        "CsManufacturer, CsModel, CsTotalPhysicalMemory, CsProcessors | Format-List"
    ),
    "console.ps.eventlog": _ps(
        "Get-WinEvent -LogName $env:MM_PARAM_LOG -MaxEvents $env:MM_PARAM_MAX -ErrorAction Stop | "
        "Select-Object TimeCreated, Id, LevelDisplayName, ProviderName, Message | Format-List"
    ),
    "console.ps.startup_commands": _ps(
        "Get-CimInstance Win32_StartupCommand | Select-Object Name, Command, Location, User "
        "| Format-Table -AutoSize | Out-String -Width 250"
    ),
    "console.ps.kiosk_shell": _ps(
        "Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon' | "
        "Select-Object Shell, Userinit, AutoAdminLogon | Format-List"
    ),
}
