"""The allow-list of maintenance actions.

``build_builtin_registry`` returns every action the service ships with. Each
action is either a native Python handler or a validated command template; there
is deliberately no way to register an action that runs a free-form command
line. Administrators may extend the catalogue with ``commands.json`` (see
:func:`load_extra_commands`), which is parsed under the same rules.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from core.exceptions import ConfigError
from core.models import ActionResult, ActionSpec, Catalog, ParamSpec, ParamType, Privilege, ShellKind
from core.win32_utils import PRIVILEGED_SIDS, audit_path_permissions
from service.operations import disks, event_logs, network, power, processes, services, system_info
from service.operations.base import OperationContext
from service.operations.commands import (
    CMD_TEMPLATES,
    DRIVE_PATTERN,
    EVENT_LOG_PATTERN,
    HOST_PATTERN,
    POWERSHELL_TEMPLATES,
    PROCESS_NAME_PATTERN,
    SERVICE_NAME_PATTERN,
    CommandTemplate,
)

NativeHandler = Callable[[dict[str, Any], OperationContext], ActionResult]

_EXE_RE = re.compile(r"^[A-Za-z0-9_.\-]+\.exe$")
_PLACEHOLDER_RE = re.compile(r"^\{([a-z][a-z0-9_]{0,31})\}$")
_ENV_REF_RE = re.compile(r"\$env:MM_PARAM_([A-Z][A-Z0-9_]{0,31})")
_SCRIPT_PLACEHOLDER_RE = re.compile(r"\{[A-Za-z_][A-Za-z0-9_]{0,31}\}")
_FORBIDDEN_TOKEN_CHARS = set("&|<>^%\"'`\n\r\t")
MAX_SCRIPT_LENGTH = 4096
MAX_TEMPLATE_TOKENS = 32
MAX_EXTRA_COMMANDS = 64

_JSON_KEYS = frozenset(
    {
        "id",
        "category",
        "title",
        "description",
        "shell",
        "privilege",
        "argv",
        "script",
        "params",
        "timeout",
        "confirm",
    }
)
_PARAM_KEYS = frozenset(
    {
        "name",
        "type",
        "description",
        "required",
        "default",
        "pattern",
        "max_length",
        "minimum",
        "maximum",
        "choices",
    }
)


@dataclass(frozen=True)
class ActionDefinition:
    """An action specification together with the code that carries it out."""

    spec: ActionSpec
    native: NativeHandler | None = None
    template: CommandTemplate | None = None

    def __post_init__(self) -> None:
        if (self.native is None) == (self.template is None):
            raise ValueError(f"{self.spec.id}: exactly one of native/template is required")
        if self.template is not None:
            validate_template(self.spec, self.template)


def validate_template(spec: ActionSpec, template: CommandTemplate) -> None:
    """Reject templates that could turn into an arbitrary command execution."""

    if template.shell is not spec.shell:
        raise ValueError(f"{spec.id}: template shell does not match the specification")
    declared = {param.name for param in spec.params}
    if template.shell is ShellKind.CMD:
        if not template.argv or len(template.argv) > MAX_TEMPLATE_TOKENS:
            raise ValueError(f"{spec.id}: a CMD template needs 1..{MAX_TEMPLATE_TOKENS} tokens")
        if template.script:
            raise ValueError(f"{spec.id}: a CMD template must not carry a script")
        if not _EXE_RE.match(template.argv[0]):
            raise ValueError(f"{spec.id}: the first token must be a bare executable name")
        for token in template.argv:
            placeholder = _PLACEHOLDER_RE.match(token)
            if placeholder:
                if placeholder.group(1) not in declared:
                    raise ValueError(f"{spec.id}: placeholder {token!r} is not a declared parameter")
                continue
            if "{" in token or "}" in token:
                raise ValueError(f"{spec.id}: placeholders must be whole tokens ({token!r})")
            if set(token) & _FORBIDDEN_TOKEN_CHARS:
                raise ValueError(f"{spec.id}: token {token!r} contains a shell metacharacter")
    elif template.shell is ShellKind.POWERSHELL:
        if not template.script or len(template.script) > MAX_SCRIPT_LENGTH:
            raise ValueError(f"{spec.id}: a PowerShell template needs a script of bounded length")
        if template.argv:
            raise ValueError(f"{spec.id}: a PowerShell template must not carry argv tokens")
        # Braces are legal PowerShell (script blocks, hashtables); what must
        # never appear is a "{name}" style placeholder, because parameters are
        # only ever passed through the environment.
        if _SCRIPT_PLACEHOLDER_RE.search(template.script):
            raise ValueError(f"{spec.id}: PowerShell scripts must not interpolate parameters")
        referenced = {name.lower() for name in _ENV_REF_RE.findall(template.script)}
        unknown = referenced - declared
        if unknown:
            raise ValueError(f"{spec.id}: script references undeclared parameter(s): {sorted(unknown)}")
    else:
        raise ValueError(f"{spec.id}: templates are only supported for cmd and powershell")


class ActionRegistry:
    """An ordered, duplicate-free collection of action definitions."""

    def __init__(self) -> None:
        self._definitions: dict[str, ActionDefinition] = {}

    def add(self, definition: ActionDefinition) -> None:
        if definition.spec.id in self._definitions:
            raise ValueError(f"duplicate action id: {definition.spec.id!r}")
        self._definitions[definition.spec.id] = definition

    def get(self, action_id: str) -> ActionDefinition | None:
        return self._definitions.get(action_id)

    def __contains__(self, action_id: object) -> bool:
        return action_id in self._definitions

    def __len__(self) -> int:
        return len(self._definitions)

    def specs(self) -> list[ActionSpec]:
        return [definition.spec for definition in self._definitions.values()]

    def catalog(self) -> Catalog:
        return Catalog({spec.id: spec for spec in self.specs()})


# --------------------------------------------------------------------------- #
# Built-in catalogue
# --------------------------------------------------------------------------- #
def _native(
    action_id: str,
    category: str,
    title: str,
    description: str,
    handler: NativeHandler,
    *,
    privilege: Privilege = Privilege.READ,
    params: tuple[ParamSpec, ...] = (),
    timeout: int = 30,
    confirm: bool = False,
) -> ActionDefinition:
    spec = ActionSpec(
        id=action_id,
        category=category,
        title=title,
        description=description,
        privilege=privilege,
        shell=ShellKind.NATIVE,
        params=params,
        timeout=timeout,
        confirm=confirm,
    )
    return ActionDefinition(spec=spec, native=handler)


def _command(
    action_id: str,
    category: str,
    title: str,
    description: str,
    *,
    privilege: Privilege = Privilege.READ,
    params: tuple[ParamSpec, ...] = (),
    timeout: int = 30,
    confirm: bool = False,
) -> ActionDefinition:
    template = CMD_TEMPLATES.get(action_id) or POWERSHELL_TEMPLATES.get(action_id)
    if template is None:  # pragma: no cover - programming error
        raise KeyError(f"no command template registered for {action_id!r}")
    spec = ActionSpec(
        id=action_id,
        category=category,
        title=title,
        description=description,
        privilege=privilege,
        shell=template.shell,
        params=params,
        timeout=timeout,
        confirm=confirm,
    )
    return ActionDefinition(spec=spec, template=template)


def _host_param(description: str) -> ParamSpec:
    return ParamSpec(
        name="host",
        type=ParamType.STRING,
        description=description,
        pattern=HOST_PATTERN,
        max_length=253,
    )


def _service_param() -> ParamSpec:
    return ParamSpec(
        name="name",
        type=ParamType.STRING,
        description="Windows service name (not the display name)",
        pattern=SERVICE_NAME_PATTERN,
        max_length=128,
    )


def build_builtin_registry() -> ActionRegistry:
    """Create the registry shipped with the product."""

    registry = ActionRegistry()

    # -- system ------------------------------------------------------------ #
    registry.add(
        _native(
            "system.info",
            "system",
            "System information",
            "Operating system, CPU, memory and uptime.",
            system_info.system_info,
            timeout=15,
        )
    )

    # -- network ----------------------------------------------------------- #
    registry.add(
        _native(
            "network.interfaces",
            "network",
            "Network adapters",
            "Adapters, addresses, link state and MAC addresses.",
            network.interfaces,
        )
    )
    registry.add(
        _command(
            "network.ipconfig",
            "network",
            "IP configuration (ipconfig /all)",
            "Full IP configuration of every adapter.",
            timeout=30,
        )
    )
    registry.add(
        _command(
            "network.ping",
            "network",
            "Ping host",
            "Send four ICMP echo requests to a host name or IPv4 address.",
            params=(_host_param("Host name or IPv4 address to ping"),),
            timeout=30,
        )
    )
    registry.add(
        _native(
            "network.dns_lookup",
            "network",
            "DNS lookup",
            "Resolve a host name with the system resolver.",
            network.dns_lookup,
            params=(_host_param("Host name to resolve"),),
            timeout=15,
        )
    )
    registry.add(
        _command(
            "network.route_table", "network", "Routing table (route print)", "IPv4 and IPv6 routing table."
        )
    )
    registry.add(
        _command(
            "network.test_connection",
            "network",
            "Test TCP connection",
            "Test-NetConnection to a host and TCP port.",
            params=(
                _host_param("Host name or IPv4 address"),
                ParamSpec("port", ParamType.INTEGER, "TCP port", default=443, minimum=1, maximum=65535),
            ),
            timeout=90,
        )
    )
    registry.add(
        _command(
            "network.flush_dns",
            "network",
            "Flush DNS cache",
            "Clear the local DNS resolver cache.",
            privilege=Privilege.STANDARD,
        )
    )

    # -- services ---------------------------------------------------------- #
    registry.add(
        _native(
            "services.list",
            "services",
            "List services",
            "All Windows services with state and start type.",
            services.list_services,
        )
    )
    for action_id, title, handler in (
        ("services.start", "Start service", services.start_service),
        ("services.stop", "Stop service", services.stop_service),
        ("services.restart", "Restart service", services.restart_service),
    ):
        registry.add(
            _native(
                action_id,
                "services",
                title,
                f"{title} (Win32 services only; driver services and the maintenance service are refused).",
                handler,
                privilege=Privilege.PRIVILEGED,
                params=(_service_param(),),
                timeout=90,
                confirm=True,
            )
        )

    # -- processes --------------------------------------------------------- #
    registry.add(
        _native(
            "processes.list",
            "processes",
            "List processes",
            "Running processes with CPU, memory, user and image path.",
            processes.list_processes,
            params=(
                ParamSpec(
                    "sort_by",
                    ParamType.CHOICE,
                    "Sort column",
                    required=False,
                    default="memory",
                    choices=("memory", "cpu", "name", "pid"),
                ),
                ParamSpec(
                    "limit",
                    ParamType.INTEGER,
                    "Maximum number of rows",
                    required=False,
                    default=100,
                    minimum=1,
                    maximum=500,
                ),
            ),
        )
    )
    registry.add(
        _native(
            "processes.kill",
            "processes",
            "Terminate process",
            "Terminate a process by PID. Critical system processes and the kiosk shell are protected.",
            processes.kill_process,
            privilege=Privilege.PRIVILEGED,
            params=(ParamSpec("pid", ParamType.INTEGER, "Process id", minimum=1, maximum=2147483647),),
            confirm=True,
        )
    )

    # -- disks ------------------------------------------------------------- #
    registry.add(
        _native(
            "disks.volumes",
            "disks",
            "Volumes",
            "Mounted volumes with capacity and free space.",
            disks.volumes,
        )
    )
    registry.add(
        _command(
            "disks.physical",
            "disks",
            "Physical disks",
            "Physical disks with media type and health status.",
            timeout=60,
        )
    )
    registry.add(
        _command(
            "disks.volume_health",
            "disks",
            "Volume health",
            "Volumes with health status and remaining space.",
            timeout=60,
        )
    )
    registry.add(
        _command(
            "disks.chkdsk_scan",
            "disks",
            "Check disk (online scan)",
            "Run chkdsk /scan on a drive letter. Read-only online scan; may take several minutes.",
            privilege=Privilege.PRIVILEGED,
            params=(
                ParamSpec(
                    "drive",
                    ParamType.STRING,
                    "Drive letter, for example C:",
                    pattern=DRIVE_PATTERN,
                    max_length=2,
                ),
            ),
            timeout=300,
            confirm=True,
        )
    )

    # -- event logs -------------------------------------------------------- #
    registry.add(
        _native(
            "eventlogs.query",
            "eventlogs",
            "Query event log",
            "Most recent events of a classic Windows event log.",
            event_logs.query,
            params=(
                ParamSpec(
                    "log",
                    ParamType.CHOICE,
                    "Event log",
                    default="System",
                    choices=("System", "Application", "Security"),
                ),
                ParamSpec(
                    "level",
                    ParamType.CHOICE,
                    "Event level",
                    required=False,
                    default="all",
                    choices=("all", "error", "warning", "information", "audit_success", "audit_failure"),
                ),
                ParamSpec(
                    "max_events",
                    ParamType.INTEGER,
                    "Maximum number of events",
                    required=False,
                    default=100,
                    minimum=1,
                    maximum=500,
                ),
                ParamSpec(
                    "hours",
                    ParamType.INTEGER,
                    "Look-back window in hours",
                    required=False,
                    default=24,
                    minimum=1,
                    maximum=720,
                ),
            ),
            timeout=60,
        )
    )
    registry.add(
        _native(
            "eventlogs.clear",
            "eventlogs",
            "Clear event log",
            "Clear the System or Application event log. The Security log cannot be cleared from here.",
            event_logs.clear,
            privilege=Privilege.PRIVILEGED,
            params=(ParamSpec("log", ParamType.CHOICE, "Event log", choices=("System", "Application")),),
            confirm=True,
        )
    )

    # -- console: CMD ------------------------------------------------------ #
    for action_id, title, description, params, timeout in (
        ("console.cmd.systeminfo", "systeminfo", "Detailed system configuration.", (), 60),
        ("console.cmd.tasklist", "tasklist /v", "Verbose process list.", (), 30),
        ("console.cmd.driverquery", "driverquery /v", "Installed device drivers.", (), 30),
        ("console.cmd.netstat", "netstat -ano", "Active connections and listening ports.", (), 30),
        ("console.cmd.whoami", "whoami /all", "Identity and privileges of the service account.", (), 30),
        (
            "console.cmd.sc_query",
            "sc query <service>",
            "Query the state of one service.",
            (_service_param(),),
            30,
        ),
        (
            "console.cmd.sc_config",
            "sc qc <service>",
            "Query the configuration of one service.",
            (_service_param(),),
            30,
        ),
        (
            "console.cmd.netsh_interfaces",
            "netsh interface ipv4 show interfaces",
            "IPv4 interface list.",
            (),
            30,
        ),
    ):
        registry.add(_command(action_id, "console", title, description, params=params, timeout=timeout))

    # -- console: PowerShell ----------------------------------------------- #
    for action_id, title, description, params, timeout in (
        (
            "console.ps.get_service",
            "Get-Service",
            "Detailed information about one service.",
            (_service_param(),),
            30,
        ),
        (
            "console.ps.get_process",
            "Get-Process",
            "Detailed information about processes with a given name.",
            (
                ParamSpec(
                    "name",
                    ParamType.STRING,
                    "Process name, with or without .exe",
                    pattern=PROCESS_NAME_PATTERN,
                    max_length=64,
                ),
            ),
            30,
        ),
        ("console.ps.get_hotfix", "Get-HotFix", "Installed Windows updates.", (), 60),
        ("console.ps.scheduled_tasks", "Get-ScheduledTask", "Enabled scheduled tasks.", (), 60),
        ("console.ps.network_adapters", "Get-NetAdapter", "Network adapters and link speed.", (), 30),
        ("console.ps.ip_addresses", "Get-NetIPAddress", "IPv4 addresses and prefixes.", (), 30),
        ("console.ps.computer_info", "Get-ComputerInfo", "Operating system and hardware summary.", (), 60),
        (
            "console.ps.eventlog",
            "Get-WinEvent",
            "Recent events of a classic event log.",
            (
                ParamSpec(
                    "log", ParamType.CHOICE, "Event log", default="System", choices=("System", "Application")
                ),
                ParamSpec(
                    "max", ParamType.INTEGER, "Maximum number of events", default=50, minimum=1, maximum=200
                ),
            ),
            60,
        ),
        (
            "console.ps.startup_commands",
            "Get-CimInstance Win32_StartupCommand",
            "Programs configured to start with Windows.",
            (),
            60,
        ),
        (
            "console.ps.kiosk_shell",
            "Winlogon shell settings",
            "Shell, Userinit and AutoAdminLogon registry values.",
            (),
            30,
        ),
    ):
        registry.add(_command(action_id, "console", title, description, params=params, timeout=timeout))

    # -- power ------------------------------------------------------------- #
    for action_id, title, description, handler, privilege in (
        (
            "power.restart",
            "Restart system",
            "Restart the device after a five second delay.",
            power.restart,
            Privilege.PRIVILEGED,
        ),
        (
            "power.shutdown",
            "Shut down system",
            "Shut the device down after a five second delay.",
            power.shutdown,
            Privilege.PRIVILEGED,
        ),
        ("power.sleep", "Sleep", "Put the device into sleep mode.", power.sleep, Privilege.PRIVILEGED),
        (
            "power.cancel_shutdown",
            "Cancel pending restart/shutdown",
            "Abort a scheduled restart or shutdown.",
            power.cancel_shutdown,
            Privilege.STANDARD,
        ),
    ):
        registry.add(
            _native(
                action_id,
                "power",
                title,
                description,
                handler,
                privilege=privilege,
                confirm=privilege is Privilege.PRIVILEGED,
            )
        )

    return registry


# --------------------------------------------------------------------------- #
# Administrator-supplied extensions
# --------------------------------------------------------------------------- #
def definition_from_json(entry: Mapping[str, Any]) -> ActionDefinition:
    """Parse one ``commands.json`` entry under the built-in validation rules."""

    if not isinstance(entry, Mapping):
        raise ConfigError("each command must be an object")
    unknown = sorted(set(entry) - _JSON_KEYS)
    if unknown:
        raise ConfigError(f"unknown key(s): {', '.join(unknown)}")
    for required in ("id", "title", "shell"):
        if required not in entry:
            raise ConfigError(f"missing required key: {required}")
    try:
        shell = ShellKind.parse(entry["shell"])
        privilege = Privilege.parse(entry.get("privilege", Privilege.READ.value))
    except ValueError as exc:
        raise ConfigError(str(exc)) from exc
    if shell is ShellKind.NATIVE:
        raise ConfigError("native actions cannot be defined in commands.json")

    params: list[ParamSpec] = []
    raw_params = entry.get("params", [])
    if not isinstance(raw_params, list) or len(raw_params) > 16:
        raise ConfigError("params must be a list of at most 16 entries")
    for raw in raw_params:
        if not isinstance(raw, Mapping):
            raise ConfigError("each parameter must be an object")
        extra = sorted(set(raw) - _PARAM_KEYS)
        if extra:
            raise ConfigError(f"parameter has unknown key(s): {', '.join(extra)}")
        try:
            param_type = ParamType.parse(raw.get("type", ParamType.STRING.value))
            pattern = raw.get("pattern")
            if pattern is not None and (not isinstance(pattern, str) or len(pattern) > 256):
                raise ConfigError("pattern must be a string of at most 256 characters")
            params.append(
                ParamSpec(
                    name=str(raw.get("name", "")),
                    type=param_type,
                    description=str(raw.get("description", "")),
                    required=bool(raw.get("required", True)),
                    default=raw.get("default"),
                    pattern=pattern,
                    max_length=int(raw.get("max_length", 256)),
                    minimum=raw.get("minimum"),
                    maximum=raw.get("maximum"),
                    choices=tuple(str(choice) for choice in raw.get("choices", ())),
                )
            )
        except (TypeError, ValueError) as exc:
            raise ConfigError(f"invalid parameter: {exc}") from exc

    argv = entry.get("argv", ())
    if not isinstance(argv, (list, tuple)) or not all(isinstance(token, str) for token in argv):
        raise ConfigError("argv must be a list of strings")
    script = entry.get("script", "")
    if not isinstance(script, str):
        raise ConfigError("script must be a string")
    timeout = entry.get("timeout", 30)
    if isinstance(timeout, bool) or not isinstance(timeout, int) or not 1 <= timeout <= 300:
        raise ConfigError("timeout must be an integer between 1 and 300")
    confirm = entry.get("confirm", privilege is Privilege.PRIVILEGED)
    if not isinstance(confirm, bool):
        raise ConfigError("confirm must be true or false")

    try:
        spec = ActionSpec(
            id=str(entry["id"]),
            category=str(entry.get("category", "console")),
            title=str(entry["title"])[:120],
            description=str(entry.get("description", ""))[:500],
            privilege=privilege,
            shell=shell,
            params=tuple(params),
            timeout=timeout,
            confirm=confirm,
        )
        template = CommandTemplate(shell=shell, argv=tuple(argv), script=script)
        return ActionDefinition(spec=spec, template=template)
    except ValueError as exc:
        raise ConfigError(str(exc)) from exc


def load_extra_commands(
    path: str | Path,
    registry: ActionRegistry,
    *,
    trusted_sids: frozenset[str] = PRIVILEGED_SIDS,
    verify_permissions: bool = True,
) -> int:
    """Add administrator-defined commands from ``commands.json``.

    The file must be writable only by SYSTEM and Administrators; otherwise it
    is ignored, because anyone able to edit it could grant themselves arbitrary
    command execution through the service.
    """

    target = Path(path)
    if not target.exists():
        return 0
    if verify_permissions:
        problems = audit_path_permissions(target, trusted_sids)
        if problems:
            raise ConfigError("commands.json is not protected: " + "; ".join(problems))
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigError(f"cannot read {target}: {exc}") from exc
    if not isinstance(data, Mapping) or set(data) - {"version", "commands"}:
        raise ConfigError("commands.json must be an object with 'version' and 'commands'")
    if data.get("version") != 1:
        raise ConfigError("unsupported commands.json version")
    entries = data.get("commands")
    if not isinstance(entries, list):
        raise ConfigError("'commands' must be a list")
    if len(entries) > MAX_EXTRA_COMMANDS:
        raise ConfigError(f"at most {MAX_EXTRA_COMMANDS} extra commands are allowed")
    added = 0
    for entry in entries:
        definition = definition_from_json(entry)
        if definition.spec.id in registry:
            raise ConfigError(f"command id {definition.spec.id!r} collides with an existing action")
        registry.add(definition)
        added += 1
    return added


__all__ = [
    "EVENT_LOG_PATTERN",
    "ActionDefinition",
    "ActionRegistry",
    "CommandTemplate",
    "build_builtin_registry",
    "definition_from_json",
    "load_extra_commands",
    "validate_template",
]
