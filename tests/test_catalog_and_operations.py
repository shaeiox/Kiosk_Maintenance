"""Unit tests for the allow-listed action catalogue, safety guards and hotkey parsing."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

import pytest

from core.config import AppConfig
from core.exceptions import ConfigError, ExecutionError, InvalidParamsError
from launcher.hotkey import MOD_ALT, MOD_CONTROL, MOD_NOREPEAT, HotkeyError, HotkeySpec
from launcher.ui_process import UiProcessManager
from service.catalog import build_builtin_registry, definition_from_json, load_extra_commands
from service.operations.base import OperationContext
from service.operations.disks import volumes
from service.operations.network import dns_lookup, interfaces
from service.operations.processes import _is_protected, kill_process, list_processes
from service.operations.system_info import system_info


def test_builtin_registry_covers_all_eight_dashboard_categories() -> None:
    registry = build_builtin_registry()
    specs = registry.specs()
    assert len(specs) == 42
    categories = {spec.category for spec in specs}
    assert categories == {
        "system",
        "network",
        "services",
        "processes",
        "disks",
        "eventlogs",
        "console",
        "power",
    }
    # Every privileged action requires explicit operator confirmation
    for spec in specs:
        if spec.privilege.value == "privileged":
            assert spec.confirm, f"{spec.id} is privileged without confirm=True"


def test_definition_from_json_rejects_injection_and_unsafe_templates() -> None:
    # CMD shell metacharacters rejected
    with pytest.raises(ConfigError):
        definition_from_json(
            {
                "id": "console.cmd.bad1",
                "title": "Bad",
                "shell": "cmd",
                "argv": ["ipconfig.exe", "& whoami"],
            }
        )
    # Non-.exe first argument rejected
    with pytest.raises(ConfigError):
        definition_from_json(
            {
                "id": "console.cmd.bad2",
                "title": "Bad",
                "shell": "cmd",
                "argv": ["cmd.bat"],
            }
        )
    # Partial placeholder interpolation rejected
    with pytest.raises(ConfigError):
        definition_from_json(
            {
                "id": "console.cmd.bad3",
                "title": "Bad",
                "shell": "cmd",
                "params": [{"name": "host", "type": "string"}],
                "argv": ["ping.exe", "prefix-{host}"],
            }
        )
    # PowerShell direct {param} string interpolation rejected (must use $env:MM_PARAM_*)
    with pytest.raises(ConfigError):
        definition_from_json(
            {
                "id": "console.ps.bad4",
                "title": "Bad",
                "shell": "powershell",
                "params": [{"name": "svc", "type": "string"}],
                "script": "Get-Service -Name {svc}",
            }
        )


def test_load_extra_commands_example_and_permission_enforcement(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    data_dir.mkdir(mode=0o700)
    dest = data_dir / "commands.json"
    shutil.copyfile("packaging/commands.example.json", dest)
    os.chmod(dest, 0o600)

    registry = build_builtin_registry()
    added = load_extra_commands(dest, registry)
    assert added == 2
    assert "console.cmd.arp_table" in registry
    assert "console.ps.firewall_profiles" in registry

    # Group/world-readable or writable commands.json is refused
    os.chmod(dest, 0o644)
    with pytest.raises(ConfigError):
        load_extra_commands(dest, build_builtin_registry())


def test_native_operations_and_process_protection() -> None:
    ctx = OperationContext(config=AppConfig())
    info = system_info({}, ctx)
    assert info.ok
    assert "Computer name" in info.data

    net = interfaces({}, ctx)
    assert net.ok

    resolved = dns_lookup({"host": "localhost"}, ctx)
    assert resolved.ok

    vols = volumes({}, ctx)
    assert vols.ok

    procs = list_processes({"sort_by": "memory", "limit": 5}, ctx)
    assert procs.ok
    assert len(procs.data) <= 5

    # System PIDs, service's own PID, Windows core processes and custom kiosk shell are protected
    with pytest.raises(InvalidParamsError):
        kill_process({"pid": 4}, ctx)
    with pytest.raises(ExecutionError):
        kill_process({"pid": os.getpid()}, ctx)
    assert _is_protected("lsass.exe", r"C:\Windows\System32\lsass.exe", "")
    assert _is_protected("KioskMaintenanceService.exe", "", "")
    assert _is_protected("CustomKioskApp.exe", r"C:\Kiosk\CustomKioskApp.exe", r"C:\Kiosk\CustomKioskApp.exe")


def test_hotkey_spec_parsing_and_ui_process_command() -> None:
    spec = HotkeySpec.parse("Ctrl+Alt+M")
    assert str(spec) == "Ctrl+Alt+M"
    flags, vk = spec.win32_flags()
    assert flags == (MOD_CONTROL | MOD_ALT | MOD_NOREPEAT)
    assert vk == ord("M")

    f12 = HotkeySpec.parse("control + shift + f12")
    assert str(f12) == "Ctrl+Shift+F12"
    assert f12.virtual_key() == 0x7B

    with pytest.raises(HotkeyError):
        HotkeySpec.parse("M")
    with pytest.raises(HotkeyError):
        HotkeySpec.parse("Hyper+M")
    with pytest.raises(HotkeyError):
        HotkeySpec.parse("Ctrl+UnknownKey")

    mgr = UiProcessManager(["custom-ui", "--flag"])
    assert mgr.command == ["custom-ui", "--flag"]
