"""System information (read-only)."""

from __future__ import annotations

import os
import platform
import socket
import time
from datetime import UTC, datetime
from typing import Any

import psutil

from core.models import ActionResult
from service.operations.base import OperationContext, human_bytes, human_duration, kv_result

_REGISTRY_KEY = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
_CPU_KEY = r"HARDWARE\DESCRIPTION\System\CentralProcessor\0"


def _registry_values(key_path: str, names: list[str]) -> dict[str, str]:
    """Read string values from HKLM; returns an empty mapping off Windows."""

    if os.name != "nt":
        return {}
    import winreg

    values: dict[str, str] = {}
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as key:
            for name in names:
                try:
                    value, _kind = winreg.QueryValueEx(key, name)
                except OSError:
                    continue
                if isinstance(value, str):
                    values[name] = value
    except OSError:
        return values
    return values


def _windows_version() -> dict[str, str]:
    values = _registry_values(
        _REGISTRY_KEY,
        ["ProductName", "DisplayVersion", "CurrentBuild", "UBR", "EditionID", "BuildLabEx"],
    )
    build = values.get("CurrentBuild", "")
    if build and values.get("UBR"):
        build = f"{build}.{values['UBR']}"
    return {
        "product": values.get("ProductName", platform.system()),
        "display_version": values.get("DisplayVersion", ""),
        "build": build,
        "edition": values.get("EditionID", ""),
    }


def _cpu_model() -> str:
    values = _registry_values(_CPU_KEY, ["ProcessorNameString"])
    if values.get("ProcessorNameString"):
        return values["ProcessorNameString"].strip()
    return platform.processor() or platform.machine()


def system_info(params: dict[str, Any], ctx: OperationContext) -> ActionResult:
    """Collect a summary of the operating system and hardware."""

    memory = psutil.virtual_memory()
    boot_time = psutil.boot_time()
    uptime = max(0.0, time.time() - boot_time)
    data: dict[str, Any] = {
        "Computer name": socket.gethostname(),
        "Operating system": platform.system(),
        "OS version": platform.version(),
        "Architecture": platform.machine(),
        "CPU": _cpu_model(),
        "Logical processors": psutil.cpu_count(logical=True) or 0,
        "Physical cores": psutil.cpu_count(logical=False) or 0,
        "Total memory": human_bytes(memory.total),
        "Available memory": human_bytes(memory.available),
        "Memory used": f"{memory.percent:.1f}%",
        "Boot time": datetime.fromtimestamp(boot_time, tz=UTC).astimezone().isoformat(timespec="seconds"),
        "Uptime": human_duration(uptime),
        "Python": platform.python_version(),
    }
    if ctx.is_windows:
        version = _windows_version()
        data["Windows edition"] = version["edition"] or "-"
        data["Windows version"] = version["display_version"] or "-"
        data["Windows build"] = version["build"] or "-"
        data["Windows product"] = version["product"]
    try:
        data["Service account"] = psutil.Process().username()
    except Exception:  # noqa: BLE001 - username lookup is best effort
        data["Service account"] = "-"
    if ctx.config.service.allowed_accounts:
        data["Kiosk accounts"] = ", ".join(ctx.config.service.allowed_accounts)
    return kv_result("system.info", data)
