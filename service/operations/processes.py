"""Process inventory and termination.

Termination is a privileged operation. It refuses to touch the processes that
Windows needs to stay alive, the maintenance service itself, the kiosk shell
application and the maintenance launcher/UI, so that a mistaken click cannot
take the device out of service (acceptance criterion 10).
"""

from __future__ import annotations

import os
import time
from datetime import datetime
from typing import Any

import psutil

from core.exceptions import ExecutionError, InvalidParamsError
from core.models import ActionResult
from service.operations.base import OperationContext, human_bytes, table_result

#: Processes that must never be terminated from the maintenance console.
PROTECTED_PROCESS_NAMES = frozenset(
    {
        "system",
        "registry",
        "memcompression",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "services.exe",
        "lsass.exe",
        "winlogon.exe",
        "fontdrvhost.exe",
        "kioskmaintenancelauncher.exe",
        "kioskmaintenanceui.exe",
        "kioskmaintenanceservice.exe",
    }
)

_WINLOGON_KEY = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
_CPU_SAMPLE_SECONDS = 0.15
_SORT_KEYS = {"memory": "Memory", "cpu": "CPU %", "name": "Name", "pid": "PID"}


def _kiosk_shell_executable() -> str:
    """Return the executable configured as the Winlogon shell (empty if unknown)."""

    if os.name != "nt":
        return ""
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _WINLOGON_KEY) as key:
            value, _kind = winreg.QueryValueEx(key, "Shell")
    except OSError:
        return ""
    if not isinstance(value, str) or not value.strip():
        return ""
    text = value.strip()
    if text.startswith('"'):
        end = text.find('"', 1)
        return text[1:end] if end > 1 else text.strip('"')
    return text.split(" ", 1)[0]


def _describe(process: psutil.Process) -> dict[str, Any] | None:
    try:
        with process.oneshot():
            name = process.name()
            memory = process.memory_info().rss
            threads = process.num_threads()
            cpu = process.cpu_percent(interval=None)
            status = process.status()
            created = process.create_time()
            try:
                user = process.username()
            except (psutil.AccessDenied, OSError):
                user = "-"
            try:
                exe = process.exe()
            except (psutil.AccessDenied, OSError):
                exe = "-"
        return {
            "PID": process.pid,
            "Name": name,
            "User": user or "-",
            "CPU %": round(cpu, 1),
            "Memory": human_bytes(memory),
            "_memory": memory,
            "Threads": threads,
            "Started": datetime.fromtimestamp(created).isoformat(timespec="seconds"),
            "Status": status,
            "Path": exe or "-",
        }
    except (psutil.NoSuchProcess, psutil.ZombieProcess, psutil.AccessDenied, OSError):
        return None


def list_processes(params: dict[str, Any], ctx: OperationContext) -> ActionResult:
    """List running processes sorted by the requested key."""

    sort_by = params.get("sort_by", "memory")
    limit = int(params.get("limit", 100))
    processes = list(psutil.process_iter())
    for process in processes:  # prime the CPU counters
        try:
            process.cpu_percent(interval=None)
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            continue
    time.sleep(_CPU_SAMPLE_SECONDS)
    rows = [row for row in (_describe(p) for p in processes) if row is not None]
    column = _SORT_KEYS.get(sort_by, "Memory")
    if column == "Memory":
        rows.sort(key=lambda row: row["_memory"], reverse=True)
    elif column == "CPU %":
        rows.sort(key=lambda row: row["CPU %"], reverse=True)
    else:
        rows.sort(key=lambda row: row[column])
    rows = rows[:limit]
    for row in rows:
        row.pop("_memory", None)
    columns = ["PID", "Name", "User", "CPU %", "Memory", "Threads", "Started", "Status", "Path"]
    return table_result("processes.list", columns, rows)


def _is_protected(name: str, exe: str, shell_exe: str) -> bool:
    lowered = name.lower()
    if lowered in PROTECTED_PROCESS_NAMES:
        return True
    if shell_exe:
        if exe and exe.lower() == shell_exe.lower():
            return True
        if lowered == os.path.basename(shell_exe).lower():
            return True
    return False


def kill_process(params: dict[str, Any], ctx: OperationContext) -> ActionResult:
    """Terminate one process after checking the protection list."""

    pid = int(params["pid"])
    if pid <= 4:
        raise InvalidParamsError("refusing to terminate a system process id")
    if pid == os.getpid():
        raise ExecutionError("refusing to terminate the maintenance service process")
    try:
        process = psutil.Process(pid)
        name = process.name()
        try:
            exe = process.exe()
        except (psutil.AccessDenied, OSError):
            exe = ""
    except psutil.NoSuchProcess as exc:
        raise InvalidParamsError(f"process {pid} does not exist") from exc
    except psutil.AccessDenied as exc:
        raise ExecutionError(f"access denied for process {pid}") from exc

    if _is_protected(name, exe, _kiosk_shell_executable()):
        raise ExecutionError(f"refusing to terminate the protected process {name!r} (pid {pid})")

    try:
        process.terminate()
        try:
            process.wait(timeout=5)
            outcome = "terminated"
        except psutil.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
            outcome = "killed (did not exit after terminate)"
    except psutil.NoSuchProcess:
        outcome = "already exited"
    except psutil.AccessDenied as exc:
        raise ExecutionError(f"access denied while terminating pid {pid}") from exc
    return ActionResult(
        action_id="processes.kill",
        ok=True,
        stdout=f"Process {name} (pid {pid}): {outcome}.\n",
        data={"PID": pid, "Name": name, "Result": outcome},
    )
