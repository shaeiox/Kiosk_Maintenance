"""Windows service management.

Listing is read-only. Start, stop and restart are privileged operations that
run inside the service process (LocalSystem) and refuse to touch driver
services or the maintenance service itself.
"""

from __future__ import annotations

import time
from typing import Any

from core.exceptions import ExecutionError, InvalidParamsError
from core.models import ActionResult
from service.operations.base import OperationContext, require_windows, table_result

SERVICE_STOPPED = 1
SERVICE_START_PENDING = 2
SERVICE_STOP_PENDING = 3
SERVICE_RUNNING = 4
SERVICE_CONTINUE_PENDING = 5
SERVICE_PAUSE_PENDING = 6
SERVICE_PAUSED = 7

_STATE_NAMES = {
    SERVICE_STOPPED: "stopped",
    SERVICE_START_PENDING: "start_pending",
    SERVICE_STOP_PENDING: "stop_pending",
    SERVICE_RUNNING: "running",
    SERVICE_CONTINUE_PENDING: "continue_pending",
    SERVICE_PAUSE_PENDING: "pause_pending",
    SERVICE_PAUSED: "paused",
}

_WIN32_SERVICE_TYPES = (0x10, 0x20)  # OWN_PROCESS, SHARE_PROCESS
_ERROR_SERVICE_ALREADY_RUNNING = 1056
_ERROR_SERVICE_NOT_ACTIVE = 1062
_WAIT_TIMEOUT_SECONDS = 30.0


def _state_name(state: int) -> str:
    return _STATE_NAMES.get(state, f"unknown({state})")


def list_services(params: dict[str, Any], ctx: OperationContext) -> ActionResult:
    """List Windows services with their state and start type."""

    require_windows(ctx, "service management")
    import psutil

    rows: list[dict[str, Any]] = []
    try:
        iterator = psutil.win_service_iter()
    except AttributeError as exc:  # pragma: no cover - very old psutil
        raise ExecutionError("the installed psutil version cannot enumerate services") from exc
    for service in iterator:
        try:
            info = service.as_dict()
        except Exception:  # noqa: BLE001 - a service may disappear while enumerating
            continue
        name = info.get("name") or ""
        rows.append(
            {
                "Name": name,
                "Display name": info.get("display_name") or name,
                "State": info.get("status") or "-",
                "Start type": info.get("start_type") or "-",
                "PID": info.get("pid") or "-",
                "Account": info.get("username") or "-",
                "Protected": "yes" if name.lower() == ctx.service_name.lower() else "",
            }
        )
    rows.sort(key=lambda row: str(row["Display name"]).lower())
    columns = ["Name", "Display name", "State", "Start type", "PID", "Account", "Protected"]
    return table_result("services.list", columns, rows)


def _open_service(name: str, access: int) -> tuple[Any, Any]:
    import win32service

    manager = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
    try:
        handle = win32service.OpenService(manager, name, access)
    finally:
        win32service.CloseServiceHandle(manager)
    return win32service, handle


def _query_state(win32service: Any, handle: Any) -> int:
    return int(win32service.QueryServiceStatusEx(handle)["CurrentState"])


def _wait_for_state(win32service: Any, handle: Any, wanted: int) -> bool:
    deadline = time.monotonic() + _WAIT_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        if _query_state(win32service, handle) == wanted:
            return True
        time.sleep(0.5)
    return _query_state(win32service, handle) == wanted


def _guard(name: str, ctx: OperationContext) -> None:
    if name.lower() == ctx.service_name.lower():
        raise ExecutionError("the maintenance service cannot be controlled from its own console")


def _check_type(win32service: Any, handle: Any) -> None:
    config = win32service.QueryServiceConfig(handle)
    service_type = int(config[0]) & 0xFF
    if service_type not in _WIN32_SERVICE_TYPES:
        raise ExecutionError("refusing to control a driver or non-Win32 service")


def start_service(params: dict[str, Any], ctx: OperationContext) -> ActionResult:
    return _control(params, ctx, "services.start", "start")


def stop_service(params: dict[str, Any], ctx: OperationContext) -> ActionResult:
    return _control(params, ctx, "services.stop", "stop")


def restart_service(params: dict[str, Any], ctx: OperationContext) -> ActionResult:
    return _control(params, ctx, "services.restart", "restart")


def _control(params: dict[str, Any], ctx: OperationContext, action_id: str, operation: str) -> ActionResult:
    require_windows(ctx, "service management")
    import pywintypes

    name = params["name"]
    _guard(name, ctx)
    # SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS | SERVICE_START | SERVICE_STOP
    access = 0x0001 | 0x0004 | 0x0010 | 0x0020
    try:
        win32service, handle = _open_service(name, access)
    except pywintypes.error as exc:
        if exc.winerror == 1060:  # ERROR_SERVICE_DOES_NOT_EXIST
            raise InvalidParamsError(f"service {name!r} does not exist") from exc
        raise ExecutionError(f"cannot open service {name!r} (winerror {exc.winerror})") from exc
    try:
        _check_type(win32service, handle)
        state = _query_state(win32service, handle)
        messages: list[str] = []
        if operation in ("stop", "restart") and state != SERVICE_STOPPED:
            try:
                win32service.ControlService(handle, win32service.SERVICE_CONTROL_STOP)
            except pywintypes.error as exc:
                if exc.winerror != _ERROR_SERVICE_NOT_ACTIVE:
                    raise ExecutionError(f"cannot stop service {name!r} (winerror {exc.winerror})") from exc
            if not _wait_for_state(win32service, handle, SERVICE_STOPPED):
                raise ExecutionError(f"service {name!r} did not stop within {_WAIT_TIMEOUT_SECONDS:.0f}s")
            messages.append("stopped")
        if operation in ("start", "restart") and _query_state(win32service, handle) != SERVICE_RUNNING:
            try:
                win32service.StartService(handle, None)
            except pywintypes.error as exc:
                if exc.winerror != _ERROR_SERVICE_ALREADY_RUNNING:
                    raise ExecutionError(f"cannot start service {name!r} (winerror {exc.winerror})") from exc
            if not _wait_for_state(win32service, handle, SERVICE_RUNNING):
                raise ExecutionError(f"service {name!r} did not start within {_WAIT_TIMEOUT_SECONDS:.0f}s")
            messages.append("started")
        final_state = _query_state(win32service, handle)
    finally:
        win32service.CloseServiceHandle(handle)
    summary = ", ".join(messages) if messages else "no change (already in the requested state)"
    return ActionResult(
        action_id=action_id,
        ok=True,
        stdout=f"Service {name}: {summary}. Current state: {_state_name(final_state)}.\n",
    )
