"""Power management (privileged).

Shutdown and restart are scheduled with a short delay so that the operator can
still abort them from the dashboard. Every action here is Windows-only and runs
with the service's privileges, never the UI's.
"""

from __future__ import annotations

from typing import Any

from core.exceptions import ExecutionError
from core.models import ActionResult
from service.operations.base import OperationContext, require_windows

SHUTDOWN_DELAY_SECONDS = 5
SHUTDOWN_MESSAGE = "Maintenance Mode: requested by an authorised operator."
ERROR_SHUTDOWN_IN_PROGRESS = 1190
ERROR_NO_SHUTDOWN_IN_PROGRESS = 1116


def _initiate(ctx: OperationContext, action_id: str, reboot: bool) -> ActionResult:
    require_windows(ctx, "power management")
    import pywintypes
    import win32api

    try:
        win32api.InitiateSystemShutdown(None, SHUTDOWN_MESSAGE, SHUTDOWN_DELAY_SECONDS, True, reboot)
    except pywintypes.error as exc:
        if exc.winerror == ERROR_SHUTDOWN_IN_PROGRESS:
            raise ExecutionError("a shutdown or restart is already in progress") from exc
        raise ExecutionError(f"cannot schedule the power action (winerror {exc.winerror})") from exc
    what = "restart" if reboot else "shutdown"
    return ActionResult(
        action_id=action_id,
        ok=True,
        stdout=f"The system will {what} in {SHUTDOWN_DELAY_SECONDS} seconds.\n",
    )


def restart(params: dict[str, Any], ctx: OperationContext) -> ActionResult:
    return _initiate(ctx, "power.restart", reboot=True)


def shutdown(params: dict[str, Any], ctx: OperationContext) -> ActionResult:
    return _initiate(ctx, "power.shutdown", reboot=False)


def cancel_shutdown(params: dict[str, Any], ctx: OperationContext) -> ActionResult:
    require_windows(ctx, "power management")
    import pywintypes
    import win32api

    try:
        win32api.AbortSystemShutdown(None)
    except pywintypes.error as exc:
        if exc.winerror == ERROR_NO_SHUTDOWN_IN_PROGRESS:
            return ActionResult(
                action_id="power.cancel_shutdown",
                ok=True,
                stdout="No shutdown or restart was in progress.\n",
            )
        raise ExecutionError(f"cannot abort the power action (winerror {exc.winerror})") from exc
    return ActionResult(
        action_id="power.cancel_shutdown", ok=True, stdout="The pending power action was cancelled.\n"
    )


def sleep(params: dict[str, Any], ctx: OperationContext) -> ActionResult:
    require_windows(ctx, "power management")
    import ctypes

    try:
        result = ctypes.windll.powrprof.SetSuspendState(0, 1, 0)  # type: ignore[attr-defined]
    except (AttributeError, OSError) as exc:
        raise ExecutionError("the suspend API is not available") from exc
    if not result:
        raise ExecutionError("the system refused to enter sleep mode")
    return ActionResult(action_id="power.sleep", ok=True, stdout="The system is entering sleep mode.\n")
