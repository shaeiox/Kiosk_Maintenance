"""UI-side facade over the IPC client.

Holds the current session snapshot and the action catalogue so that the
windows and panels only deal with plain data. Authentication, status and
execution calls block on IPC and belong in a worker (:func:`ui.async_task.run_async`).
close() and shutdown() instead interrupt I/O and are safe on the GUI thread.
"""

from __future__ import annotations

import contextlib
from collections.abc import Callable, Mapping
from typing import Any

from client.ipc_client import IpcClient
from core.models import SessionInfo
from core.transport import Transport

EXECUTE_MARGIN_SECONDS = 30


class MaintenanceClient:
    """Stateful helper shared by the login window, the dashboard and the panels."""

    def __init__(self, connect: Callable[[], Transport], *, read_timeout: float = 60.0) -> None:
        self.ipc = IpcClient(connect, read_timeout=read_timeout)
        self._catalog: dict[str, dict[str, Any]] = {}

    @property
    def session(self) -> SessionInfo | None:
        # One source of truth: a late worker cannot restore a cleared session.
        return self.ipc.session

    # -- session ----------------------------------------------------------- #
    def login(self, username: str, password: str) -> SessionInfo:
        self.ipc.connect()
        session = self.ipc.login(username, password)
        self._catalog = {entry["id"]: entry for entry in self.ipc.catalog()}
        return session

    def logout(self) -> None:
        try:
            self.ipc.logout()
        finally:
            self._catalog = {}

    def close(self) -> None:
        with contextlib.suppress(Exception):
            self.ipc.close()
        self._catalog = {}

    def shutdown(self) -> None:
        with contextlib.suppress(Exception):
            self.ipc.shutdown()
        self._catalog = {}

    def refresh_status(self) -> SessionInfo:
        return self.ipc.status()

    def elevate(self, password: str) -> SessionInfo:
        return self.ipc.elevate(password)

    # -- catalogue --------------------------------------------------------- #
    def action(self, action_id: str) -> dict[str, Any] | None:
        return self._catalog.get(action_id)

    def actions(self, category: str) -> list[dict[str, Any]]:
        return [entry for entry in self._catalog.values() if entry["category"] == category]

    # -- execution --------------------------------------------------------- #
    def execute(
        self, action_id: str, params: Mapping[str, Any] | None = None, *, confirm: bool = False
    ) -> dict[str, Any]:
        spec = self._catalog.get(action_id) or {}
        timeout = float(spec.get("timeout", 60)) + EXECUTE_MARGIN_SECONDS
        return self.ipc.execute(action_id, params, confirm=confirm, timeout=timeout)

    def console(
        self,
        command: str,
        *,
        shell: str = "powershell",
        cwd: str | None = None,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        if timeout is None:
            timeout = float(self.ipc.console_settings.get("timeout_seconds", 60.0))
        return self.ipc.console(
            command,
            shell=shell,
            cwd=cwd,
            command_timeout=timeout,
            timeout=timeout + EXECUTE_MARGIN_SECONDS,
        )
