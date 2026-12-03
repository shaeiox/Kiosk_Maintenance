"""UI-side facade over the IPC client.

Holds the current session snapshot and the action catalogue so that the
windows and panels only deal with plain data. Every method here may block on
the named pipe and must therefore be called from a worker thread
(:func:`ui.async_task.run_async`).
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
        self.session: SessionInfo | None = None
        self._catalog: dict[str, dict[str, Any]] = {}

    # -- session ----------------------------------------------------------- #
    def login(self, username: str, password: str) -> SessionInfo:
        self.ipc.connect()
        session = self.ipc.login(username, password)
        self.session = session
        self._catalog = {entry["id"]: entry for entry in self.ipc.catalog()}
        return session

    def logout(self) -> None:
        try:
            self.ipc.logout()
        finally:
            self.session = None
            self._catalog = {}

    def close(self) -> None:
        with contextlib.suppress(Exception):
            self.ipc.close()
        self.session = None
        self._catalog = {}

    def refresh_status(self) -> SessionInfo:
        session = self.ipc.status()
        self.session = session
        return session

    def elevate(self, password: str) -> SessionInfo:
        session = self.ipc.elevate(password)
        self.session = session
        return session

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
        result = self.ipc.execute(action_id, params, confirm=confirm, timeout=timeout)
        self.session = self.ipc.session
        return result
