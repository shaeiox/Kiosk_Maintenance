"""Starting or activating the maintenance UI process.

The launcher stays tiny (no GUI toolkit loaded) and only starts the UI when the
hotkey is pressed. While the UI is already running the launcher merely asks it
to come to the foreground, which guarantees that a second instance is never
created and that the hotkey keeps working after the UI is closed.
"""

from __future__ import annotations

import logging
import os
import subprocess
import sys
from pathlib import Path

from core import paths
from core.exceptions import UnsupportedPlatformError
from core.version import UI_MUTEX, UI_WINDOW_CLASS

ACTIVATE_MESSAGE_NAME = "KioskMaintenanceActivate"
SYNCHRONIZE = 0x00100000
ERROR_FILE_NOT_FOUND = 2
CREATE_NEW_PROCESS_GROUP = 0x00000200
CREATE_NO_WINDOW = 0x08000000
UI_EXECUTABLE_NAME = "KioskMaintenanceUI.exe"

_LOGGER = logging.getLogger(__name__)


def default_ui_command() -> list[str]:
    """Command line that starts the UI from a source checkout or a frozen build."""

    if getattr(sys, "frozen", False):
        return [str(Path(sys.executable).with_name(UI_EXECUTABLE_NAME))]
    return [sys.executable, "-m", "ui.app"]


class UiProcessManager:
    """Brings the maintenance UI to the front, starting it when necessary."""

    def __init__(
        self, ui_command: tuple[str, ...] | list[str] | None = None, logger: logging.Logger | None = None
    ) -> None:
        self._command = list(ui_command) if ui_command else default_ui_command()
        self._log = logger or _LOGGER

    @property
    def command(self) -> list[str]:
        return list(self._command)

    def activate_or_launch(self) -> None:
        try:
            import win32gui
            import win32process
        except ImportError as exc:  # pragma: no cover - Windows only
            raise UnsupportedPlatformError("the launcher requires pywin32 on Windows") from exc

        if self._ui_is_running():
            hwnd = win32gui.FindWindow(UI_WINDOW_CLASS, None)
            if hwnd:
                _thread_id, pid = win32process.GetWindowThreadProcessId(hwnd)
                self._allow_foreground(pid)
                message = win32gui.RegisterWindowMessage(ACTIVATE_MESSAGE_NAME)
                win32gui.PostMessage(hwnd, message, 0, 0)
                self._log.info("activated the running maintenance UI (pid %s)", pid)
            else:
                self._log.info("the maintenance UI is starting; ignoring the hotkey for now")
            return
        self._launch()

    # -- internals --------------------------------------------------------- #
    def _ui_is_running(self) -> bool:
        import pywintypes
        import win32api
        import win32event

        try:
            handle = win32event.OpenMutex(SYNCHRONIZE, False, UI_MUTEX)
        except pywintypes.error as exc:
            if exc.winerror == ERROR_FILE_NOT_FOUND:
                return False
            self._log.warning(
                "cannot query the UI mutex (winerror %s); assuming it is not running", exc.winerror
            )
            return False
        win32api.CloseHandle(handle)
        return True

    def _launch(self) -> None:
        command = list(self._command)
        environment = dict(os.environ)
        cwd: str | None = None
        if not getattr(sys, "frozen", False):
            root = str(paths.project_root())
            cwd = root
            existing = environment.get("PYTHONPATH", "")
            environment["PYTHONPATH"] = root + (os.pathsep + existing if existing else "")
        self._log.info("starting the maintenance UI: %s", " ".join(command))
        try:
            process = subprocess.Popen(  # noqa: S603 - fixed command line
                command,
                cwd=cwd,
                env=environment,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW,
                close_fds=True,
            )
        except OSError as exc:
            self._log.error("cannot start the maintenance UI: %s", exc)
            return
        self._allow_foreground(process.pid)

    def _allow_foreground(self, pid: int) -> None:
        import ctypes

        try:
            ctypes.windll.user32.AllowSetForegroundWindow(int(pid))  # type: ignore[attr-defined]
        except Exception as exc:  # noqa: BLE001 - best effort
            self._log.debug("AllowSetForegroundWindow(%s): %s", pid, exc)
