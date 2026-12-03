"""Hidden window that receives "activate" messages from the launcher.

The launcher starts the UI on the hotkey; if the UI is already running it posts
a registered window message instead of starting a second instance. The message
is received by this message-only window, which is pumped by Qt's event loop.
"""

from __future__ import annotations

from PySide6.QtCore import QObject, Signal

from core.version import UI_WINDOW_CLASS
from core.win32_utils import is_windows

HWND_MESSAGE = -3
ACTIVATE_MESSAGE_NAME = "KioskMaintenanceActivate"


class ActivationBridge(QObject):
    """Emits :attr:`activated` when the launcher asks the UI to come forward."""

    activated = Signal()

    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._hwnd: int | None = None
        self._message = 0
        if not is_windows():
            return
        import win32api
        import win32gui

        self._message = win32gui.RegisterWindowMessage(ACTIVATE_MESSAGE_NAME)
        window_class = win32gui.WNDCLASS()
        window_class.lpfnWndProc = self._wndproc
        window_class.hInstance = win32api.GetModuleHandle(None)
        window_class.lpszClassName = UI_WINDOW_CLASS
        try:
            win32gui.RegisterClass(window_class)
        except Exception:  # noqa: BLE001 - the class may already exist in this process
            pass
        self._hwnd = win32gui.CreateWindow(
            UI_WINDOW_CLASS,
            "",
            0,
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            0,
            win32api.GetModuleHandle(None),
            None,
        )

    def _wndproc(self, hwnd: int, message: int, wparam: int, lparam: int) -> int:
        import win32gui

        if message == self._message:
            self.activated.emit()
            return 0
        return win32gui.DefWindowProc(hwnd, message, wparam, lparam)

    def close(self) -> None:
        if self._hwnd is None:
            return
        import win32api
        import win32gui

        try:
            win32gui.DestroyWindow(self._hwnd)
        except Exception:  # noqa: BLE001 - best effort
            pass
        try:
            win32gui.UnregisterClass(UI_WINDOW_CLASS, win32api.GetModuleHandle(None))
        except Exception:  # noqa: BLE001 - best effort
            pass
        self._hwnd = None


def activate_running_instance() -> bool:
    """Ask an already running UI instance to come to the front."""

    if not is_windows():
        return False
    import win32gui

    hwnd = win32gui.FindWindow(UI_WINDOW_CLASS, None)
    if not hwnd:
        return False
    message = win32gui.RegisterWindowMessage(ACTIVATE_MESSAGE_NAME)
    win32gui.PostMessage(hwnd, message, 0, 0)
    return True
