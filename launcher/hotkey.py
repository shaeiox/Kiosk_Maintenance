"""Global hotkey registration through the Windows API (FR-01).

``HotkeySpec`` parses and validates the configured shortcut; ``HotkeyListener``
creates a message-only window, registers the hotkey with ``RegisterHotKey`` and
runs a blocking message loop. When the hotkey is already taken by another
application the failure is logged and the registration is retried, because the
conflict is often temporary (for example while another tool is starting).
"""

from __future__ import annotations

import logging
import re
import threading
from collections.abc import Callable
from dataclasses import dataclass

from core.exceptions import MaintenanceError, UnsupportedPlatformError

MOD_ALT = 0x0001
MOD_CONTROL = 0x0002
MOD_SHIFT = 0x0004
MOD_WIN = 0x0008
MOD_NOREPEAT = 0x4000

WM_CLOSE = 0x0010
WM_DESTROY = 0x0002
WM_HOTKEY = 0x0312
HWND_MESSAGE = -3
HOTKEY_ID = 0x4D4D
WINDOW_CLASS = "KioskMaintenanceHotkeyWindow"
ERROR_HOTKEY_ALREADY_REGISTERED = 1409

_MODIFIER_FLAGS = {"ctrl": MOD_CONTROL, "alt": MOD_ALT, "shift": MOD_SHIFT, "win": MOD_WIN}
_MODIFIER_ALIASES = {"control": "ctrl", "ctl": "ctrl", "windows": "win", "super": "win"}
_NAMED_KEYS = {
    "BACKSPACE": 0x08,  # VK_BACK (distinct from VK_DELETE)
    "SPACE": 0x20,
    "TAB": 0x09,
    "ENTER": 0x0D,
    "ESC": 0x1B,
    "INSERT": 0x2D,
    "DELETE": 0x2E,
    "HOME": 0x24,
    "END": 0x23,
    "PAGEUP": 0x21,
    "PAGEDOWN": 0x22,
    "LEFT": 0x25,
    "UP": 0x26,
    "RIGHT": 0x27,
    "DOWN": 0x28,
}
_FUNCTION_KEY_RE = re.compile(r"^F([1-9]|1\d|2[0-4])$")
_LOGGER = logging.getLogger(__name__)


class HotkeyError(MaintenanceError):
    """The hotkey could not be parsed or registered."""


@dataclass(frozen=True)
class HotkeySpec:
    """A validated global shortcut such as ``Ctrl+Alt+M``."""

    modifiers: frozenset[str]
    key: str

    @classmethod
    def parse(cls, text: str) -> HotkeySpec:
        if not isinstance(text, str) or not text.strip():
            raise HotkeyError("the hotkey must be a non-empty string")
        parts = [part.strip() for part in text.split("+") if part.strip()]
        if len(parts) < 2:
            raise HotkeyError(f"invalid hotkey {text!r}: expected MODIFIER+KEY")
        *raw_modifiers, key = parts
        modifiers: set[str] = set()
        for raw in raw_modifiers:
            name = _MODIFIER_ALIASES.get(raw.lower(), raw.lower())
            if name not in _MODIFIER_FLAGS:
                raise HotkeyError(f"invalid hotkey {text!r}: unknown modifier {raw!r}")
            modifiers.add(name)
        spec = cls(frozenset(modifiers), key.upper())
        spec.virtual_key()  # validate the key eagerly
        return spec

    def virtual_key(self) -> int:
        key = self.key.upper()
        if len(key) == 1 and (key.isalpha() or key.isdigit()):
            return ord(key)
        if key in _NAMED_KEYS:
            return _NAMED_KEYS[key]
        match = _FUNCTION_KEY_RE.match(key)
        if match:
            return 0x70 + int(match.group(1)) - 1
        raise HotkeyError(f"unsupported hotkey key: {self.key!r}")

    def win32_flags(self) -> tuple[int, int]:
        flags = 0
        for name in self.modifiers:
            flags |= _MODIFIER_FLAGS[name]
        return flags | MOD_NOREPEAT, self.virtual_key()

    def __str__(self) -> str:
        order = [name for name in ("ctrl", "alt", "shift", "win") if name in self.modifiers]
        pretty = {"ctrl": "Ctrl", "alt": "Alt", "shift": "Shift", "win": "Win"}
        return "+".join([pretty[name] for name in order] + [self.key])


class HotkeyListener:
    """Owns the message-only window and the hotkey registration."""

    def __init__(
        self,
        spec: HotkeySpec,
        on_pressed: Callable[[], None],
        *,
        retry_interval: float = 30.0,
        logger: logging.Logger | None = None,
    ) -> None:
        self.spec = spec
        self._on_pressed = on_pressed
        self._retry_interval = max(1.0, float(retry_interval))
        self._log = logger or _LOGGER
        self._hwnd: int | None = None
        self._registered = False
        self._attempts = 0

    # -- public API -------------------------------------------------------- #
    def run(self, stop_event: threading.Event) -> None:
        """Register the hotkey and pump messages until ``stop_event`` is set."""

        try:
            import win32api
            import win32gui
        except ImportError as exc:  # pragma: no cover - Windows only
            raise UnsupportedPlatformError("global hotkeys require pywin32 on Windows") from exc

        self._hwnd = self._create_window(win32api, win32gui)
        watcher = threading.Thread(target=self._watch_stop, args=(stop_event,), daemon=True)
        watcher.start()
        try:
            while not stop_event.is_set():
                if not self._registered and not self._try_register():
                    if stop_event.wait(self._retry_interval):
                        break
                    continue
                try:
                    win32gui.PumpMessages()
                except Exception as exc:  # noqa: BLE001 - keep the daemon alive
                    self._log.error("the hotkey message loop failed: %s", exc)
                    if stop_event.wait(1.0):
                        break
        finally:
            self._unregister()
            self._destroy_window(win32gui)
            watcher.join(timeout=2)

    # -- internals --------------------------------------------------------- #
    def _create_window(self, win32api: object, win32gui: object) -> int:
        window_class = win32gui.WNDCLASS()
        window_class.lpfnWndProc = self._wndproc
        window_class.hInstance = win32api.GetModuleHandle(None)
        window_class.lpszClassName = WINDOW_CLASS
        try:
            win32gui.RegisterClass(window_class)
        except Exception as exc:  # noqa: BLE001 - already registered by a previous run
            self._log.debug("RegisterClass: %s", exc)
        return win32gui.CreateWindow(
            WINDOW_CLASS,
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

    def _destroy_window(self, win32gui: object) -> None:
        if self._hwnd is not None:
            try:
                win32gui.DestroyWindow(self._hwnd)  # type: ignore[attr-defined]
            except Exception as exc:  # noqa: BLE001 - best effort
                self._log.debug("DestroyWindow: %s", exc)
            try:
                import win32api

                win32gui.UnregisterClass(WINDOW_CLASS, win32api.GetModuleHandle(None))  # type: ignore[attr-defined]
            except Exception as exc:  # noqa: BLE001 - best effort
                self._log.debug("UnregisterClass: %s", exc)
            self._hwnd = None

    def _try_register(self) -> bool:
        import pywintypes
        import win32gui

        if self._hwnd is None:  # pragma: no cover - defensive
            return False
        flags, virtual_key = self.spec.win32_flags()
        try:
            win32gui.RegisterHotKey(self._hwnd, HOTKEY_ID, flags, virtual_key)
        except pywintypes.error as exc:
            self._attempts += 1
            if exc.winerror == ERROR_HOTKEY_ALREADY_REGISTERED:
                message = f"the hotkey {self.spec} is already registered by another application"
            else:
                message = f"cannot register the hotkey {self.spec} (winerror {exc.winerror})"
            if self._attempts == 1:
                self._log.error("%s; retrying every %.0f seconds", message, self._retry_interval)
            else:
                self._log.warning("%s (attempt %d)", message, self._attempts)
            return False
        self._registered = True
        self._attempts = 0
        self._log.info("hotkey %s registered", self.spec)
        return True

    def _unregister(self) -> None:
        if not self._registered or self._hwnd is None:
            return
        import win32gui

        try:
            win32gui.UnregisterHotKey(self._hwnd, HOTKEY_ID)
        except Exception as exc:  # noqa: BLE001 - best effort
            self._log.debug("UnregisterHotKey: %s", exc)
        self._registered = False

    def _watch_stop(self, stop_event: threading.Event) -> None:
        stop_event.wait()
        if self._hwnd is not None:
            import win32gui

            try:
                win32gui.PostMessage(self._hwnd, WM_CLOSE, 0, 0)
            except Exception:  # noqa: BLE001 - the window may already be gone
                pass

    def _wndproc(self, hwnd: int, message: int, wparam: int, lparam: int) -> int:
        import win32gui

        if message == WM_HOTKEY and wparam == HOTKEY_ID:
            try:
                self._on_pressed()
            except Exception as exc:  # noqa: BLE001 - never break the message loop
                self._log.exception("the hotkey handler failed: %s", exc)
            return 0
        if message == WM_CLOSE:
            win32gui.PostQuitMessage(0)
            return 0
        if message == WM_DESTROY:
            win32gui.PostQuitMessage(0)
            return 0
        return win32gui.DefWindowProc(hwnd, message, wparam, lparam)
