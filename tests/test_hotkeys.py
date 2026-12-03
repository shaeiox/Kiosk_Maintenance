"""Configuration-to-Win32 hotkey mapping, without needing a Windows desktop."""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from core.config import AppConfig, load_config, save_config
from launcher.hotkey import HOTKEY_ID, MOD_ALT, MOD_CONTROL, MOD_NOREPEAT, HotkeyListener, HotkeySpec


@pytest.mark.parametrize("shortcut", ["Ctrl+Alt+Backspace", "ctrl+alt+backspace", "Control+Alt+BACKSPACE"])
def test_backspace_configuration_round_trip(tmp_path: Path, shortcut: str) -> None:
    config = AppConfig.from_dict({"launcher": {"hotkey": shortcut}})
    path = tmp_path / "client.config.json"
    save_config(config, path)

    spec = HotkeySpec.parse(load_config(path).launcher.hotkey)
    assert str(spec) == "Ctrl+Alt+BACKSPACE"
    assert spec.win32_flags() == (MOD_CONTROL | MOD_ALT | MOD_NOREPEAT, 0x08)
    assert spec.virtual_key() != HotkeySpec.parse("Ctrl+Alt+Delete").virtual_key()


def test_backspace_registration_and_cleanup(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple] = []
    monkeypatch.setitem(sys.modules, "pywintypes", SimpleNamespace(error=OSError))
    monkeypatch.setitem(
        sys.modules,
        "win32gui",
        SimpleNamespace(
            RegisterHotKey=lambda *args: calls.append(("register", *args)),
            UnregisterHotKey=lambda *args: calls.append(("unregister", *args)),
        ),
    )
    listener = HotkeyListener(HotkeySpec.parse("Ctrl+Alt+Backspace"), lambda: None)
    listener._hwnd = 42  # Simulated message-only window handle.

    assert listener._try_register()
    assert listener._registered
    assert calls == [("register", 42, HOTKEY_ID, MOD_CONTROL | MOD_ALT | MOD_NOREPEAT, 0x08)]

    listener._unregister()
    assert not listener._registered
    assert calls[-1] == ("unregister", 42, HOTKEY_ID)


def test_default_shortcut_is_unchanged() -> None:
    spec = HotkeySpec.parse(AppConfig().launcher.hotkey)
    assert str(spec) == "Ctrl+Alt+M"
    assert spec.win32_flags() == (MOD_CONTROL | MOD_ALT | MOD_NOREPEAT, ord("M"))
