"""Execute the shipped shortcut updater with real PowerShell when available.

Prefer Windows PowerShell (5.1 on the target kiosks), otherwise use pwsh. The
functional cases are skipped when neither runtime exists; no mocks can verify
PSCustomObject or UTF-8 file replacement semantics reliably.
"""

from __future__ import annotations

import copy
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from core.config import AppConfig
from launcher.hotkey import HotkeySpec

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "packaging" / "setshortcut.ps1"
POWERSHELL = shutil.which("powershell") or shutil.which("pwsh")
requires_powershell = pytest.mark.skipif(POWERSHELL is None, reason="requires Windows PowerShell or pwsh")


def invoke(config_path: Path, *arguments: str) -> subprocess.CompletedProcess:
    assert POWERSHELL is not None
    return subprocess.run(  # noqa: S603 - checked-in script with a temporary test configuration
        [
            POWERSHELL,
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(SCRIPT),
            "-ConfigPath",
            str(config_path),
            *arguments,
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )


def test_shortcut_helper_ships_in_release_bundle() -> None:
    assert SCRIPT.is_file()
    build = (ROOT / "packaging" / "build.ps1").read_text(encoding="utf-8")
    assert '"packaging\\setshortcut.ps1"' in build


@requires_powershell
@pytest.mark.parametrize("launcher", [None, {}, {"hotkey": "Ctrl+Alt+M"}, {"retry_interval_seconds": 5}])
def test_shortcut_adds_missing_properties_and_preserves_settings(
    tmp_path: Path, launcher: dict | None
) -> None:
    config_path = tmp_path / "client config.json"
    config = {
        "launcher": launcher,
        "service": {"pipe_name": "CustomPipe", "allowed_accounts": [r"TEST\KioskUser"]},
        "ui": {"restore_focus_title": "Kiosk \u0633\u0644\u0627\u0645"},
    }
    if launcher is not None:
        launcher["ui_command"] = [
            r"C:\Program Files\KioskMaintenance\KioskMaintenanceUI.exe",
            "--config",
            "x",
        ]
    original = ("\ufeff" + json.dumps(config, ensure_ascii=False)).encode("utf-8")
    config_path.write_bytes(original)
    expected = copy.deepcopy(config)
    expected["launcher"] = dict(launcher or {}, hotkey="Ctrl+Alt+Backspace")

    result = invoke(config_path)
    assert result.returncode == 0, result.stdout + result.stderr
    assert not config_path.read_bytes().startswith(b"\xef\xbb\xbf")
    updated = json.loads(config_path.read_text(encoding="utf-8"))
    assert updated == expected
    assert HotkeySpec.parse(AppConfig.from_dict(updated).launcher.hotkey).virtual_key() == 0x08
    backups = list(tmp_path.glob("client config.json.bak-*"))
    assert len(backups) == 1
    assert backups[0].read_bytes() == original
    assert not list(tmp_path.glob("*.tmp-*"))


@requires_powershell
def test_shortcut_creates_missing_launcher_and_can_run_twice(tmp_path: Path) -> None:
    config_path = tmp_path / "config.json"
    config_path.write_text("{}", encoding="utf-8")
    for hotkey in ("Ctrl+Alt+Backspace", "Ctrl+Alt+M"):
        result = invoke(config_path, "-Hotkey", hotkey)
        assert result.returncode == 0, result.stdout + result.stderr
        assert json.loads(config_path.read_text(encoding="utf-8")) == {"launcher": {"hotkey": hotkey}}
    assert len(list(tmp_path.glob("config.json.bak-*"))) == 2


@requires_powershell
@pytest.mark.parametrize(
    "contents", ["", "null", "[]", "[{}]", '"text"', "42", "{bad", '{"launcher": []}', '{"launcher": "text"}']
)
def test_shortcut_rejects_bad_structure_without_writing(tmp_path: Path, contents: str) -> None:
    config_path = tmp_path / "config.json"
    config_path.write_text(contents, encoding="utf-8")
    original = config_path.read_bytes()
    result = invoke(config_path)
    assert result.returncode != 0
    assert config_path.read_bytes() == original
    assert list(tmp_path.iterdir()) == [config_path]


@requires_powershell
def test_shortcut_whatif_and_invalid_key_do_not_write(tmp_path: Path) -> None:
    config_path = tmp_path / "config.json"
    config_path.write_text('{"launcher": {}}', encoding="utf-8")
    original = config_path.read_bytes()
    preview = invoke(config_path, "-WhatIf")
    assert preview.returncode == 0, preview.stdout + preview.stderr
    invalid = invoke(config_path, "-Hotkey", "not a shortcut")
    assert invalid.returncode != 0
    assert config_path.read_bytes() == original
    assert list(tmp_path.iterdir()) == [config_path]


@requires_powershell
def test_shortcut_does_not_create_missing_config(tmp_path: Path) -> None:
    result = invoke(tmp_path / "config.json")
    assert result.returncode != 0
    assert list(tmp_path.iterdir()) == []
