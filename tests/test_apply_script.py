"""Kiosk watchdog packaging, syntax and PowerShell process-coordination scenarios."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "packaging" / "applyAPP.ps1"
SCENARIOS = ROOT / "tests" / "fixtures" / "watchdog_scenario.ps1"
POWERSHELL = shutil.which("powershell") or shutil.which("pwsh")


def test_watchdog_ships_in_release_bundle() -> None:
    assert SCRIPT.is_file()
    build = (ROOT / "packaging" / "build.ps1").read_text(encoding="utf-8")
    assert '"packaging\\applyAPP.ps1"' in build


@pytest.mark.parametrize("script", [SCRIPT, SCENARIOS], ids=["watchdog", "scenario-harness"])
def test_watchdog_powershell_syntax(script: Path) -> None:
    # Optional cross-platform syntax check. Native scenarios below verify the
    # PowerShell runtime behavior; a grammar check alone cannot replace them.
    tree_sitter = pytest.importorskip("tree_sitter")
    grammar = pytest.importorskip("tree_sitter_powershell")
    parser = tree_sitter.Parser(tree_sitter.Language(grammar.language()))
    tree = parser.parse(script.read_bytes())
    assert not tree.root_node.has_error, f"PowerShell syntax error in {script.name}"


@pytest.mark.skipif(POWERSHELL is None, reason="requires Windows PowerShell 5.1 or pwsh")
@pytest.mark.parametrize(
    "scenario",
    [
        "startup",
        "already_running",
        "maintenance",
        "resume",
        "kiosk_exits_during_maintenance",
        "other_session",
        "keep_helper",
        "backoff",
        "missing_app",
        "helper_failure",
        "ui_launch_race",
        "protected_helper",
    ],
)
def test_watchdog_process_coordination(tmp_path: Path, scenario: str) -> None:
    assert POWERSHELL is not None
    # The harness dot-sources the watchdog and replaces all process operations
    # with doubles. Never start or stop real desktop/kiosk processes in tests.
    result = subprocess.run(  # noqa: S603 - fixed checked-in regression harness
        [
            POWERSHELL,
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(SCENARIOS),
            "-WatchdogScript",
            str(SCRIPT),
            "-Scenario",
            scenario,
            "-TestRoot",
            str(tmp_path),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "SCENARIO_OK" in result.stdout
