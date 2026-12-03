"""Administrator console IPC, validation, execution and authorization regressions."""

from __future__ import annotations

# ruff: noqa: S604 - shell is an IPC selector, not subprocess(shell=True).
import os
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from client.ipc_client import IpcClient
from core.codes import ErrorCode
from core.config import AppConfig
from core.exceptions import ConfigError, MaintenanceError
from service.command_manager import ProcessOutcome, _extract_cwd_sentinel
from tests.conftest import ADMIN_PASSWORD, FakeRunner, Harness


@pytest.fixture
def console_client(admin_client: IpcClient) -> IpcClient:
    admin_client.elevate(ADMIN_PASSWORD)
    return admin_client


def test_console_requires_authentication_and_elevation(harness: Harness, runner: FakeRunner) -> None:
    with pytest.raises(MaintenanceError) as error:
        harness.client.console("Get-Location")
    assert error.value.code is ErrorCode.SESSION_INVALID
    harness.client.login("admin", ADMIN_PASSWORD)
    with pytest.raises(MaintenanceError) as error:
        harness.client.console("Get-Location")
    assert error.value.code is ErrorCode.ELEVATION_REQUIRED
    assert runner.calls == []


def test_console_blocks_operator(harness: Harness, operator_client: IpcClient, runner: FakeRunner) -> None:
    with pytest.raises(MaintenanceError) as error:
        operator_client.console("whoami", shell="cmd")
    assert error.value.code is ErrorCode.NOT_AUTHORIZED
    assert runner.calls == []
    assert harness.host.audit.events("access_denied")[-1]["fields"]["reason"] == "role_not_permitted"
    # Read-only shortcuts continue working for operators.
    assert operator_client.execute("console.cmd.whoami")["ok"]


def test_console_policy_disables_only_freeform(
    harness: Harness, console_client: IpcClient, runner: FakeRunner
) -> None:
    manager = harness.host.commands
    manager._config = replace(manager._config, enable_interactive_console=False)
    with pytest.raises(MaintenanceError) as error:
        console_client.console("Get-Location")
    assert error.value.code is ErrorCode.NOT_AUTHORIZED
    assert runner.calls == []
    assert console_client.catalog()
    assert console_client.console_settings["enabled"] is False
    assert console_client.execute("console.cmd.whoami")["ok"]
    assert not AppConfig.from_dict(
        {"command": {"enable_interactive_console": False}}
    ).command.enable_interactive_console
    with pytest.raises(ConfigError):
        AppConfig.from_dict({"command": {"enable_interactive_console": "false"}})


def test_console_powershell_cwd_utf8_timeout_and_audit(
    tmp_path: Path, harness: Harness, console_client: IpcClient, runner: FakeRunner
) -> None:
    work = tmp_path / "folder with spaces"
    work.mkdir()
    command = f"Set-Location -LiteralPath '{work}'; Get-Location"
    runner.outcome = ProcessOutcome(
        exit_code=0, stdout=f"Unicode: \u0633\u0644\u0627\u0645\n__MM_CWD__={work}\n".encode()
    )
    result = console_client.console(command, cwd=str(tmp_path), command_timeout=45)
    assert result["ok"]
    assert result["data"] == {"cwd": str(work), "shell": "powershell"}
    assert result["stdout"] == "Unicode: \u0633\u0644\u0627\u0645\n"
    call = runner.calls[-1]
    assert call["env"]["MM_CONSOLE_CMD"] == command
    assert command not in call["argv"][-1]
    assert "[ScriptBlock]::Create($env:MM_CONSOLE_CMD)" in call["argv"][-1]
    assert "-NonInteractive" in call["argv"]
    assert call["cwd"] == str(tmp_path)
    assert call["timeout"] == 45

    console_client.console("Get-Location", cwd=result["data"]["cwd"])
    assert runner.calls[-1]["cwd"] == str(work)
    events = harness.host.audit
    executed = events.events("command_executed")
    assert executed[-2]["fields"]["command"] == command
    assert executed[-2]["fields"]["username"] == "admin"
    assert executed[-2]["fields"]["session_id"] == console_client.session.session_id
    assert len(events.events("privileged_operation")) == 2
    assert events.events("command_result")[-1]["fields"]["ok"] is True
    assert (
        harness.host.sessions.resolve(console_client._token.decode(), harness.connection_id, touch=False).busy
        == 0
    )


@pytest.mark.parametrize("command", ["", "  ", "a\x00b", "a" * 8193, 42])
def test_console_rejects_invalid_commands(console_client: IpcClient, command: object) -> None:
    with pytest.raises(MaintenanceError) as error:
        console_client.request("maintenance.console", {"command": command})
    assert error.value.code is ErrorCode.INVALID_PARAMS


@pytest.mark.parametrize(
    "params",
    [
        {"shell": "sh"},
        {"cwd": []},
        {"cwd": "bad\x00path"},
        {"cwd": "path/that/does/not/exist"},
        {"timeout": True},
        {"timeout": "60"},
        {"timeout": 0},
        {"timeout": -1},
        {"timeout": float("nan")},
        {"timeout": float("inf")},
    ],
)
def test_console_rejects_invalid_options(console_client: IpcClient, params: dict) -> None:
    with pytest.raises(MaintenanceError) as error:
        console_client.request("maintenance.console", {"command": "Get-Location", **params})
    assert error.value.code is ErrorCode.INVALID_PARAMS


def test_console_output_limits_cwd_trailer_and_failures(
    tmp_path: Path, harness: Harness, console_client: IpcClient, runner: FakeRunner
) -> None:
    runner.outcome = ProcessOutcome(
        exit_code=5, stdout=b"x" * 5000 + f"\n__MM_CWD__={tmp_path}\n".encode(), stderr=b"failure\n"
    )
    result = console_client.console("Get-Location", command_timeout=1_000_000)
    assert not result["ok"]
    assert result["exit_code"] == 5
    assert result["truncated"]
    assert len(result["stdout"].encode()) <= 4096
    assert result["data"]["cwd"] == str(tmp_path)
    assert result["stderr"] == "failure\n"
    assert runner.calls[-1]["timeout"] == harness.host.config.command.max_timeout_seconds

    runner.outcome = ProcessOutcome(exit_code=-1, timed_out=True, stdout=b"partial\n")
    result = console_client.console("Start-Sleep 120", command_timeout=1)
    assert not result["ok"]
    assert "terminated" in result["stderr"]
    runner.outcome = ProcessOutcome(exit_code=-1, spawn_error="not found")
    with pytest.raises(MaintenanceError) as error:
        console_client.console("Get-Location")
    assert error.value.code is ErrorCode.EXECUTION_FAILED
    assert not harness.host.audit.events("command_result")[-1]["fields"]["ok"]


@pytest.mark.parametrize("cd", ["cd", "chdir", "cd /d"])
def test_cmd_changes_working_directory(
    tmp_path: Path, console_client: IpcClient, runner: FakeRunner, cd: str
) -> None:
    target = tmp_path / "two words"
    target.mkdir()
    result = console_client.console(f'{cd} "{target}"', shell="cmd", cwd=str(tmp_path))
    assert result["ok"]
    assert result["data"]["cwd"] == str(target)
    assert runner.calls == []
    query = console_client.console("cd", shell="cmd", cwd=result["data"]["cwd"])
    assert query["stdout"].strip() == str(target)
    back = console_client.console("cd..", shell="cmd", cwd=result["data"]["cwd"])
    assert back["data"]["cwd"] == str(tmp_path)
    bad = console_client.console("cd missing", shell="cmd", cwd=str(tmp_path))
    assert not bad["ok"]
    assert bad["data"]["cwd"] == str(tmp_path)
    console_client.console("echo example", shell="cmd", cwd=str(target))
    assert runner.calls[-1]["argv"][-2:] == ["/c", "echo example"]
    assert runner.calls[-1]["cwd"] == str(target)


def test_console_busy_does_not_leak_slots(harness: Harness, console_client: IpcClient) -> None:
    slots = harness.host.commands._slots
    for _ in range(harness.host.config.service.max_concurrent_commands):
        assert slots.acquire(blocking=False)
    try:
        with pytest.raises(MaintenanceError) as error:
            console_client.console("Get-Location")
        assert error.value.code is ErrorCode.TOO_MANY_REQUESTS
    finally:
        for _ in range(harness.host.config.service.max_concurrent_commands):
            slots.release()
    assert console_client.console("Get-Location")["ok"]


def test_console_never_treats_powershell_as_posix_sh(
    console_client: IpcClient, runner: FakeRunner, monkeypatch: pytest.MonkeyPatch
) -> None:
    from service import command_manager

    monkeypatch.setattr(command_manager.shutil, "which", lambda _: None)
    monkeypatch.setattr(
        command_manager, "os", SimpleNamespace(name="posix", path=os.path, environ=os.environ)
    )
    console_client.console("$env:COMPUTERNAME")
    assert runner.calls[-1]["argv"][0] == "pwsh"


def test_directory_trailer_preserves_other_output() -> None:
    assert _extract_cwd_sentinel("no newline", "fallback") == ("no newline", "fallback")
    assert _extract_cwd_sentinel("\u03bb\r\n__MM_CWD__=C:\\Windows\r\n", "fallback") == (
        "\u03bb\r\n",
        "C:\\Windows",
    )


def test_console_large_escaped_output_still_fits_protocol(
    harness: Harness, console_client: IpcClient, runner: FakeRunner
) -> None:
    manager = harness.host.commands
    manager._config = replace(manager._config, max_output_bytes=4194304)
    runner.outcome = ProcessOutcome(exit_code=0, stdout=b"\x00" * 400000, stderr=b"\x00" * 400000)
    result = console_client.console("Write-Output many-characters")
    assert result["ok"]
    assert result["truncated"]
    assert console_client.status().username == "admin"


@pytest.mark.skipif(os.name != "nt", reason="requires real Windows PowerShell 5.1 and CMD")
def test_real_windows_console_utf8_cwd_errors_and_quoted_executable(
    tmp_path: Path, harness: Harness, console_client: IpcClient
) -> None:
    import sys

    from service.command_manager import SubprocessRunner

    harness.host.commands._runner = SubprocessRunner(output_limit=4096)
    work = tmp_path / "space in path"
    work.mkdir()
    escaped = str(work).replace("'", "''")
    result = console_client.console(
        f"Set-Location -LiteralPath '{escaped}'; Write-Output '\u0633\u0644\u0627\u0645'", cwd=str(tmp_path)
    )
    assert result["ok"], result
    assert "\u0633\u0644\u0627\u0645" in result["stdout"]
    assert Path(result["data"]["cwd"]) == work
    pwd = console_client.console("(Get-Location).Path", cwd=result["data"]["cwd"])
    assert str(work).casefold() in pwd["stdout"].casefold()
    failed = console_client.console("Get-Item -LiteralPath 'nonexistent-item'", cwd=str(work))
    assert not failed["ok"]
    assert failed["stderr"]
    native = console_client.console("cmd.exe /c exit 7", cwd=str(work))
    assert native["exit_code"] == 7
    cmd = console_client.console(f'"{sys.executable}" -c "print(12345)"', shell="cmd", cwd=str(work))
    assert cmd["ok"], cmd
    assert "12345" in cmd["stdout"]
