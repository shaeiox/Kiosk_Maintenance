"""Exit must interrupt IPC and terminate the UI process even with stuck workers."""

from __future__ import annotations

import os
import subprocess
import sys
import textwrap
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from client.ipc_client import IpcClient
from core.exceptions import ConnectionClosedError
from core.transport import PipeStream
from service.command_manager import ProcessOutcome, SubprocessRunner
from tests.conftest import ADMIN_PASSWORD, Harness


def test_shutdown_interrupts_a_running_command_and_revokes_session(
    harness: Harness, admin_client: IpcClient
) -> None:
    entered = threading.Event()
    cancelled = threading.Event()

    class WaitingRunner:
        def run(self, _argv, *, env, cwd, timeout, cancel_event=None):
            entered.set()
            assert cancel_event.wait(3)
            cancelled.set()
            return ProcessOutcome(exit_code=-1, cancelled=True)

    harness.host.commands._runner = WaitingRunner()
    admin_client.elevate(ADMIN_PASSWORD)
    errors: list[Exception] = []
    token = admin_client._token

    def request() -> None:
        try:
            admin_client.console("Start-Sleep 300")
        except ConnectionClosedError as exc:
            errors.append(exc)

    thread = threading.Thread(target=request, daemon=True)
    thread.start()
    assert entered.wait(2)
    started = time.monotonic()
    admin_client.shutdown()
    assert time.monotonic() - started < 0.25
    assert not admin_client.has_session
    assert admin_client.session is None
    assert token and not any(token)
    thread.join(timeout=1)
    assert not thread.is_alive()
    assert errors and isinstance(errors[0], ConnectionClosedError)
    assert cancelled.wait(2)
    harness.close()
    assert harness.host.sessions.active_count() == 0
    assert harness.host.audit.events("session_terminated")[-1]["fields"]["reason"] == "ipc_disconnected"


def test_shutdown_rejects_a_connection_that_completes_late() -> None:
    entered, release = threading.Event(), threading.Event()
    closed: list[bool] = []
    errors: list[Exception] = []

    def connect():
        entered.set()
        release.wait(3)
        return SimpleNamespace(close=lambda: closed.append(True))

    client = IpcClient(connect)

    def worker() -> None:
        try:
            client.connect()
        except ConnectionClosedError as exc:
            errors.append(exc)

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    assert entered.wait(1)
    client.shutdown()
    release.set()
    thread.join(timeout=1)
    assert not thread.is_alive()
    assert closed == [True]
    assert isinstance(errors[0], ConnectionClosedError)
    with pytest.raises(ConnectionClosedError):
        client.connect()


def test_pipe_close_cancels_then_drains_before_releasing_overlapped(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Model pywin32's pending I/O contract, including cross-thread CancelIoEx."""

    entered = threading.Event()
    handle = object()
    kernel_event = threading.Event()
    operations: list[str] = []
    errors: list[Exception] = []

    class WinError(Exception):
        winerror = 995

    def close_handle(resource) -> None:
        operations.append("close_pipe" if resource is handle else "close_event")

    def read_file(_handle, size, overlapped):
        assert _handle is handle
        entered.set()
        return 997, bytearray(size)

    def cancel_io_ex(_handle, _overlapped) -> None:
        operations.append("cancel_cross_thread")
        kernel_event.set()

    def drain(_handle, _overlapped, wait):
        assert "close_pipe" not in operations
        assert wait
        operations.append("drain")
        raise WinError()

    monkeypatch.setitem(
        sys.modules,
        "pywintypes",
        SimpleNamespace(error=WinError, OVERLAPPED=lambda: SimpleNamespace(hEvent=None)),
    )
    monkeypatch.setitem(sys.modules, "win32api", SimpleNamespace(CloseHandle=close_handle))
    monkeypatch.setitem(
        sys.modules,
        "win32event",
        SimpleNamespace(
            CreateEvent=lambda *_: kernel_event,
            WaitForSingleObject=lambda event, ms: 0 if event.wait(ms / 1000) else 258,
            WAIT_OBJECT_0=0,
        ),
    )
    monkeypatch.setitem(
        sys.modules,
        "win32file",
        SimpleNamespace(
            ReadFile=read_file,
            CancelIoEx=cancel_io_ex,
            CancelIo=lambda _: operations.append("cancel_worker"),
            GetOverlappedResult=drain,
        ),
    )
    transport = PipeStream(handle, timeout=300)

    def read() -> None:
        try:
            transport.recv_exact(4)
        except ConnectionClosedError as exc:
            errors.append(exc)

    thread = threading.Thread(target=read, daemon=True)
    thread.start()
    assert entered.wait(1)
    transport.close()
    thread.join(timeout=1)
    assert not thread.is_alive()
    assert isinstance(errors[0], ConnectionClosedError)
    assert operations.index("drain") < operations.index("close_event") < operations.index("close_pipe")
    assert operations[0] == "cancel_cross_thread"
    transport.close()
    assert operations.count("close_pipe") == 1


def test_real_runner_bounded_capture_timeout_and_cancellation() -> None:
    runner = SubprocessRunner(output_limit=1024)
    environment = dict(os.environ)
    result = runner.run(
        [sys.executable, "-c", "import sys; print('x'*10000); print('failure', file=sys.stderr)"],
        env=environment,
        cwd=None,
        timeout=5,
    )
    assert result.exit_code == 0
    assert result.truncated
    assert len(result.stdout) == 1024
    assert result.stderr.strip() == b"failure"
    assert len(result.stdout_tail) <= 8192

    result = runner.run(
        [sys.executable, "-c", "import time; print('partial', flush=True); time.sleep(30)"],
        env=environment,
        cwd=None,
        timeout=0.2,
    )
    assert result.timed_out
    assert b"partial" in result.stdout

    cancelled = threading.Event()
    timer = threading.Timer(0.2, cancelled.set)
    timer.start()
    try:
        started = time.monotonic()
        result = runner.run(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            env=environment,
            cwd=None,
            timeout=30,
            cancel_event=cancelled,
        )
        assert result.cancelled
        assert time.monotonic() - started < 3
    finally:
        timer.cancel()
        timer.join()


def test_cmd_quoting_does_not_use_c_runtime_escapes(monkeypatch: pytest.MonkeyPatch) -> None:
    import ntpath

    from service import command_manager

    monkeypatch.setattr(command_manager, "os", SimpleNamespace(name="nt", path=ntpath))
    command = r'"C:\Program Files\Example\tool.exe" "two words"'
    argv = [r"C:\Windows\System32\cmd.exe", "/d", "/s", "/c", command]
    assert SubprocessRunner._popen_argv(argv) == (
        r'C:\Windows\System32\cmd.exe /d /s /c ""C:\Program Files\Example\tool.exe" "two words""'
    )


@pytest.mark.parametrize("mode", ["button", "terminal", "window", "login"])
def test_exit_terminates_actual_ui_process_with_a_stuck_worker(tmp_path: Path, mode: str) -> None:
    pytest.importorskip("PySide6.QtWidgets")
    script = textwrap.dedent("""
        import logging
        import sys
        import threading
        import time
        from pathlib import Path
        from PySide6.QtCore import QTimer
        from PySide6.QtWidgets import QApplication
        from core.config import AppConfig
        from ui.app import MaintenanceController
        from ui.maintenance_client import MaintenanceClient
        from tests.conftest import ADMIN_PASSWORD, Harness, make_config
        from service.host import ServiceHost
        from core.models import Role
        from audit.audit_logger import MemoryAuditLogger

        mode, data_path = sys.argv[1:]
        entered = threading.Event()
        forever = threading.Event()
        def blocked_connect():
            entered.set()
            forever.wait()

        class StuckRunner:
            def run(self, *args, **kwargs):
                entered.set()
                forever.wait()

        app = QApplication([])
        app.setQuitOnLastWindowClosed(False)
        client = MaintenanceClient(blocked_connect)
        controller = MaintenanceController(app, client, AppConfig(), logging.getLogger('exit-test'))
        controller.start()
        if mode == 'login':
            controller._login.username_edit.setText('admin')
            controller._login.password_edit.setText(ADMIN_PASSWORD)
            controller._login._submit()
            assert controller._login.cancel_button.isEnabled()
        else:
            host = ServiceHost(make_config(), audit=MemoryAuditLogger(),
                               runner=StuckRunner(), data_dir=Path(data_path))
            host.credential_store.add_user('admin', ADMIN_PASSWORD, Role.ADMIN)
            harness = Harness(host)
            client.ipc = harness.client
            session = client.login('admin', ADMIN_PASSWORD)
            client.elevate(ADMIN_PASSWORD)
            controller._on_login_succeeded(session)
            panel = controller._dashboard._panels['Command Console']
            panel.command_input.setText('Start-Sleep 300')
            panel._submit_terminal_command()
        assert entered.wait(2)

        def exit_now():
            if mode == 'login':
                controller._login.cancel_button.click()
            elif mode == 'terminal':
                panel.command_input.setText('exit')
                panel._submit_terminal_command()
            elif mode == 'window':
                controller._dashboard.close()
            else:
                controller._dashboard.close_button.click()
            assert controller._shutting_down
            assert not controller._login.isVisible()
            if controller._dashboard is not None:
                assert not controller._dashboard.isVisible()
                assert not controller._dashboard._poll.isActive()
            controller._on_activated()
            assert not controller._login.isVisible()

        QTimer.singleShot(0, exit_now)
        QTimer.singleShot(4000, lambda: app.exit(9))
        started = time.monotonic()
        code = app.exec()
        assert code == 0
        assert time.monotonic() - started < 1.5
        assert controller._finished
        assert not client.ipc.has_session
        controller._finish()  # repeated cleanup is safe
        print('EXIT_OK', flush=True)
    """)
    result = subprocess.run(  # noqa: S603 - local isolated lifecycle regression test
        [sys.executable, "-c", script, mode, str(tmp_path / "data")],
        capture_output=True,
        text=True,
        timeout=8,
        env={**os.environ, "QT_QPA_PLATFORM": "offscreen"},
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "EXIT_OK" in result.stdout
