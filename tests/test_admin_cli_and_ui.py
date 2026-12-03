"""Tests for the administrative CLI and offscreen PySide6 UI components."""

from __future__ import annotations

import io
import time
from pathlib import Path

import pytest

from audit.audit_logger import AuditEvent, AuditLogger, MemoryAuditLogger
from client.transport import connect_socket
from core.config import AppConfig, AuthConfig
from core.models import Role
from service.host import ServiceHost
from tests.conftest import FakeRunner
from tools import admin_cli
from tools.dev_service import DevIpcServer


def test_admin_cli_config_users_audit_and_doctor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    data_dir = tmp_path / "data"
    cfg_file = data_dir / "config.json"
    base = ["--data-dir", str(data_dir), "--config", str(cfg_file)]

    # Before init -> doctor reports issues (exit 1)
    assert admin_cli.main([*base, "doctor"]) == 1

    # Initialise hardened config with allowed account
    assert admin_cli.main([*base, "config", "init", "--allow-account", r".\KioskUser"]) == 0
    assert admin_cli.main([*base, "config", "validate"]) == 0

    # Add and remove extra account
    assert admin_cli.main([*base, "config", "allow-account", r".\BackupKiosk"]) == 0
    assert admin_cli.main([*base, "config", "disallow-account", r".\BackupKiosk"]) == 0

    # Create admin user via stdin
    monkeypatch.setattr("sys.stdin", io.StringIO("correct horse battery staple\n"))
    assert admin_cli.main([*base, "user", "add", "admin", "--role", "admin", "--password-stdin"]) == 0

    # Verify right and wrong passwords
    monkeypatch.setattr("sys.stdin", io.StringIO("correct horse battery staple\n"))
    assert admin_cli.main([*base, "user", "verify", "admin", "--password-stdin"]) == 0
    monkeypatch.setattr("sys.stdin", io.StringIO("wrong password value\n"))
    assert admin_cli.main([*base, "user", "verify", "admin", "--password-stdin"]) == 1

    # Add operator, change role, disable/enable, list, remove
    monkeypatch.setattr("sys.stdin", io.StringIO("operator secret pass\n"))
    assert admin_cli.main([*base, "user", "add", "tech1", "--role", "operator", "--password-stdin"]) == 0
    assert admin_cli.main([*base, "user", "role", "tech1", "--role", "admin"]) == 0
    assert admin_cli.main([*base, "user", "disable", "tech1"]) == 0
    assert admin_cli.main([*base, "user", "enable", "tech1"]) == 0
    assert admin_cli.main([*base, "user", "list"]) == 0
    assert admin_cli.main([*base, "user", "remove", "tech1"]) == 0

    # Write real audit events and verify chain + tail via CLI
    audit = AuditLogger(data_dir / "logs" / "audit.log", windows_event_log=False)
    audit.log(AuditEvent.SERVICE_STARTED, component="test")
    audit.log(AuditEvent.AUTH_SUCCESS, username="admin")
    audit.close()

    assert admin_cli.main([*base, "audit", "verify"]) == 0
    assert admin_cli.main([*base, "audit", "tail", "-n", "2"]) == 0

    # Installation is now completely healthy -> doctor exits 0
    capsys.readouterr()
    assert admin_cli.main([*base, "doctor"]) == 0
    out = capsys.readouterr().out
    assert "[OK]" in out


def test_ui_login_dashboard_and_console_offscreen(tmp_path: Path) -> None:
    QtWidgets = pytest.importorskip("PySide6.QtWidgets")
    from ui.components.theme import apply_dark_theme
    from ui.dashboard import DashboardWindow
    from ui.login_window import LoginWindow
    from ui.maintenance_client import MaintenanceClient

    app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])
    apply_dark_theme(app)

    cfg = AppConfig(auth=AuthConfig(argon2_memory_cost=8192, argon2_time_cost=1, argon2_parallelism=1))
    host = ServiceHost(cfg, audit=MemoryAuditLogger(), runner=FakeRunner(), data_dir=tmp_path / "data")
    host.credential_store.add_user("admin", "correct horse battery staple", Role.ADMIN)
    server = DevIpcServer(host, ("127.0.0.1", 0))
    host.start(ipc_server=server)
    addr = server.address

    try:
        client = MaintenanceClient(lambda: connect_socket(addr[0], addr[1], timeout=10.0), read_timeout=10.0)
        login = LoginWindow(client)
        assert login.password_edit.echoMode() == QtWidgets.QLineEdit.EchoMode.Password

        # Submit wrong password through UI -> password field is wiped immediately, error shown
        login.username_edit.setText("admin")
        login.password_edit.setText("wrong passphrase here")
        login._submit()
        assert login.password_edit.text() == ""
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and login._busy:
            app.processEvents()
            time.sleep(0.02)
        app.processEvents()
        assert login.error_label.text() != ""

        # Submit right password through UI -> login_succeeded signal fires
        succeeded: list[object] = []
        login.login_succeeded.connect(succeeded.append)
        login.username_edit.setText("admin")
        login.password_edit.setText("correct horse battery staple")
        login._submit()
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and not succeeded:
            app.processEvents()
            time.sleep(0.02)
        assert len(succeeded) == 1

        # Build dashboard and exercise ConsolePanel quick command selector
        session = client.session
        assert session is not None
        dash = DashboardWindow(client, session, poll_seconds=30)
        assert dash.sidebar.count() == 8

        # Index-0 default_action ('system.info') populates description and form immediately
        sys_panel = dash._panels["System Information"]
        assert sys_panel.description_label.text() != ""  # type: ignore[attr-defined]
        assert sys_panel._form is not None  # type: ignore[attr-defined]

        # DataTable.selected_row() tracks rows accurately even after column sorting
        from PySide6.QtCore import Qt

        proc_panel = dash._panels["Process Management"]
        proc_panel.table.set_table(  # type: ignore[attr-defined]
            ["Name", "PID"],
            [{"Name": "alpha.exe", "PID": 100}, {"Name": "zeta.exe", "PID": 200}],
        )
        proc_panel.table.sortItems(0, Qt.SortOrder.DescendingOrder)  # type: ignore[attr-defined]
        proc_panel.table.selectRow(0)  # type: ignore[attr-defined]
        assert proc_panel.selected_row() == {"Name": "zeta.exe", "PID": 200}  # type: ignore[attr-defined]

        console_panel = dash._panels["Command Console"]
        console_panel.quick_edit.setText("whoami")  # type: ignore[attr-defined]
        console_panel._on_quick_command()  # type: ignore[attr-defined]
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and console_panel._busy:  # type: ignore[attr-defined]
            app.processEvents()
            time.sleep(0.02)
        app.processEvents()
        assert console_panel.action_combo.currentData() == "console.cmd.whoami"  # type: ignore[attr-defined]

        dash.stop_timers()
        client.logout()
        client.close()
    finally:
        server.stop()
        host.stop()
