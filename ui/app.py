"""Maintenance UI entry point.

The UI runs as the unprivileged kiosk user, talks to the service over the named
pipe and never performs a privileged operation itself. One instance per session
is enforced with a named mutex; a second instance only asks the first one to
come to the front.

Run from a source checkout::

    python -m ui.app [--config PATH] [--log-level LEVEL]

Development on a non-Windows host (loopback only, never for production)::

    python -m ui.app --connect 127.0.0.1:8765
"""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path
from typing import Any

if __package__ in (None, ""):  # pragma: no cover - direct script execution
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from PySide6.QtCore import QObject, QTimer
from PySide6.QtWidgets import QApplication

from client.transport import connect_named_pipe, connect_socket
from core import paths
from core.config import AppConfig, load_config
from core.exceptions import ConfigError, MaintenanceError
from core.logging_setup import configure_file_logging, parse_level
from core.version import UI_MUTEX, VERSION
from core.win32_utils import create_single_instance_mutex, is_windows
from ui.activation import ActivationBridge, activate_running_instance
from ui.async_task import run_async
from ui.components.theme import apply_dark_theme
from ui.dashboard import DashboardWindow
from ui.login_window import LoginWindow
from ui.maintenance_client import MaintenanceClient

LOGOUT_GRACE_MS = 500


class MaintenanceController(QObject):
    """Owns the windows and the session lifecycle of the UI process."""

    def __init__(
        self,
        app: QApplication,
        client: MaintenanceClient,
        config: AppConfig,
        logger: logging.Logger,
    ) -> None:
        super().__init__()
        self._app = app
        self._client = client
        self._config = config
        self._log = logger
        self._dashboard: DashboardWindow | None = None
        self._shutting_down = False
        self._finished = False
        self._bridge = ActivationBridge(self)
        self._bridge.activated.connect(self._on_activated)
        self._login = LoginWindow(client)
        self._login.login_succeeded.connect(self._on_login_succeeded)
        self._login.cancelled.connect(lambda: self._shutdown(logout=False))

    # -- public API -------------------------------------------------------- #
    def start(self) -> None:
        self._login.present()

    # -- window flow ------------------------------------------------------- #
    def _on_login_succeeded(self, session: Any) -> None:
        if self._shutting_down:
            return
        self._login.hide()
        self._login.reset()
        self._discard_dashboard()
        self._dashboard = DashboardWindow(
            self._client,
            session,
            poll_seconds=self._config.ui.session_poll_seconds,
        )
        self._dashboard.logout_requested.connect(self._on_logout)
        self._dashboard.close_requested.connect(lambda: self._shutdown(logout=True))
        self._dashboard.session_ended.connect(self._on_session_ended)
        self._dashboard.present()
        self._log.info("maintenance session opened for %s (%s)", session.username, session.role.value)

    def _on_logout(self) -> None:
        if self._shutting_down:
            return
        self._log.info("logout requested")
        # Disconnect before showing Login. Queuing logout behind a slow command
        # could otherwise revoke the next user's newly created session.
        self._client.close()
        self._leave_session("You have been logged out.")

    def _on_session_ended(self, reason: str) -> None:
        if self._shutting_down:
            return
        self._log.info("session ended: %s", reason)
        self._leave_session(f"Your session ended: {reason}")
        # The connection or the session is gone; make sure no token is kept.
        self._client.close()

    def _leave_session(self, notice: str) -> None:
        if self._shutting_down:
            return
        if self._dashboard is not None:
            self._dashboard.stop_timers()
            self._dashboard.hide()
            self._discard_dashboard()
        self._login.reset()
        self._login.show_notice(notice)
        self._login.present()

    def _discard_dashboard(self) -> None:
        if self._dashboard is not None:
            self._dashboard.dismiss()
            self._dashboard.deleteLater()
            self._dashboard = None

    def _on_activated(self) -> None:
        if self._shutting_down:
            return
        if self._dashboard is not None:
            self._dashboard.present()
        else:
            self._login.present()

    # -- shutdown ---------------------------------------------------------- #
    def _shutdown(self, *, logout: bool) -> None:
        if self._shutting_down:
            return
        self._shutting_down = True
        self._hide_windows()
        if logout and self._client.ipc.has_session:
            run_async(self, self._client.logout, lambda _result: self._finish(), lambda _exc: self._finish())
            QTimer.singleShot(LOGOUT_GRACE_MS, self._finish)
        else:
            self._finish()

    def _hide_windows(self) -> None:
        if self._dashboard is not None:
            self._dashboard.dismiss()
        self._login.dismiss()
        # Also remove any modal elevation/confirmation dialog immediately.
        for window in self._app.topLevelWidgets():
            window.hide()

    def _finish(self) -> None:
        if self._finished:
            return
        self._finished = True
        self._shutting_down = True
        self._hide_windows()
        self._client.shutdown()
        self._bridge.close()
        self._app.closeAllWindows()
        self._restore_kiosk_focus()
        self._app.quit()

    def _restore_kiosk_focus(self) -> None:
        title = self._config.ui.restore_focus_title
        if not title or not is_windows():
            return
        try:
            import win32gui

            hwnd = win32gui.FindWindow(None, title)
            if hwnd:
                win32gui.SetForegroundWindow(hwnd)
        except Exception as exc:  # noqa: BLE001 - best effort
            self._log.debug("cannot restore the kiosk window focus: %s", exc)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="kiosk-maintenance-ui", description=__doc__)
    parser.add_argument("--config", type=Path, default=None, help="path to config.json")
    parser.add_argument("--log-level", default="INFO", help="DEBUG, INFO, WARNING or ERROR")
    parser.add_argument(
        "--connect",
        metavar="HOST:PORT",
        default=None,
        help="development only: talk to a loopback development server instead of the named pipe",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    return parser


def _connect_factory(args: argparse.Namespace, config: AppConfig) -> Any:
    if args.connect:
        host, _, port = args.connect.rpartition(":")
        return lambda: connect_socket(host or "127.0.0.1", int(port), timeout=config.ui.read_timeout_seconds)
    return lambda: connect_named_pipe(
        config.service.pipe_name,
        timeout=config.ui.read_timeout_seconds,
        connect_timeout=5.0,
    )


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_file_logging(
        "kiosk_maintenance.ui",
        paths.user_log_dir() / "ui.log",
        level=parse_level(args.log_level),
    )
    try:
        config = load_config(args.config)
    except ConfigError as exc:
        logger.error("invalid configuration: %s", exc)
        return 2

    mutex = None
    if is_windows() and not args.connect:
        mutex = create_single_instance_mutex(UI_MUTEX)
        if mutex is None:
            logger.info("another maintenance UI instance is already running")
            activate_running_instance()
            return 0

    app = QApplication(sys.argv[:1] + (argv if argv is not None else sys.argv[1:]))
    # The controller closes windows before its bounded logout grace period.
    app.setQuitOnLastWindowClosed(False)
    app.setApplicationName("Kiosk Maintenance")
    app.setApplicationVersion(VERSION)
    apply_dark_theme(app)

    client = MaintenanceClient(_connect_factory(args, config), read_timeout=config.ui.read_timeout_seconds)
    controller = MaintenanceController(app, client, config, logger)
    controller.start()
    exit_code = 1
    try:
        exit_code = app.exec()
    except Exception:
        logger.exception("the maintenance UI terminated unexpectedly")
    finally:
        controller._finish()
        if mutex is not None:
            mutex.release()
        logger.info("maintenance UI stopped")
    return int(exit_code)


if __name__ == "__main__":  # pragma: no cover
    try:
        raise SystemExit(main())
    except MaintenanceError as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
