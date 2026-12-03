"""Maintenance dashboard (FR-04)."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import QTimer, Signal
from PySide6.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from core.codes import ErrorCode
from core.exceptions import MaintenanceError
from core.models import SessionInfo
from ui.async_task import run_async
from ui.components.console_panel import ConsolePanel
from ui.components.dialogs import describe_error
from ui.components.disk_panel import DiskPanel
from ui.components.event_logs_panel import EventLogsPanel
from ui.components.network_panel import NetworkPanel
from ui.components.power_panel import PowerPanel
from ui.components.processes_panel import ProcessesPanel
from ui.components.services_panel import ServicesPanel
from ui.components.system_info_panel import SystemInfoPanel
from ui.maintenance_client import MaintenanceClient

_SESSION_END_CODES = frozenset(
    {
        ErrorCode.SESSION_INVALID,
        ErrorCode.SESSION_EXPIRED,
        ErrorCode.SESSION_IDLE_TIMEOUT,
        ErrorCode.SESSION_REVOKED,
    }
)
_TRANSPORT_CODES = frozenset(
    {
        ErrorCode.CONNECTION_CLOSED,
        ErrorCode.SERVICE_UNAVAILABLE,
        ErrorCode.TRANSPORT_ERROR,
        ErrorCode.TIMEOUT,
    }
)


def _format_clock(seconds: float) -> str:
    total = max(0, int(seconds))
    return f"{total // 60}:{total % 60:02d}"


class DashboardWindow(QMainWindow):
    """Eight maintenance sections behind a sidebar, plus the session header."""

    logout_requested = Signal()
    close_requested = Signal()
    session_ended = Signal(str)

    def __init__(
        self,
        client: MaintenanceClient,
        session: SessionInfo,
        *,
        poll_seconds: int = 10,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._client = client
        self._closing = False
        self._polling = False
        self._idle = 0.0
        self._lifetime = 0.0
        self._elevated = 0.0
        self.setWindowTitle("Windows Maintenance Mode")

        central = QWidget()
        self.setCentralWidget(central)
        layout = QVBoxLayout(central)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(10)

        # -- header -------------------------------------------------------- #
        header = QHBoxLayout()
        header.setSpacing(10)
        title = QLabel("Maintenance Mode")
        title.setObjectName("Title")
        header.addWidget(title)
        header.addStretch(1)
        self.user_badge = QLabel("")
        self.user_badge.setObjectName("Badge")
        header.addWidget(self.user_badge)
        self.idle_label = QLabel("")
        self.idle_label.setObjectName("Badge")
        self.idle_label.setToolTip("Time left before the session is closed because of inactivity")
        header.addWidget(self.idle_label)
        self.elevation_label = QLabel("")
        self.elevation_label.setObjectName("Badge")
        header.addWidget(self.elevation_label)
        self.logout_button = QPushButton("Logout")
        self.logout_button.clicked.connect(self.logout_requested.emit)
        header.addWidget(self.logout_button)
        self.close_button = QPushButton("Exit")
        self.close_button.setToolTip("Close Maintenance Mode completely and return to the kiosk")
        self.close_button.setObjectName("Danger")
        self.close_button.clicked.connect(self.close_requested.emit)
        header.addWidget(self.close_button)
        layout.addLayout(header)

        # -- body ---------------------------------------------------------- #
        body = QHBoxLayout()
        body.setSpacing(10)
        self.sidebar = QListWidget()
        self.sidebar.setFixedWidth(220)
        self.sidebar.setFrameShape(QListWidget.NoFrame)
        body.addWidget(self.sidebar)
        self.stack = QStackedWidget()
        body.addWidget(self.stack, stretch=1)
        layout.addLayout(body, stretch=1)

        self._panels: dict[str, QWidget] = {}
        for name, panel_cls in (
            ("System Information", SystemInfoPanel),
            ("Network Diagnostics", NetworkPanel),
            ("Service Management", ServicesPanel),
            ("Process Management", ProcessesPanel),
            ("Disk Information", DiskPanel),
            ("Event Logs", EventLogsPanel),
            ("Command Console", ConsolePanel),
            ("Power Management", PowerPanel),
        ):
            panel = panel_cls(client, self)
            if hasattr(panel, "session_changed"):
                panel.session_changed.connect(self._refresh_header)
            if isinstance(panel, ConsolePanel):
                panel.exit_requested.connect(self.close_requested.emit)
            self._panels[name] = panel
            self.stack.addWidget(panel)
            item = QListWidgetItem(name)
            self.sidebar.addItem(item)
        self.sidebar.currentRowChanged.connect(self.stack.setCurrentIndex)
        self.sidebar.setCurrentRow(0)

        # -- timers -------------------------------------------------------- #
        self._countdown = QTimer(self)
        self._countdown.setInterval(1000)
        self._countdown.timeout.connect(self._tick)
        self._poll = QTimer(self)
        self._poll.setInterval(max(2, poll_seconds) * 1000)
        self._poll.timeout.connect(self._poll_status)

        self.update_session(session)

    # -- lifecycle --------------------------------------------------------- #
    def present(self) -> None:
        if self._closing:
            return
        self.showFullScreen()
        self.raise_()
        self.activateWindow()
        self._countdown.start()
        self._poll.start()

    def stop_timers(self) -> None:
        self._countdown.stop()
        self._poll.stop()

    def dismiss(self) -> None:
        self._closing = True
        self.stop_timers()
        self.hide()
        self.close()

    def closeEvent(self, event: Any) -> None:
        if self._closing:
            event.accept()
        else:
            # Alt+F4 uses the same immediate, session-cleaning Exit path.
            self.close_requested.emit()
            event.ignore()

    # -- session ----------------------------------------------------------- #
    def update_session(self, session: SessionInfo) -> None:
        self._idle = session.idle_remaining_seconds
        self._lifetime = session.lifetime_remaining_seconds
        self._elevated = session.elevated_remaining_seconds
        self.user_badge.setText(f"{session.username} · {session.role.value}")
        self._render_timers()

    def _refresh_header(self) -> None:
        session = self._client.session
        if session is not None:
            self.update_session(session)

    def _tick(self) -> None:
        self._idle = max(0.0, self._idle - 1.0)
        self._lifetime = max(0.0, self._lifetime - 1.0)
        self._elevated = max(0.0, self._elevated - 1.0)
        self._render_timers()

    def _render_timers(self) -> None:
        if self._idle <= 0:
            self.idle_label.setText("Session expired")
            self.idle_label.setObjectName("Error")
        else:
            self.idle_label.setText(f"Idle timeout {_format_clock(self._idle)}")
            self.idle_label.setObjectName("Badge")
        self.idle_label.style().unpolish(self.idle_label)
        self.idle_label.style().polish(self.idle_label)
        if self._elevated > 0:
            self.elevation_label.setText(f"Elevated {_format_clock(self._elevated)}")
            self.elevation_label.setObjectName("BadgeElevated")
        else:
            self.elevation_label.setText("Not elevated")
            self.elevation_label.setObjectName("Badge")
        self.elevation_label.style().unpolish(self.elevation_label)
        self.elevation_label.style().polish(self.elevation_label)

    def _poll_status(self) -> None:
        if self._closing or self._polling:
            return
        self._polling = True
        run_async(self, self._client.refresh_status, self._on_status, self._on_status_error)

    def _on_status(self, session: Any) -> None:
        self._polling = False
        if not self._closing and isinstance(session, SessionInfo):
            self.update_session(session)

    def _on_status_error(self, exc: BaseException) -> None:
        self._polling = False
        if self._closing or not isinstance(exc, MaintenanceError):
            return
        if exc.code in _SESSION_END_CODES:
            self.session_ended.emit(describe_error(exc))
        elif exc.code in _TRANSPORT_CODES:
            self.session_ended.emit("Lost the connection to the maintenance service.")
