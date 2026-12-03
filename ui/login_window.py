"""Full-screen maintenance login window (FR-02)."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QKeyEvent
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from core.codes import ErrorCode
from core.exceptions import MaintenanceError
from core.models import SessionInfo
from ui.async_task import run_async
from ui.components.dialogs import describe_error
from ui.maintenance_client import MaintenanceClient


class LoginWindow(QWidget):
    """Dark, frameless, full-screen credential prompt."""

    login_succeeded = Signal(object)
    cancelled = Signal()

    def __init__(self, client: MaintenanceClient, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._client = client
        self._busy = False
        self._closing = False
        self.setWindowTitle("Windows Maintenance Mode")
        self.setWindowFlags(Qt.WindowType.FramelessWindowHint | Qt.WindowType.WindowStaysOnTopHint)
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose, False)

        outer = QVBoxLayout(self)
        outer.setAlignment(Qt.AlignmentFlag.AlignCenter)
        card = QFrame()
        card.setObjectName("Card")
        card.setFixedWidth(420)
        layout = QVBoxLayout(card)
        layout.setContentsMargins(28, 28, 28, 24)
        layout.setSpacing(12)

        title = QLabel("Windows Maintenance Mode")
        title.setObjectName("Title")
        layout.addWidget(title)
        subtitle = QLabel("Authorised operators only. All activity is logged.")
        subtitle.setObjectName("Subtitle")
        subtitle.setWordWrap(True)
        layout.addWidget(subtitle)

        self.notice_label = QLabel("")
        self.notice_label.setObjectName("Muted")
        self.notice_label.setWordWrap(True)
        self.notice_label.setVisible(False)
        layout.addWidget(self.notice_label)

        layout.addWidget(QLabel("Username"))
        self.username_edit = QLineEdit()
        self.username_edit.setPlaceholderText("Operator user name")
        self.username_edit.setMaxLength(64)
        self.username_edit.returnPressed.connect(self._submit)
        layout.addWidget(self.username_edit)

        layout.addWidget(QLabel("Password"))
        self.password_edit = QLineEdit()
        self.password_edit.setEchoMode(QLineEdit.Password)
        self.password_edit.setPlaceholderText("Password")
        self.password_edit.setMaxLength(256)
        self.password_edit.returnPressed.connect(self._submit)
        layout.addWidget(self.password_edit)

        self.error_label = QLabel("")
        self.error_label.setObjectName("Error")
        self.error_label.setWordWrap(True)
        self.error_label.setMinimumHeight(36)
        layout.addWidget(self.error_label)

        buttons = QHBoxLayout()
        buttons.setSpacing(10)
        self.cancel_button = QPushButton("Exit (Esc)")
        self.cancel_button.clicked.connect(self.cancelled.emit)
        buttons.addWidget(self.cancel_button)
        self.login_button = QPushButton("Sign in")
        self.login_button.setObjectName("Primary")
        self.login_button.setDefault(True)
        self.login_button.clicked.connect(self._submit)
        buttons.addWidget(self.login_button)
        layout.addLayout(buttons)

        outer.addWidget(card)
        self.username_edit.setFocus()

    # -- public API -------------------------------------------------------- #
    def show_notice(self, text: str) -> None:
        """Display an informational message above the form (for example "session ended")."""

        self.notice_label.setText(text)
        self.notice_label.setVisible(bool(text))

    def reset(self) -> None:
        self.username_edit.clear()
        self.password_edit.clear()
        self.error_label.clear()
        self._set_busy(False)
        self.username_edit.setFocus()

    def present(self) -> None:
        self.showFullScreen()
        self.raise_()
        self.activateWindow()
        self.username_edit.setFocus()

    def dismiss(self) -> None:
        self._closing = True
        self.password_edit.clear()
        self.username_edit.clear()
        self.hide()
        self.close()

    def closeEvent(self, event: Any) -> None:
        if self._closing:
            event.accept()
        else:
            self.cancelled.emit()
            event.ignore()

    # -- behaviour --------------------------------------------------------- #
    def keyPressEvent(self, event: QKeyEvent) -> None:
        if event.key() == Qt.Key.Key_Escape:
            self.cancelled.emit()
            event.accept()
            return
        super().keyPressEvent(event)

    def _submit(self) -> None:
        if self._busy:
            return
        username = self.username_edit.text().strip()
        password = self.password_edit.text()
        if not username or not password:
            self.error_label.setText("Enter both the user name and the password.")
            return
        self.error_label.clear()
        self._set_busy(True)
        self.password_edit.clear()  # do not keep the secret in the widget
        run_async(self, lambda: self._client.login(username, password), self._on_success, self._on_error)

    def _set_busy(self, busy: bool) -> None:
        self._busy = busy
        self.username_edit.setEnabled(not busy)
        self.password_edit.setEnabled(not busy)
        self.login_button.setEnabled(not busy)
        # Exit must remain usable even while the service is unreachable.
        self.cancel_button.setEnabled(True)
        self.login_button.setText("Signing in…" if busy else "Sign in")

    def _on_success(self, session: Any) -> None:
        if self._closing:
            return
        self._set_busy(False)
        self.password_edit.clear()
        if isinstance(session, SessionInfo):
            self.login_succeeded.emit(session)
        else:  # pragma: no cover - defensive
            self.error_label.setText("Unexpected response from the maintenance service.")

    def _on_error(self, exc: BaseException) -> None:
        if self._closing:
            return
        self._set_busy(False)
        message = describe_error(exc)
        if isinstance(exc, MaintenanceError) and exc.code is ErrorCode.AUTH_LOCKED_OUT:
            seconds = exc.details.get("retry_after_seconds")
            if seconds:
                message = f"Too many failed attempts. Try again in {int(float(seconds))} seconds."
        self.error_label.setText(message)
        self.password_edit.clear()
        self.password_edit.setFocus()
