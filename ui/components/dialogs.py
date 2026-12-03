"""Dialogs shared by the panels."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from core.codes import ErrorCode
from core.exceptions import MaintenanceError
from core.models import SessionInfo
from ui.async_task import run_async
from ui.maintenance_client import MaintenanceClient


def describe_error(exc: BaseException) -> str:
    """Human-readable message for an IPC or transport failure."""

    if isinstance(exc, MaintenanceError):
        code = exc.code
        if code is ErrorCode.AUTH_FAILED:
            return "Invalid username or password."
        if code is ErrorCode.AUTH_LOCKED_OUT:
            seconds = exc.details.get("retry_after_seconds")
            return f"Too many failed attempts. Try again in {int(float(seconds or 0))} seconds."
        if code is ErrorCode.AUTH_DISABLED:
            return "This account is disabled."
        if code is ErrorCode.AUTH_CHALLENGE_INVALID:
            return "The request expired. Please try again."
        if code is ErrorCode.CREDENTIAL_STORE_ERROR:
            return "Authentication is temporarily unavailable."
        if code in (ErrorCode.SERVICE_UNAVAILABLE, ErrorCode.CONNECTION_CLOSED, ErrorCode.TRANSPORT_ERROR):
            return "The maintenance service is not available."
        if code is ErrorCode.NOT_AUTHORIZED:
            return "Your role does not allow this operation."
        if code is ErrorCode.ELEVATION_REQUIRED:
            return "This operation requires a fresh password confirmation."
        if code is ErrorCode.CONFIRMATION_REQUIRED:
            return "This operation must be confirmed."
        if code is ErrorCode.TOO_MANY_REQUESTS:
            return "Too many requests. Please wait a moment."
        if code is ErrorCode.TIMEOUT:
            return "The request timed out."
        return exc.message or code.value
    return f"Unexpected error: {exc}"


class ElevateDialog(QDialog):
    """Step-up authentication before a privileged operation."""

    def __init__(self, client: MaintenanceClient, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._client = client
        self.session: SessionInfo | None = None
        self.setWindowTitle("Confirm your password")
        self.setModal(True)
        self.setFixedWidth(400)
        layout = QVBoxLayout(self)
        layout.setSpacing(10)
        message = QLabel("This is a privileged operation.\nConfirm your password to continue.", self)
        message.setWordWrap(True)
        layout.addWidget(message)
        self.password_edit = QLineEdit(self)
        self.password_edit.setEchoMode(QLineEdit.Password)
        self.password_edit.setPlaceholderText("Password")
        self.password_edit.returnPressed.connect(self.accept)
        layout.addWidget(self.password_edit)
        self.error_label = QLabel("", self)
        self.error_label.setObjectName("Error")
        self.error_label.setWordWrap(True)
        layout.addWidget(self.error_label)
        buttons = QDialogButtonBox(QDialogButtonBox.Cancel, self)
        self.confirm_button = QPushButton("Confirm", self)
        self.confirm_button.setObjectName("Primary")
        self.confirm_button.setDefault(True)
        buttons.addButton(self.confirm_button, QDialogButtonBox.AcceptRole)
        buttons.rejected.connect(self.reject)
        self.confirm_button.clicked.connect(self.accept)
        layout.addWidget(buttons)
        self.password_edit.setFocus()

    def accept(self) -> None:
        if self.confirm_button.isEnabled() is False:
            return
        password = self.password_edit.text()
        self.password_edit.clear()
        if not password:
            self.error_label.setText("Password is required.")
            return
        self._set_busy(True)
        run_async(self, lambda: self._client.elevate(password), self._on_success, self._on_error)

    def _set_busy(self, busy: bool) -> None:
        self.confirm_button.setEnabled(not busy)
        self.password_edit.setEnabled(not busy)
        self.confirm_button.setText("Confirming…" if busy else "Confirm")

    def _on_success(self, session: Any) -> None:
        self.session = session
        super().accept()

    def _on_error(self, exc: BaseException) -> None:
        self._set_busy(False)
        self.error_label.setText(describe_error(exc))
        self.password_edit.setFocus()


def confirm_action(parent: QWidget | None, title: str, details: str) -> bool:
    """Ask the operator to confirm a destructive action. Defaults to "No"."""

    box = QMessageBox(parent)
    box.setIcon(QMessageBox.Warning)
    box.setWindowTitle("Confirm operation")
    box.setText(title)
    box.setInformativeText(details)
    box.setStandardButtons(QMessageBox.Yes | QMessageBox.No)
    box.setDefaultButton(QMessageBox.No)
    box.setWindowModality(Qt.WindowModality.ApplicationModal)
    return box.exec() == QMessageBox.Yes


def show_error(parent: QWidget | None, title: str, message: str) -> None:
    box = QMessageBox(parent)
    box.setIcon(QMessageBox.Critical)
    box.setWindowTitle(title)
    box.setText(message)
    box.setStandardButtons(QMessageBox.Ok)
    box.exec()
