"""Base class for the maintenance dashboard panels.

A panel lists the allow-listed actions of one category, builds a form from the
selected action's parameters, runs it through the service and renders the
result as a table, a property list or console output.
"""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from core.models import Privilege, Role
from ui.async_task import run_async
from ui.components.dialogs import ElevateDialog, confirm_action, describe_error, show_error
from ui.components.widgets import ActionForm, DataTable, KeyValueTable, OutputPane, privilege_badge
from ui.maintenance_client import MaintenanceClient


def authorize(client: MaintenanceClient, parent: QWidget, spec: dict[str, Any]) -> tuple[bool, bool]:
    """Apply the client-side privilege rules for one action.

    Returns ``(allowed, confirmed)``. The service enforces the same rules
    again; this only avoids sending a request that is certain to be refused and
    gives the operator the step-up and confirmation prompts.
    """

    privilege = Privilege.parse(spec["privilege"])
    session = client.session
    if privilege is Privilege.READ:
        return True, False
    if session is None:
        return False, False
    if not Role.parse(session.role).allows(privilege):
        show_error(parent, "Not allowed", "Your role does not allow this operation.")
        return False, False
    if privilege is Privilege.PRIVILEGED and not session.elevated:
        dialog = ElevateDialog(client, parent)
        if dialog.exec() != QDialog.Accepted:
            return False, False
    if spec.get("confirm"):
        details = spec.get("description") or "This operation changes the system."
        if not confirm_action(parent, spec["title"], details):
            return False, False
        return True, True
    return True, False


class ActionPanel(QWidget):
    """Generic runner for one category of actions."""

    #: Emitted after every successful action so the dashboard can refresh the header.
    session_changed = Signal()

    def __init__(
        self,
        client: MaintenanceClient,
        category: str,
        *,
        title: str,
        default_action: str | None = None,
        auto_refresh: bool = True,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._client = client
        self._category = category
        self._busy = False
        self._refreshed = False
        self._auto_refresh = auto_refresh
        self._actions = sorted(client.actions(category), key=lambda entry: entry["title"].lower())

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(10)

        header = QHBoxLayout()
        header.setSpacing(8)
        self.title_label = QLabel(title)
        self.title_label.setObjectName("SectionTitle")
        header.addWidget(self.title_label)
        header.addStretch(1)
        header.addWidget(QLabel("Action:"))
        self.action_combo = QComboBox()
        self.action_combo.setMinimumWidth(320)
        for entry in self._actions:
            label = f"{entry['title']}  ·  {entry['shell']}  ·  {privilege_badge(entry['privilege'])}"
            self.action_combo.addItem(label, entry["id"])
        self.action_combo.currentIndexChanged.connect(self._on_action_changed)
        header.addWidget(self.action_combo)
        self.run_button = QPushButton("Run")
        self.run_button.setObjectName("Primary")
        self.run_button.clicked.connect(self.refresh)
        header.addWidget(self.run_button)
        layout.addLayout(header)

        self.description_label = QLabel("")
        self.description_label.setObjectName("Muted")
        self.description_label.setWordWrap(True)
        layout.addWidget(self.description_label)

        self.extra_row = QHBoxLayout()
        self.extra_row.setSpacing(8)
        layout.addLayout(self.extra_row)

        self.form_container = QWidget()
        self.form_layout = QVBoxLayout(self.form_container)
        self.form_layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(self.form_container)
        self._form: ActionForm | None = None

        self.result_stack = QStackedWidget()
        self.table = DataTable()
        self.key_values = KeyValueTable()
        self.output = OutputPane()
        self.result_stack.addWidget(self.table)
        self.result_stack.addWidget(self.key_values)
        self.result_stack.addWidget(self.output)
        layout.addWidget(self.result_stack, stretch=1)

        self.status_label = QLabel("")
        self.status_label.setObjectName("Muted")
        layout.addWidget(self.status_label)

        if default_action and self.select_action(default_action):
            pass
        elif self._actions:
            self._on_action_changed(0)

    # -- selection --------------------------------------------------------- #
    def select_action(self, action_id: str) -> bool:
        index = self.action_combo.findData(action_id)
        if index < 0:
            return False
        if self.action_combo.currentIndex() == index:
            if self._form is None:
                self._on_action_changed(index)
        else:
            self.action_combo.setCurrentIndex(index)
        return True

    def current_action(self) -> dict[str, Any] | None:
        action_id = self.action_combo.currentData()
        return self._client.action(action_id) if action_id else None

    def _on_action_changed(self, _index: int) -> None:
        spec = self.current_action()
        while self.form_layout.count():
            item = self.form_layout.takeAt(0)
            widget = item.widget()
            if widget is not None:
                widget.deleteLater()
        self._form = None
        if spec is None:
            self.description_label.setText("No actions are available for this section.")
            self.run_button.setEnabled(False)
            return
        self.run_button.setEnabled(True)
        self.description_label.setText(spec.get("description", ""))
        self._form = ActionForm(spec.get("params", []), self.form_container)
        self.form_layout.addWidget(self._form)
        self._form.focus_first()

    # -- execution --------------------------------------------------------- #
    def refresh(self) -> None:
        """Run the currently selected action with the values of its form."""

        spec = self.current_action()
        if spec is None:
            return
        if self._form is not None:
            problem = self._form.validate()
            if problem:
                self._set_status(problem, error=True)
                return
            params = self._form.values()
        else:
            params = {}
        self.run(spec["id"], params)

    def run(self, action_id: str, params: dict[str, Any] | None = None, *, confirm: bool = False) -> None:
        """Check the privilege rules and execute an action asynchronously."""

        if self._busy:
            return
        spec = self._client.action(action_id)
        if spec is None:
            self._set_status(f"Unknown action: {action_id}", error=True)
            return
        allowed, confirmed = authorize(self._client, self, spec)
        if not allowed:
            self._set_status("Operation cancelled.", error=False)
            return
        self._set_busy(True)
        self._set_status("Running…")
        run_async(
            self,
            lambda: self._client.execute(action_id, params or {}, confirm=confirm or confirmed),
            self._on_result,
            self._on_error,
        )

    def _set_busy(self, busy: bool) -> None:
        self._busy = busy
        self.run_button.setEnabled(not busy and self.current_action() is not None)
        self.action_combo.setEnabled(not busy)

    def _set_status(self, text: str, *, error: bool = False) -> None:
        self.status_label.setText(text)
        self.status_label.setObjectName("Error" if error else "Muted")
        self.status_label.style().unpolish(self.status_label)
        self.status_label.style().polish(self.status_label)

    def _on_result(self, result: Any) -> None:
        self._set_busy(False)
        self._refreshed = True
        self.session_changed.emit()
        if not isinstance(result, dict):
            self._set_status("Malformed result.", error=True)
            return
        data = result.get("data")
        columns = result.get("columns")
        if columns and isinstance(data, list):
            self.table.set_table(list(columns), data)
            self.result_stack.setCurrentWidget(self.table)
            summary = f"{len(data)} row(s)"
        elif isinstance(data, dict):
            self.key_values.set_data(data)
            self.result_stack.setCurrentWidget(self.key_values)
            summary = f"{len(data)} item(s)"
        else:
            self.output.show_result(str(result.get("stdout") or ""), str(result.get("stderr") or ""))
            self.result_stack.setCurrentWidget(self.output)
            summary = "output"
        parts = [
            f"Exit code: {result.get('exit_code')}",
            f"Duration: {result.get('duration_ms')} ms",
            summary,
        ]
        if result.get("truncated"):
            parts.append("output truncated")
        self._set_status("   ·   ".join(parts), error=not result.get("ok", False))

    def _on_error(self, exc: BaseException) -> None:
        self._set_busy(False)
        self._set_status(describe_error(exc), error=True)

    # -- lifecycle --------------------------------------------------------- #
    def showEvent(self, event: Any) -> None:
        super().showEvent(event)
        if (
            self._auto_refresh
            and not self._refreshed
            and not self._busy
            and self.current_action() is not None
        ):
            self.refresh()

    def add_extra_widget(self, widget: QWidget, *, stretch: int = 0) -> None:
        self.extra_row.addWidget(widget, stretch)

    def add_extra_stretch(self) -> None:
        self.extra_row.addStretch(1)

    def selected_row(self) -> dict[str, Any] | None:
        return self.table.selected_row()

    def align_top(self) -> None:
        self.result_stack.setAlignment(Qt.AlignmentFlag.AlignTop)
