"""Service Management panel: list services and start/stop/restart the selected one."""

from __future__ import annotations

from PySide6.QtWidgets import QPushButton, QWidget

from ui.components.action_panel import ActionPanel
from ui.maintenance_client import MaintenanceClient


class ServicesPanel(ActionPanel):
    def __init__(self, client: MaintenanceClient, parent: QWidget | None = None) -> None:
        super().__init__(
            client,
            "services",
            title="Service Management",
            default_action="services.list",
            parent=parent,
        )
        self.add_extra_widget(self._note())
        self.add_extra_stretch()
        for label, action_id in (
            ("Start selected", "services.start"),
            ("Stop selected", "services.stop"),
            ("Restart selected", "services.restart"),
        ):
            button = QPushButton(label)
            button.clicked.connect(lambda _checked=False, action=action_id: self._service_action(action))
            self.add_extra_widget(button)

    @staticmethod
    def _note() -> QWidget:
        from PySide6.QtWidgets import QLabel

        label = QLabel(
            "Select a service in the table, then choose an action. Privileged actions ask for confirmation."
        )
        label.setObjectName("Muted")
        label.setWordWrap(True)
        return label

    def _service_action(self, action_id: str) -> None:
        row = self.selected_row()
        if not row:
            self._set_status("Select a service first.", error=True)
            return
        self.run(action_id, {"name": row.get("Name", "")})
