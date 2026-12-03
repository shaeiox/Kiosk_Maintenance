"""Process Management panel: list processes and terminate the selected one."""

from __future__ import annotations

from PySide6.QtWidgets import QLabel, QPushButton, QWidget

from ui.components.action_panel import ActionPanel
from ui.maintenance_client import MaintenanceClient


class ProcessesPanel(ActionPanel):
    def __init__(self, client: MaintenanceClient, parent: QWidget | None = None) -> None:
        super().__init__(
            client,
            "processes",
            title="Process Management",
            default_action="processes.list",
            parent=parent,
        )
        note = QLabel(
            "Select a process in the table to terminate it. "
            "System processes and the kiosk shell are protected."
        )
        note.setObjectName("Muted")
        note.setWordWrap(True)
        self.add_extra_widget(note)
        self.add_extra_stretch()
        self.kill_button = QPushButton("Terminate selected")
        self.kill_button.setObjectName("Danger")
        self.kill_button.clicked.connect(self._kill_selected)
        self.add_extra_widget(self.kill_button)

    def _kill_selected(self) -> None:
        row = self.selected_row()
        if not row:
            self._set_status("Select a process first.", error=True)
            return
        try:
            pid = int(str(row.get("PID", "0")))
        except ValueError:
            self._set_status("The selected row has no valid process id.", error=True)
            return
        self.run("processes.kill", {"pid": pid})
