"""Command Console panel: allow-listed CMD and PowerShell commands."""

from __future__ import annotations

from PySide6.QtWidgets import QLabel, QLineEdit, QWidget

from ui.components.action_panel import ActionPanel
from ui.maintenance_client import MaintenanceClient


class ConsolePanel(ActionPanel):
    """Runs allow-listed commands only.

    The console never forwards free-form text to the service: the quick-command
    box merely selects one of the allow-listed actions by id (or by a unique
    suffix such as ``whoami``).
    """

    def __init__(self, client: MaintenanceClient, parent: QWidget | None = None) -> None:
        super().__init__(
            client,
            "console",
            title="Command Console",
            default_action="console.cmd.systeminfo",
            auto_refresh=False,
            parent=parent,
        )
        label = QLabel("Quick command:")
        label.setObjectName("Muted")
        self.add_extra_widget(label)
        self.quick_edit = QLineEdit()
        self.quick_edit.setPlaceholderText(
            "Action id or unique suffix, for example console.cmd.whoami or whoami"
        )
        self.quick_edit.returnPressed.connect(self._on_quick_command)
        self.add_extra_widget(self.quick_edit, stretch=1)

    def _on_quick_command(self) -> None:
        text = self.quick_edit.text().strip().lower()
        if not text:
            return
        matches = [
            entry["id"] for entry in self._actions if entry["id"] == text or entry["id"].endswith("." + text)
        ]
        if len(matches) != 1:
            self._set_status(f"Unknown or ambiguous command: {text}", error=True)
            return
        self.select_action(matches[0])
        self.refresh()
