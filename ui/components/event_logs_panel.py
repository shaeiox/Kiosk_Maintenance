"""Event Logs panel."""

from __future__ import annotations

from PySide6.QtWidgets import QWidget

from ui.components.action_panel import ActionPanel
from ui.maintenance_client import MaintenanceClient


class EventLogsPanel(ActionPanel):
    def __init__(self, client: MaintenanceClient, parent: QWidget | None = None) -> None:
        super().__init__(
            client,
            "eventlogs",
            title="Event Logs",
            default_action="eventlogs.query",
            parent=parent,
        )
