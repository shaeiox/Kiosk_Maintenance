"""Network Diagnostics panel."""

from __future__ import annotations

from PySide6.QtWidgets import QWidget

from ui.components.action_panel import ActionPanel
from ui.maintenance_client import MaintenanceClient


class NetworkPanel(ActionPanel):
    def __init__(self, client: MaintenanceClient, parent: QWidget | None = None) -> None:
        super().__init__(
            client,
            "network",
            title="Network Diagnostics",
            default_action="network.interfaces",
            parent=parent,
        )
