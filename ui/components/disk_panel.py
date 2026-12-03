"""Disk Information panel."""

from __future__ import annotations

from PySide6.QtWidgets import QWidget

from ui.components.action_panel import ActionPanel
from ui.maintenance_client import MaintenanceClient


class DiskPanel(ActionPanel):
    def __init__(self, client: MaintenanceClient, parent: QWidget | None = None) -> None:
        super().__init__(
            client,
            "disks",
            title="Disk Information",
            default_action="disks.volumes",
            parent=parent,
        )
