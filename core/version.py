"""Product identity constants."""

from __future__ import annotations

VERSION = "1.0.0"
SERVICE_NAME = "KioskMaintenance"
SERVICE_DISPLAY_NAME = "Kiosk Maintenance Service"
SERVICE_DESCRIPTION = (
    "Authenticates maintenance operators and performs allow-listed privileged operations for kiosk devices."
)
UI_WINDOW_CLASS = "KioskMaintenanceUIWindow"
LAUNCHER_MUTEX = "Local\\KioskMaintenance.Launcher"
UI_MUTEX = "Local\\KioskMaintenance.UI"
