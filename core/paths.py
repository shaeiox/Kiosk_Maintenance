"""Filesystem locations used by the product.

Security-sensitive files (credentials, configuration, audit log) live in a
machine-wide directory that must be writable only by SYSTEM and Administrators.
The launcher and the UI only need their own log directory inside the user
profile, so they never require write access to the protected directory.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

APP_DIR_NAME = "KioskMaintenance"
POSIX_DIR_NAME = "kiosk-maintenance"

ENV_HOME = "KIOSK_MAINTENANCE_HOME"
ENV_CONFIG = "KIOSK_MAINTENANCE_CONFIG"


def is_windows() -> bool:
    return sys.platform == "win32"


def base_dir() -> Path:
    """Return the machine-wide data directory.

    ``KIOSK_MAINTENANCE_HOME`` overrides the default; it exists for tests and
    for portable deployments.
    """

    override = os.environ.get(ENV_HOME)
    if override:
        return Path(override)
    if is_windows():
        program_data = os.environ.get("PROGRAMDATA") or r"C:\ProgramData"
        return Path(program_data) / APP_DIR_NAME
    xdg = os.environ.get("XDG_DATA_HOME")
    root = Path(xdg) if xdg else Path.home() / ".local" / "share"
    return root / POSIX_DIR_NAME


def config_path() -> Path:
    override = os.environ.get(ENV_CONFIG)
    if override:
        return Path(override)
    return base_dir() / "config.json"


def credentials_path() -> Path:
    return base_dir() / "credentials.json"


def log_dir() -> Path:
    return base_dir() / "logs"


def audit_log_path() -> Path:
    return log_dir() / "audit.log"


def service_log_path() -> Path:
    return log_dir() / "service.log"


def extra_commands_path() -> Path:
    return base_dir() / "commands.json"


def user_log_dir() -> Path:
    """Log directory for processes that run as the unprivileged kiosk user."""

    if is_windows():
        local = os.environ.get("LOCALAPPDATA")
        root = Path(local) if local else Path.home() / "AppData" / "Local"
        return root / APP_DIR_NAME / "logs"
    state = os.environ.get("XDG_STATE_HOME")
    root = Path(state) if state else Path.home() / ".local" / "state"
    return root / POSIX_DIR_NAME / "logs"


def project_root() -> Path:
    """Repository root (parent of the ``core`` package)."""

    return Path(__file__).resolve().parent.parent
