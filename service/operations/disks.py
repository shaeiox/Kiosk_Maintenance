"""Disk information (read-only)."""

from __future__ import annotations

import os
from typing import Any

import psutil

from core.models import ActionResult
from service.operations.base import OperationContext, human_bytes, table_result


def _volume_label(mount: str) -> tuple[str, str]:
    """Return ``(label, filesystem)`` for a Windows volume."""

    if os.name != "nt":
        return "", ""
    import pywintypes
    import win32api

    try:
        _root, label, _serial, _max_component, flags, filesystem = win32api.GetVolumeInformation(mount)
    except (pywintypes.error, OSError):
        return "", ""
    return label or "", filesystem or ((flags and "NTFS") or "")


def volumes(params: dict[str, Any], ctx: OperationContext) -> ActionResult:
    """List mounted volumes with capacity and free space."""

    rows: list[dict[str, Any]] = []
    for partition in psutil.disk_partitions(all=False):
        mount = partition.mountpoint
        try:
            usage = psutil.disk_usage(mount)
        except (PermissionError, OSError):
            rows.append(
                {
                    "Drive": mount,
                    "Label": "-",
                    "File system": partition.fstype or "-",
                    "Type": partition.opts or "-",
                    "Total": "-",
                    "Used": "-",
                    "Free": "-",
                    "Used %": "-",
                }
            )
            continue
        label, filesystem = _volume_label(mount)
        rows.append(
            {
                "Drive": mount,
                "Label": label or "-",
                "File system": filesystem or partition.fstype or "-",
                "Type": partition.opts or "-",
                "Total": human_bytes(usage.total),
                "Used": human_bytes(usage.used),
                "Free": human_bytes(usage.free),
                "Used %": f"{usage.percent:.1f}",
            }
        )
    columns = ["Drive", "Label", "File system", "Type", "Total", "Used", "Free", "Used %"]
    return table_result("disks.volumes", columns, rows)
