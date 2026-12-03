"""Shared helpers for the native maintenance operations."""

from __future__ import annotations

import sys
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from core.config import AppConfig
from core.exceptions import UnsupportedPlatformError
from core.models import ActionResult


@dataclass(frozen=True)
class OperationContext:
    """Everything a native operation may need besides its parameters."""

    config: AppConfig
    service_name: str = "KioskMaintenance"
    is_windows: bool = field(default_factory=lambda: sys.platform == "win32")


def require_windows(ctx: OperationContext, feature: str) -> None:
    if not ctx.is_windows:
        raise UnsupportedPlatformError(f"{feature} is only available on Windows")


def kv_result(action_id: str, mapping: Mapping[str, Any]) -> ActionResult:
    return ActionResult(action_id=action_id, data=dict(mapping))


def table_result(action_id: str, columns: list[str], rows: list[dict[str, Any]]) -> ActionResult:
    return ActionResult(action_id=action_id, data=rows, columns=columns)


def human_bytes(value: Any) -> str:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return "-"
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(number) < 1024.0 or unit == "TiB":
            return f"{number:.1f} {unit}" if unit != "B" else f"{int(number)} B"
        number /= 1024.0
    return f"{number:.1f} TiB"  # pragma: no cover - unreachable


def human_duration(seconds: Any) -> str:
    try:
        total = int(float(seconds))
    except (TypeError, ValueError):
        return "-"
    days, rest = divmod(max(total, 0), 86400)
    hours, rest = divmod(rest, 3600)
    minutes, secs = divmod(rest, 60)
    if days:
        return f"{days}d {hours}h {minutes}m"
    if hours:
        return f"{hours}h {minutes}m"
    if minutes:
        return f"{minutes}m {secs}s"
    return f"{secs}s"
