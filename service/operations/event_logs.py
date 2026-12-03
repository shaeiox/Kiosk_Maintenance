"""Windows Event Log queries (read-only) and log clearing (privileged)."""

from __future__ import annotations

import time
from datetime import datetime
from typing import Any

from core.exceptions import ExecutionError
from core.models import ActionResult
from service.operations.base import OperationContext, require_windows, table_result

EVENTLOG_ERROR_TYPE = 1
EVENTLOG_WARNING_TYPE = 2
EVENTLOG_INFORMATION_TYPE = 4
EVENTLOG_AUDIT_SUCCESS = 8
EVENTLOG_AUDIT_FAILURE = 16

_LEVELS: dict[str, int] = {
    "error": EVENTLOG_ERROR_TYPE,
    "warning": EVENTLOG_WARNING_TYPE,
    "information": EVENTLOG_INFORMATION_TYPE,
    "audit_success": EVENTLOG_AUDIT_SUCCESS,
    "audit_failure": EVENTLOG_AUDIT_FAILURE,
}

_TYPE_NAMES = {
    EVENTLOG_ERROR_TYPE: "error",
    EVENTLOG_WARNING_TYPE: "warning",
    EVENTLOG_INFORMATION_TYPE: "information",
    EVENTLOG_AUDIT_SUCCESS: "audit success",
    EVENTLOG_AUDIT_FAILURE: "audit failure",
}

MAX_MESSAGE_LENGTH = 300
_READ_BATCH = 64


def _to_epoch(value: Any) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        try:
            return float(value.timestamp())
        except (AttributeError, TypeError, ValueError):
            return 0.0


def _field(record: Any, name: str, default: Any = None) -> Any:
    if isinstance(record, dict):
        return record.get(name, default)
    return getattr(record, name, default)


def _message(record: Any, log_name: str) -> str:
    text = ""
    try:
        import win32evtlogutil

        formatted = win32evtlogutil.SafeFormatMessage(record, log_name)
        if isinstance(formatted, str):
            text = formatted
    except Exception:  # noqa: BLE001 - the provider message DLL may be missing
        text = ""
    if not text:
        inserts = _field(record, "StringInserts") or []
        text = " | ".join(str(item) for item in inserts if item)
    text = " ".join(text.split())
    if len(text) > MAX_MESSAGE_LENGTH:
        text = text[: MAX_MESSAGE_LENGTH - 3] + "..."
    return text or "-"


def query(params: dict[str, Any], ctx: OperationContext) -> ActionResult:
    """Return the most recent events of a classic Windows event log."""

    require_windows(ctx, "event log queries")
    import pywintypes
    import win32evtlog

    log_name = params["log"]
    level = params.get("level", "all")
    max_events = int(params.get("max_events", 100))
    hours = int(params.get("hours", 24))
    wanted_type = _LEVELS.get(level)
    cutoff = time.time() - hours * 3600

    try:
        handle = win32evtlog.OpenEventLog(None, log_name)
    except pywintypes.error as exc:
        raise ExecutionError(f"cannot open the {log_name} event log (winerror {exc.winerror})") from exc

    flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
    rows: list[dict[str, Any]] = []
    try:
        while len(rows) < max_events:
            try:
                records = win32evtlog.ReadEventLog(handle, flags, 0)
            except pywintypes.error as exc:
                if exc.winerror == 38:  # ERROR_HANDLE_EOF: reached the oldest record
                    break
                raise ExecutionError(
                    f"cannot read the {log_name} event log (winerror {exc.winerror})"
                ) from exc
            if not records:
                break
            reached_cutoff = False
            for record in records:
                generated = _to_epoch(_field(record, "TimeGenerated"))
                if generated and generated < cutoff:
                    reached_cutoff = True
                    break
                event_type = int(_field(record, "EventType", 0) or 0)
                if wanted_type is not None and event_type != wanted_type:
                    continue
                rows.append(
                    {
                        "Time": datetime.fromtimestamp(generated).isoformat(timespec="seconds")
                        if generated
                        else "-",
                        "Level": _TYPE_NAMES.get(event_type, str(event_type)),
                        "Source": _field(record, "SourceName", "-") or "-",
                        "Event ID": int(_field(record, "EventID", 0) or 0) & 0xFFFF,
                        "Message": _message(record, log_name),
                    }
                )
                if len(rows) >= max_events:
                    break
            if reached_cutoff:
                break
    finally:
        win32evtlog.CloseEventLog(handle)

    columns = ["Time", "Level", "Source", "Event ID", "Message"]
    return table_result("eventlogs.query", columns, rows)


def clear(params: dict[str, Any], ctx: OperationContext) -> ActionResult:
    """Clear a classic event log (System or Application only)."""

    require_windows(ctx, "event log management")
    import pywintypes
    import win32evtlog

    log_name = params["log"]
    try:
        handle = win32evtlog.OpenEventLog(None, log_name)
    except pywintypes.error as exc:
        raise ExecutionError(f"cannot open the {log_name} event log (winerror {exc.winerror})") from exc
    try:
        win32evtlog.ClearEventLog(handle, None)
    except pywintypes.error as exc:
        raise ExecutionError(f"cannot clear the {log_name} event log (winerror {exc.winerror})") from exc
    finally:
        win32evtlog.CloseEventLog(handle)
    return ActionResult(
        action_id="eventlogs.clear", ok=True, stdout=f"The {log_name} event log was cleared.\n"
    )
