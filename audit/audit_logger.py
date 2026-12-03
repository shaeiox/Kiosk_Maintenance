"""Tamper-evident audit logging.

Every security-relevant event is written as one JSON object per line. Each
record contains the hash of the previous record, so removing or editing a line
breaks the chain and is detected by :func:`verify_chain`.

Two rules are enforced by the logger itself:

* fields whose name looks like a secret (password, token, proof, hash ...) are
  replaced by ``[REDACTED]``;
* values are length-limited so that command output cannot flood the log.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import socket
import sys
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64
REDACTED = "[REDACTED]"
MAX_FIELD_LENGTH = 2048
MAX_FIELDS = 64

_SENSITIVE_SUBSTRINGS = (
    "password",
    "passwd",
    "secret",
    "token",
    "proof",
    "credential",
    "authorization",
    "cookie",
    "private_key",
    "api_key",
)
_SENSITIVE_EXACT = frozenset({"pwd", "hash", "password_hash", "session_token", "key"})


class AuditEvent(str, Enum):
    """Events required by FR-09 plus a few operational ones."""

    SERVICE_STARTED = "service_started"
    SERVICE_STOPPED = "service_stopped"
    SERVICE_ERROR = "service_error"

    AUTH_SUCCESS = "auth_success"
    AUTH_FAILURE = "auth_failure"
    ELEVATION_GRANTED = "elevation_granted"
    ELEVATION_DENIED = "elevation_denied"

    SESSION_CREATED = "session_created"
    SESSION_TERMINATED = "session_terminated"

    COMMAND_EXECUTED = "command_executed"
    COMMAND_RESULT = "command_result"
    PRIVILEGED_OPERATION = "privileged_operation"
    ACCESS_DENIED = "access_denied"


#: Events that are additionally mirrored to the Windows Application event log.
_EVENT_LOG_TYPES: dict[AuditEvent, tuple[str, int]] = {
    AuditEvent.SERVICE_STARTED: ("info", 1000),
    AuditEvent.SERVICE_STOPPED: ("info", 1001),
    AuditEvent.SERVICE_ERROR: ("error", 1002),
    AuditEvent.AUTH_SUCCESS: ("success", 1100),
    AuditEvent.AUTH_FAILURE: ("error", 1101),
    AuditEvent.ELEVATION_GRANTED: ("success", 1102),
    AuditEvent.ELEVATION_DENIED: ("error", 1103),
    AuditEvent.SESSION_CREATED: ("info", 1200),
    AuditEvent.SESSION_TERMINATED: ("info", 1201),
    AuditEvent.PRIVILEGED_OPERATION: ("warning", 1300),
    AuditEvent.ACCESS_DENIED: ("warning", 1301),
}


def _is_sensitive_key(key: str) -> bool:
    lowered = key.strip().lower()
    if lowered in _SENSITIVE_EXACT:
        return True
    return any(marker in lowered for marker in _SENSITIVE_SUBSTRINGS)


def sanitize_value(key: str, value: Any) -> Any:
    """Return a log-safe representation of ``value``."""

    if _is_sensitive_key(key):
        return REDACTED
    if isinstance(value, str):
        if value.startswith("$argon2"):
            return REDACTED
        if len(value) > MAX_FIELD_LENGTH:
            return value[:MAX_FIELD_LENGTH] + f"...[truncated {len(value) - MAX_FIELD_LENGTH} chars]"
        return value
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    if isinstance(value, dict):
        return {str(k): sanitize_value(str(k), v) for k, v in list(value.items())[:MAX_FIELDS]}
    if isinstance(value, (list, tuple)):
        return [sanitize_value(key, item) for item in list(value)[:MAX_FIELDS]]
    return sanitize_value(key, str(value))


def sanitize_fields(fields: dict[str, Any]) -> dict[str, Any]:
    return {str(key): sanitize_value(str(key), value) for key, value in list(fields.items())[:MAX_FIELDS]}


def _canonical(record: dict[str, Any]) -> bytes:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def record_hash(record_without_hash: dict[str, Any], previous_hash: str) -> str:
    return hashlib.sha256(previous_hash.encode("ascii") + _canonical(record_without_hash)).hexdigest()


@dataclass(frozen=True)
class ChainVerification:
    ok: bool
    records: int
    first_bad_line: int | None = None
    reason: str = ""


def _is_sha256_hex(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(ch in "0123456789abcdef" for ch in value)


def verify_chain(paths: list[Path], *, require_genesis: bool = False) -> ChainVerification:
    """Verify the hash chain of a set of audit files, oldest first.

    When ``require_genesis`` is ``True`` the first record must link to
    :data:`GENESIS_HASH` (detecting deletion of initial records). When ``False``
    (for example after older backups have legitimately rotated off disk), the
    first record's ``prev`` must still be a valid SHA-256 digest and every
    record across every file must form an unbroken chain.
    """

    previous: str | None = GENESIS_HASH if require_genesis else None
    count = 0
    for path in paths:
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            return ChainVerification(False, count, None, f"cannot read {path}: {exc}")
        for number, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                return ChainVerification(False, count, number, f"{path}: line is not valid JSON")
            rec_prev = record.get("prev")
            if previous is None:
                if not _is_sha256_hex(rec_prev):
                    return ChainVerification(False, count, number, f"{path}: invalid anchor hash")
                previous = rec_prev
            elif rec_prev != previous:
                return ChainVerification(False, count, number, f"{path}: previous-hash mismatch")
            body = {key: value for key, value in record.items() if key != "hash"}
            if record.get("hash") != record_hash(body, previous):
                return ChainVerification(False, count, number, f"{path}: record hash mismatch")
            previous = record["hash"]
            count += 1
    return ChainVerification(True, count)


class AuditLogger:
    """Append-only, hash-chained JSON audit log with size-based rotation."""

    def __init__(
        self,
        path: str | Path,
        *,
        max_bytes: int = 5_000_000,
        backup_count: int = 5,
        event_source: str = "KioskMaintenance",
        windows_event_log: bool = True,
        wall_clock: Any = time.time,
    ) -> None:
        self.path = Path(path)
        self.max_bytes = max_bytes
        self.backup_count = backup_count
        self.event_source = event_source
        self.windows_event_log = windows_event_log
        self.degraded = False
        self._wall_clock = wall_clock
        self._lock = threading.RLock()
        self._handle: Any = None
        self._size = 0
        self._previous_hash = GENESIS_HASH
        self._host = socket.gethostname()

    # -- lifecycle -------------------------------------------------------- #
    def open(self) -> None:
        """Open the log file and resume the hash chain from the last record."""

        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._previous_hash = self._read_last_hash()
            self._open_file()

    def close(self) -> None:
        with self._lock:
            if self._handle is not None:
                try:
                    self._handle.close()
                finally:
                    self._handle = None

    def _open_file(self) -> None:
        self._handle = self.path.open("a", encoding="utf-8", newline="\n")
        self._size = self.path.stat().st_size

    def _backup_paths(self) -> list[Path]:
        """Existing audit files, oldest first."""

        backups = [
            self.path.with_name(f"{self.path.name}.{index}") for index in range(self.backup_count, 0, -1)
        ]
        return [p for p in backups if p.exists()] + ([self.path] if self.path.exists() else [])

    def _read_last_hash(self) -> str:
        for candidate in reversed(self._backup_paths()):
            try:
                with candidate.open("r", encoding="utf-8", errors="replace") as handle:
                    last = ""
                    for line in handle:
                        if line.strip():
                            last = line
            except OSError:
                continue
            if not last:
                continue
            try:
                record = json.loads(last)
            except json.JSONDecodeError:
                continue
            value = record.get("hash")
            if isinstance(value, str) and len(value) == 64:
                return value
        return GENESIS_HASH

    def _rotate(self) -> None:
        if self._handle is not None:
            self._handle.close()
            self._handle = None
        if self.backup_count > 0:
            oldest = self.path.with_name(f"{self.path.name}.{self.backup_count}")
            if oldest.exists():
                oldest.unlink()
            for index in range(self.backup_count - 1, 0, -1):
                source = self.path.with_name(f"{self.path.name}.{index}")
                if source.exists():
                    source.replace(self.path.with_name(f"{self.path.name}.{index + 1}"))
            self.path.replace(self.path.with_name(f"{self.path.name}.1"))
        else:
            self.path.unlink(missing_ok=True)
        self._open_file()

    # -- writing ---------------------------------------------------------- #
    def log(self, event: AuditEvent | str, **fields: Any) -> None:
        """Record one audit event. Never raises."""

        try:
            name = event.value if isinstance(event, AuditEvent) else str(event)
            with self._lock:
                if self._handle is None:
                    self.open()
                record = self._build_record(name, fields)
                line = json.dumps(record, separators=(",", ":"), ensure_ascii=False) + "\n"
                encoded = line.encode("utf-8")
                if self._size and self._size + len(encoded) > self.max_bytes:
                    self._rotate()
                self._handle.write(line)
                self._handle.flush()
                self._size += len(encoded)
                self._previous_hash = record["hash"]
                self.degraded = False
            self._report_to_event_log(name, record)
        except Exception as exc:  # noqa: BLE001 - auditing must never crash the service
            self.degraded = True
            self._report_failure(event, exc)

    def _build_record(self, name: str, fields: dict[str, Any]) -> dict[str, Any]:
        timestamp = datetime.fromtimestamp(self._wall_clock(), tz=UTC).isoformat(timespec="milliseconds")
        body = {
            "ts": timestamp,
            "event": name,
            "host": self._host,
            "pid": os.getpid(),
            "fields": sanitize_fields(fields),
            "prev": self._previous_hash,
        }
        body["hash"] = record_hash(body, self._previous_hash)
        return body

    # -- Windows event log ------------------------------------------------ #
    def _report_to_event_log(self, name: str, record: dict[str, Any]) -> None:
        if not self.windows_event_log or sys.platform != "win32":
            return
        try:
            event = AuditEvent(name)
        except ValueError:
            return
        mapping = _EVENT_LOG_TYPES.get(event)
        if mapping is None:
            return
        kind, event_id = mapping
        try:
            import win32con
            import win32evtlogutil

            event_type = {
                "error": win32con.EVENTLOG_ERROR_TYPE,
                "warning": win32con.EVENTLOG_WARNING_TYPE,
                "success": win32con.EVENTLOG_SUCCESS,
                "info": win32con.EVENTLOG_INFORMATION_TYPE,
            }[kind]
            summary = json.dumps(
                {"event": name, "fields": record["fields"]},
                separators=(",", ":"),
                ensure_ascii=False,
            )
            win32evtlogutil.ReportEvent(self.event_source, event_type, 0, event_id, None, [summary])
        except Exception:  # noqa: BLE001 - the event source may not be registered yet
            pass

    def _report_failure(self, event: AuditEvent | str, exc: Exception) -> None:
        name = event.value if isinstance(event, AuditEvent) else str(event)
        message = f"audit log write failed for event {name!r}: {exc}"
        print(message, file=sys.stderr)
        if sys.platform != "win32" or not self.windows_event_log:
            return
        try:
            import win32con
            import win32evtlogutil

            win32evtlogutil.ReportEvent(
                self.event_source,
                win32con.EVENTLOG_ERROR_TYPE,
                0,
                1002,
                None,
                [message],
            )
        except Exception:  # noqa: BLE001
            pass


class MemoryAuditLogger:
    """In-memory audit sink used by the tests and the development runner."""

    def __init__(self) -> None:
        self.records: list[dict[str, Any]] = []
        self._lock = threading.Lock()

    def log(self, event: AuditEvent | str, **fields: Any) -> None:
        name = event.value if isinstance(event, AuditEvent) else str(event)
        with self._lock:
            self.records.append({"event": name, "fields": sanitize_fields(fields)})

    def events(self, event: AuditEvent | str) -> list[dict[str, Any]]:
        name = event.value if isinstance(event, AuditEvent) else str(event)
        with self._lock:
            return [record for record in self.records if record["event"] == name]

    def open(self) -> None:
        return None

    def close(self) -> None:
        return None


def build_audit_logger(config: Any, log_dir: Path) -> AuditLogger:
    """Create the audit logger described by :class:`core.config.AuditConfig`."""

    return AuditLogger(
        log_dir / config.log_file,
        max_bytes=config.max_bytes,
        backup_count=config.backup_count,
        event_source=config.event_source,
        windows_event_log=config.windows_event_log,
    )


def host_info() -> dict[str, Any]:
    """Small helper for service start/stop records."""

    return {"python": platform.python_version(), "platform": platform.platform()}
