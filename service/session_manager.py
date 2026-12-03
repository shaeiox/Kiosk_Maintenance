"""Maintenance session lifecycle (FR-08).

A session is created only after a successful authentication, is bound to the
IPC connection it was created on, and is revoked when that connection drops.
Only the SHA-256 hash of the session token is kept in memory, so a memory dump
of the service does not reveal usable tokens.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from audit.audit_logger import AuditEvent
from core.codes import ErrorCode
from core.config import SessionConfig
from core.exceptions import SessionError
from core.models import Role, SessionInfo

TOKEN_BYTES = 32


def _hash_token(token: str) -> bytes:
    return hashlib.sha256(token.encode("ascii")).digest()


@dataclass
class Session:
    """Server-side session state. Never leaves the service as-is."""

    session_id: str
    username: str
    role: Role
    connection_id: str
    created_at: float
    last_activity: float
    expires_at: float
    token_hash: bytes
    elevated_until: float = 0.0
    busy: int = 0  # number of long-running actions in flight
    cancelled: threading.Event = field(default_factory=threading.Event, repr=False)

    @property
    def idle_for(self) -> float:
        return time.monotonic() - self.last_activity


class SessionManager:
    """Creates, validates and revokes maintenance sessions."""

    def __init__(
        self,
        config: SessionConfig,
        audit: Any,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._config = config
        self._audit = audit
        self._clock = clock
        self._lock = threading.RLock()
        self._sessions: dict[str, Session] = {}  # session_id -> session
        self._by_token: dict[bytes, Session] = {}

    # -- creation / lookup ------------------------------------------------ #
    def create(self, username: str, role: Role, connection_id: str) -> tuple[Session, str]:
        """Create a session and return it together with the one-time token."""

        with self._lock:
            now = self._clock()
            while len(self._sessions) >= self._config.max_sessions:
                oldest = min(self._sessions.values(), key=lambda s: s.created_at)
                self._terminate_locked(oldest, "superseded")
            token = secrets.token_urlsafe(TOKEN_BYTES)
            session = Session(
                session_id=secrets.token_hex(16),
                username=username,
                role=role,
                connection_id=connection_id,
                created_at=now,
                last_activity=now,
                expires_at=now + self._config.max_lifetime_seconds,
                token_hash=_hash_token(token),
            )
            self._sessions[session.session_id] = session
            self._by_token[session.token_hash] = session
        self._audit.log(
            AuditEvent.SESSION_CREATED,
            session_id=session.session_id,
            username=username,
            role=role.value,
            connection_id=connection_id,
            idle_timeout_seconds=self._config.idle_timeout_seconds,
            max_lifetime_seconds=self._config.max_lifetime_seconds,
        )
        return session, token

    def resolve(self, token: str | None, connection_id: str, *, touch: bool = True) -> Session:
        """Return the session for ``token`` or raise :class:`SessionError`."""

        if not token:
            raise SessionError("authentication is required", code=ErrorCode.SESSION_INVALID)
        with self._lock:
            session = self._by_token.get(_hash_token(token))
            if session is None or not hmac.compare_digest(session.token_hash, _hash_token(token)):
                raise SessionError("the session is not valid", code=ErrorCode.SESSION_INVALID)
            if session.connection_id != connection_id:
                raise SessionError(
                    "the session belongs to another connection",
                    code=ErrorCode.SESSION_REVOKED,
                )
            now = self._clock()
            if now >= session.expires_at:
                self._terminate_locked(session, "lifetime_expired")
                raise SessionError("the session has expired", code=ErrorCode.SESSION_EXPIRED)
            if now - session.last_activity >= self._config.idle_timeout_seconds:
                self._terminate_locked(session, "idle_timeout")
                raise SessionError(
                    "the session timed out because of inactivity",
                    code=ErrorCode.SESSION_IDLE_TIMEOUT,
                )
            if touch:
                session.last_activity = now
            return session

    # -- activity / elevation --------------------------------------------- #
    def touch(self, session: Session) -> None:
        with self._lock:
            session.last_activity = self._clock()

    def begin_activity(self, session: Session) -> None:
        """Mark the session busy so the reaper does not interrupt a long action."""

        with self._lock:
            session.busy += 1
            session.last_activity = self._clock()

    def end_activity(self, session: Session) -> None:
        with self._lock:
            session.busy = max(0, session.busy - 1)
            session.last_activity = self._clock()

    def elevate(self, session: Session) -> float:
        """Open the privileged-operation window; returns its remaining seconds."""

        with self._lock:
            now = self._clock()
            session.elevated_until = now + self._config.elevation_window_seconds
            session.last_activity = now
            return self._config.elevation_window_seconds

    def is_elevated(self, session: Session) -> bool:
        with self._lock:
            return session.elevated_until > self._clock()

    # -- termination ------------------------------------------------------ #
    def terminate(self, session_id: str, reason: str) -> bool:
        with self._lock:
            session = self._sessions.get(session_id)
            if session is None:
                return False
            self._terminate_locked(session, reason)
            return True

    def on_disconnect(self, connection_id: str, reason: str = "ipc_disconnected") -> int:
        """Revoke every session bound to a closed IPC connection."""

        with self._lock:
            doomed = [s for s in self._sessions.values() if s.connection_id == connection_id]
            for session in doomed:
                self._terminate_locked(session, reason)
            return len(doomed)

    def reap_expired(self) -> int:
        """Terminate idle or expired sessions; returns how many were closed."""

        with self._lock:
            now = self._clock()
            doomed: list[tuple[Session, str]] = []
            for session in self._sessions.values():
                if now >= session.expires_at:
                    doomed.append((session, "lifetime_expired"))
                elif not session.busy and now - session.last_activity >= self._config.idle_timeout_seconds:
                    doomed.append((session, "idle_timeout"))
            for session, reason in doomed:
                self._terminate_locked(session, reason)
            return len(doomed)

    def terminate_all(self, reason: str) -> int:
        with self._lock:
            count = len(self._sessions)
            for session in list(self._sessions.values()):
                self._terminate_locked(session, reason)
            return count

    def _terminate_locked(self, session: Session, reason: str) -> None:
        self._sessions.pop(session.session_id, None)
        self._by_token.pop(session.token_hash, None)
        session.token_hash = b""  # drop the lookup key as well
        session.cancelled.set()
        self._audit.log(
            AuditEvent.SESSION_TERMINATED,
            session_id=session.session_id,
            username=session.username,
            reason=reason,
            duration_seconds=round(self._clock() - session.created_at, 1),
        )

    # -- introspection ---------------------------------------------------- #
    def status(self, session: Session) -> SessionInfo:
        with self._lock:
            now = self._clock()
            return SessionInfo(
                session_id=session.session_id,
                username=session.username,
                role=session.role,
                idle_remaining_seconds=max(
                    0.0, self._config.idle_timeout_seconds - (now - session.last_activity)
                ),
                lifetime_remaining_seconds=max(0.0, session.expires_at - now),
                elevated_remaining_seconds=max(0.0, session.elevated_until - now),
            )

    def active_count(self) -> int:
        with self._lock:
            return len(self._sessions)

    def clear_token(self, session: Session) -> None:
        """Best-effort wipe of the token hash for an ended session."""

        with self._lock:
            session.token_hash = b""
