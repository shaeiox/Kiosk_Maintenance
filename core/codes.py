"""Stable error identifiers.

Kept in its own module so that both :mod:`core.exceptions` and
:mod:`core.models` can use it without creating an import cycle.
"""

from __future__ import annotations

from enum import Enum


class ErrorCode(str, Enum):
    """Stable error identifiers used on the wire and in the audit log."""

    OK = "ok"
    INTERNAL_ERROR = "internal_error"
    CONFIG_ERROR = "config_error"
    PROTOCOL_ERROR = "protocol_error"
    REPLAY_DETECTED = "replay_detected"
    TRANSPORT_ERROR = "transport_error"
    CONNECTION_CLOSED = "connection_closed"
    SERVICE_UNAVAILABLE = "service_unavailable"
    TIMEOUT = "timeout"

    AUTH_FAILED = "auth_failed"
    AUTH_LOCKED_OUT = "auth_locked_out"
    AUTH_DISABLED = "auth_disabled"
    AUTH_CHALLENGE_INVALID = "auth_challenge_invalid"
    CREDENTIAL_STORE_ERROR = "credential_store_error"

    SESSION_INVALID = "session_invalid"
    SESSION_EXPIRED = "session_expired"
    SESSION_IDLE_TIMEOUT = "session_idle_timeout"
    SESSION_REVOKED = "session_revoked"

    NOT_AUTHORIZED = "not_authorized"
    ELEVATION_REQUIRED = "elevation_required"
    CONFIRMATION_REQUIRED = "confirmation_required"

    ACTION_NOT_FOUND = "action_not_found"
    INVALID_PARAMS = "invalid_params"
    EXECUTION_FAILED = "execution_failed"
    UNSUPPORTED_PLATFORM = "unsupported_platform"
    TOO_MANY_REQUESTS = "too_many_requests"
