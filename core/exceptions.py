"""Exception hierarchy shared by the launcher, the UI, the service and the tools.

Every exception carries a stable :class:`~core.codes.ErrorCode` so that the IPC
layer can translate failures into protocol errors without leaking internal
details (stack traces, file system paths, Win32 error texts) to the client.
"""

from __future__ import annotations

from typing import Any

from core.codes import ErrorCode


class MaintenanceError(Exception):
    """Base class for every error raised by this product."""

    code: ErrorCode = ErrorCode.INTERNAL_ERROR

    def __init__(
        self,
        message: str = "",
        *,
        code: ErrorCode | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message or (code or self.code).value)
        self.message = message or (code or self.code).value
        if code is not None:
            self.code = code
        self.details: dict[str, Any] = details or {}

    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.message


class ConfigError(MaintenanceError):
    code = ErrorCode.CONFIG_ERROR


class CredentialStoreError(MaintenanceError):
    """The credential store is missing, malformed or insecurely protected."""

    code = ErrorCode.CREDENTIAL_STORE_ERROR


class AuthenticationError(MaintenanceError):
    code = ErrorCode.AUTH_FAILED


class SessionError(MaintenanceError):
    """No valid session (expired, idle-timed-out, revoked or never created)."""

    code = ErrorCode.SESSION_INVALID


class AuthorizationError(MaintenanceError):
    """The session is valid but not allowed to perform the requested action."""

    code = ErrorCode.NOT_AUTHORIZED


class ActionNotFoundError(MaintenanceError):
    code = ErrorCode.ACTION_NOT_FOUND


class InvalidParamsError(MaintenanceError):
    code = ErrorCode.INVALID_PARAMS


class ExecutionError(MaintenanceError):
    """A maintenance action could not be executed (spawn failure, timeout ...)."""

    code = ErrorCode.EXECUTION_FAILED


class UnsupportedPlatformError(MaintenanceError):
    """A Windows-only operation was requested on another platform."""

    code = ErrorCode.UNSUPPORTED_PLATFORM


class ProtocolError(MaintenanceError):
    """A frame or message violates the IPC protocol."""

    code = ErrorCode.PROTOCOL_ERROR


class ReplayError(MaintenanceError):
    """A request was replayed or arrived out of sequence."""

    code = ErrorCode.REPLAY_DETECTED


class TransportError(MaintenanceError):
    code = ErrorCode.TRANSPORT_ERROR


class ConnectionClosedError(TransportError):
    code = ErrorCode.CONNECTION_CLOSED


class TransportTimeoutError(TransportError):
    code = ErrorCode.TIMEOUT


class ServiceUnavailableError(TransportError):
    code = ErrorCode.SERVICE_UNAVAILABLE
