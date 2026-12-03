"""IPC-facing authentication operations.

This is the only place where authentication results are turned into sessions
and where authentication events reach the audit log.
"""

from __future__ import annotations

from typing import Any

from audit.audit_logger import AuditEvent
from authentication.auth_manager import AuthManager
from core.codes import ErrorCode
from core.exceptions import CredentialStoreError, MaintenanceError
from core.models import AuthStatus, PeerInfo
from service.session_manager import Session, SessionManager

MAX_USERNAME_LENGTH = 64


def _audit_username(username: Any) -> str:
    text = str(username or "").strip()
    return text[:MAX_USERNAME_LENGTH] if text else "<empty>"


class AuthHandler:
    """Bridges the IPC methods ``auth.*`` and ``session.logout`` to the backend."""

    def __init__(self, auth_manager: AuthManager, session_manager: SessionManager, audit: Any) -> None:
        self._auth = auth_manager
        self._sessions = session_manager
        self._audit = audit

    # -- challenge / login ------------------------------------------------- #
    def challenge(self, params: dict[str, Any], peer: PeerInfo) -> dict[str, Any]:
        username = params.get("username")
        if not isinstance(username, str) or not username.strip() or len(username) > MAX_USERNAME_LENGTH:
            raise MaintenanceError("a username is required", code=ErrorCode.INVALID_PARAMS)
        challenge = self._auth.create_challenge(username)
        return challenge.to_client_dict()

    def login(self, params: dict[str, Any], connection_id: str, peer: PeerInfo) -> dict[str, Any]:
        username = params.get("username")
        outcome = self._auth.authenticate(
            username,
            params.get("challenge_id"),
            params.get("client_nonce"),
            params.get("proof"),
        )
        peer_fields = {"peer_pid": peer.pid, "peer_sid": peer.sid, "connection_id": connection_id}
        if outcome.succeeded and outcome.role is not None:
            session, token = self._sessions.create(outcome.username, outcome.role, connection_id)
            self._audit.log(
                AuditEvent.AUTH_SUCCESS,
                username=outcome.username,
                role=outcome.role.value,
                session_id=session.session_id,
                **peer_fields,
            )
            return {"token": token, "session": self._sessions.status(session).to_dict()}

        reason = outcome.reason or outcome.status.value
        self._audit.log(
            AuditEvent.AUTH_FAILURE,
            username=_audit_username(username),
            reason=reason,
            **peer_fields,
        )
        if outcome.status is AuthStatus.LOCKED_OUT:
            raise MaintenanceError(
                "too many failed attempts; wait before trying again",
                code=ErrorCode.AUTH_LOCKED_OUT,
                details={"retry_after_seconds": round(outcome.retry_after_seconds, 1)},
            )
        if outcome.status is AuthStatus.CHALLENGE_INVALID:
            raise MaintenanceError(
                "the authentication challenge expired; please try again",
                code=ErrorCode.AUTH_CHALLENGE_INVALID,
            )
        if outcome.status is AuthStatus.DISABLED:
            raise MaintenanceError("this account is disabled", code=ErrorCode.AUTH_DISABLED)
        if reason == "store_unavailable":
            raise MaintenanceError(
                "authentication is temporarily unavailable",
                code=ErrorCode.CREDENTIAL_STORE_ERROR,
            )
        raise MaintenanceError("invalid username or password", code=ErrorCode.AUTH_FAILED)

    # -- elevation / logout ------------------------------------------------ #
    def elevate(self, params: dict[str, Any], session: Session) -> dict[str, Any]:
        outcome = self._auth.authenticate(
            session.username,
            params.get("challenge_id"),
            params.get("client_nonce"),
            params.get("proof"),
        )
        if outcome.succeeded:
            window = self._sessions.elevate(session)
            self._audit.log(
                AuditEvent.ELEVATION_GRANTED,
                username=session.username,
                session_id=session.session_id,
                connection_id=session.connection_id,
                window_seconds=window,
            )
            return {"session": self._sessions.status(session).to_dict()}

        self._audit.log(
            AuditEvent.ELEVATION_DENIED,
            username=session.username,
            session_id=session.session_id,
            connection_id=session.connection_id,
            reason=outcome.reason or outcome.status.value,
        )
        if outcome.status is AuthStatus.LOCKED_OUT:
            raise MaintenanceError(
                "too many failed attempts; wait before trying again",
                code=ErrorCode.AUTH_LOCKED_OUT,
                details={"retry_after_seconds": round(outcome.retry_after_seconds, 1)},
            )
        if outcome.status is AuthStatus.CHALLENGE_INVALID:
            raise MaintenanceError(
                "the confirmation challenge expired; please try again",
                code=ErrorCode.AUTH_CHALLENGE_INVALID,
            )
        raise MaintenanceError("password confirmation failed", code=ErrorCode.AUTH_FAILED)

    def logout(self, session: Session) -> dict[str, Any]:
        self._sessions.terminate(session.session_id, "logout")
        return {}

    # -- error translation ------------------------------------------------- #
    def translate_store_error(self, exc: CredentialStoreError) -> MaintenanceError:
        """Turn a store failure into a generic client error (details stay in the log)."""

        self._audit.log(AuditEvent.SERVICE_ERROR, component="credential_store", error=exc.message)
        return MaintenanceError(
            "authentication is temporarily unavailable",
            code=ErrorCode.CREDENTIAL_STORE_ERROR,
        )
