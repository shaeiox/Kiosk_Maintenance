"""Authentication backend: challenge-response verification and lockout.

This module runs inside the Windows service. It owns the brute-force policy and
decides whether a proof presented by a client is valid; it never sees a
password and never writes to the audit log itself (the IPC handler does that so
that every security event is recorded in one place).
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from authentication.credential_store import (
    USERNAME_RE,
    Argon2Params,
    CredentialRecord,
    CredentialStore,
    parse_hash,
)
from authentication.proof import (
    NONCE_BYTES,
    PROOF_BYTES,
    compute_proof,
    constant_time_equal,
    decode_hex,
    new_nonce,
)
from core.config import AuthConfig
from core.exceptions import CredentialStoreError
from core.models import AuthOutcome, AuthStatus

MAX_TRACKED_USERNAMES = 1024
CHALLENGE_ID_BYTES = 16


@dataclass(frozen=True)
class AuthPolicy:
    max_failed_attempts: int = 5
    lockout_seconds: int = 300
    max_lockout_seconds: int = 3600
    challenge_ttl_seconds: int = 60
    max_pending_challenges: int = 256

    @classmethod
    def from_config(cls, config: AuthConfig) -> AuthPolicy:
        return cls(
            max_failed_attempts=config.max_failed_attempts,
            lockout_seconds=config.lockout_seconds,
            max_lockout_seconds=config.max_lockout_seconds,
            challenge_ttl_seconds=config.challenge_ttl_seconds,
            max_pending_challenges=config.max_pending_challenges,
        )


@dataclass(frozen=True)
class Challenge:
    """A single-use authentication challenge handed to a client."""

    challenge_id: str
    username: str
    server_nonce: bytes
    salt: bytes
    params: Argon2Params
    created_at: float

    def to_client_dict(self) -> dict[str, Any]:
        return {
            "challenge_id": self.challenge_id,
            "username": self.username,
            "server_nonce": self.server_nonce.hex(),
            "salt": self.salt.hex(),
            "kdf": self.params.to_client_dict(),
        }


@dataclass
class _AttemptState:
    failures: int = 0
    locked_until: float = 0.0
    lockout_count: int = 0
    last_failure: float = 0.0


def canonical_username(username: Any) -> str:
    return str(username or "").strip().lower()


class AuthManager:
    """Verifies proofs against the credential store and enforces lockout."""

    def __init__(
        self,
        store: CredentialStore,
        policy: AuthPolicy | None = None,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._store = store
        self._policy = policy or AuthPolicy()
        self._clock = clock
        self._lock = threading.Lock()
        self._challenges: OrderedDict[str, Challenge] = OrderedDict()
        self._attempts: OrderedDict[str, _AttemptState] = OrderedDict()
        # Per-process secrets used to make unknown users indistinguishable.
        self._secret = secrets.token_bytes(32)
        self._dummy_digest = secrets.token_bytes(32)

    @property
    def policy(self) -> AuthPolicy:
        return self._policy

    # -- challenges ------------------------------------------------------- #
    def create_challenge(self, username: Any) -> Challenge:
        """Issue a challenge for ``username``.

        Unknown or malformed usernames still receive a challenge built from
        deterministic pseudo-random values, so the response cannot be used to
        enumerate accounts.
        """

        name = canonical_username(username)
        with self._lock:
            now = self._clock()
            self._purge_expired(now)
            while len(self._challenges) >= self._policy.max_pending_challenges:
                self._challenges.popitem(last=False)
            salt, params = self._salt_and_params(name)
            challenge = Challenge(
                challenge_id=secrets.token_hex(CHALLENGE_ID_BYTES),
                username=name,
                server_nonce=new_nonce(),
                salt=salt,
                params=params,
                created_at=now,
            )
            self._challenges[challenge.challenge_id] = challenge
            return challenge

    def _salt_and_params(self, name: str) -> tuple[bytes, Argon2Params]:
        record = self._lookup(name)
        if record is None:
            fake = hmac.new(self._secret, name.encode("utf-8"), hashlib.sha256).digest()
            return fake[: self._store.params.salt_len], self._store.params
        parsed = parse_hash(record.hash)
        return parsed.salt, parsed.params

    def _purge_expired(self, now: float) -> None:
        ttl = self._policy.challenge_ttl_seconds
        expired = [key for key, item in self._challenges.items() if now - item.created_at > ttl]
        for key in expired:
            del self._challenges[key]

    # -- verification ----------------------------------------------------- #
    def authenticate(
        self,
        username: Any,
        challenge_id: Any,
        client_nonce: Any,
        proof: Any,
    ) -> AuthOutcome:
        """Validate one authentication attempt (login or step-up elevation)."""

        name = canonical_username(username)
        with self._lock:
            now = self._clock()
            challenge = self._challenges.pop(str(challenge_id or ""), None)
            if challenge is None or challenge.username != name:
                return AuthOutcome(AuthStatus.CHALLENGE_INVALID, username=name, reason="unknown_challenge")
            if now - challenge.created_at > self._policy.challenge_ttl_seconds:
                return AuthOutcome(AuthStatus.CHALLENGE_INVALID, username=name, reason="challenge_expired")

            state = self._state(name)
            retry_after = state.locked_until - now
            if retry_after > 0:
                return AuthOutcome(
                    AuthStatus.LOCKED_OUT,
                    username=name,
                    retry_after_seconds=retry_after,
                    reason="locked_out",
                )
            if state.locked_until and now - state.locked_until > self._policy.max_lockout_seconds:
                state.lockout_count = 0

            nonce_bytes = decode_hex(client_nonce, expected_lengths=(NONCE_BYTES,))
            proof_bytes = decode_hex(proof, expected_lengths=(PROOF_BYTES,))
            if nonce_bytes is None or proof_bytes is None:
                return self._failure(state, now, name, "malformed_proof")

            try:
                record = self._lookup(name)
                key = self._dummy_digest if record is None else parse_hash(record.hash).digest
            except CredentialStoreError:
                # A broken or insecure store must fail closed.
                return AuthOutcome(AuthStatus.INVALID_CREDENTIALS, username=name, reason="store_unavailable")

            expected = compute_proof(key, name, challenge.server_nonce, nonce_bytes)
            if not constant_time_equal(expected, proof_bytes):
                return self._failure(state, now, name, "bad_proof")
            if record is None:  # pragma: no cover - unreachable without the dummy key
                return self._failure(state, now, name, "unknown_user")
            if record.disabled:
                return AuthOutcome(
                    AuthStatus.DISABLED,
                    username=name,
                    role=record.role,
                    reason="account_disabled",
                )

            state.failures = 0
            state.locked_until = 0.0
            state.lockout_count = 0
            return AuthOutcome(AuthStatus.SUCCESS, username=name, role=record.role)

    def _failure(self, state: _AttemptState, now: float, name: str, reason: str) -> AuthOutcome:
        state.failures += 1
        state.last_failure = now
        if state.failures >= self._policy.max_failed_attempts:
            state.failures = 0
            state.lockout_count += 1
            duration = min(
                self._policy.lockout_seconds * (2 ** (state.lockout_count - 1)),
                self._policy.max_lockout_seconds,
            )
            state.locked_until = now + duration
            return AuthOutcome(
                AuthStatus.LOCKED_OUT,
                username=name,
                retry_after_seconds=duration,
                reason="lockout_started",
            )
        return AuthOutcome(AuthStatus.INVALID_CREDENTIALS, username=name, reason=reason)

    # -- bookkeeping ------------------------------------------------------ #
    def _lookup(self, name: str) -> CredentialRecord | None:
        """Return the credential record, or ``None`` for an unknown name.

        A malformed username is simply "unknown"; a store that cannot be read
        or is insecurely protected raises :class:`CredentialStoreError`, which
        makes authentication fail closed.
        """

        if not USERNAME_RE.match(name):
            return None
        self._store.reload_if_changed()
        return self._store.get(name)

    def _state(self, name: str) -> _AttemptState:
        state = self._attempts.get(name)
        if state is None:
            state = _AttemptState()
            self._attempts[name] = state
        self._attempts.move_to_end(name)
        while len(self._attempts) > MAX_TRACKED_USERNAMES:
            self._attempts.popitem(last=False)
        return state

    def lockout_remaining(self, username: Any) -> float:
        """Seconds until the next attempt is accepted (``0`` when not locked)."""

        with self._lock:
            state = self._attempts.get(canonical_username(username))
            if state is None:
                return 0.0
            return max(0.0, state.locked_until - self._clock())

    def reset_lockout(self, username: Any = None) -> None:
        """Clear the failure counters for one user or for everybody."""

        with self._lock:
            if username is None:
                self._attempts.clear()
                self._challenges.clear()
            else:
                self._attempts.pop(canonical_username(username), None)

    def pending_challenges(self) -> int:
        with self._lock:
            return len(self._challenges)
