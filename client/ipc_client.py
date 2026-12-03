"""IPC client used by the maintenance UI.

The client owns one connection to the service. Requests are serialised with a
lock (one request in flight at a time) and every request carries a strictly
increasing sequence number and a unique id, which is what the service uses to
detect replayed or reordered messages.

The session token is kept in a ``bytearray`` and wiped on logout/close. The
password is only used to derive the Argon2id key for the challenge-response
proof; it is never sent over the pipe.
"""

from __future__ import annotations

import secrets
import threading
from collections.abc import Callable, Mapping
from typing import Any

from authentication.credential_store import Argon2Params, derive_key
from authentication.proof import compute_proof, new_nonce
from core.exceptions import ConnectionClosedError, ProtocolError, TransportError
from core.models import SessionInfo
from core.protocol import FrameReader, Method, build_request, encode_frame, parse_response
from core.transport import Transport

DEFAULT_READ_TIMEOUT = 60.0
ARGON2_VERSION = 19


def _wipe(buffer: bytearray) -> None:
    for index in range(len(buffer)):
        buffer[index] = 0


class IpcClient:
    """Typed wrapper around the IPC protocol."""

    def __init__(
        self,
        connect: Callable[[], Transport],
        *,
        read_timeout: float = DEFAULT_READ_TIMEOUT,
    ) -> None:
        self._connect = connect
        self._read_timeout = read_timeout
        self._lock = threading.RLock()
        self._transport: Transport | None = None
        self._reader: FrameReader | None = None
        self._seq = 0
        self._token: bytearray | None = None
        self._session: SessionInfo | None = None

    # -- connection -------------------------------------------------------- #
    def connect(self) -> None:
        with self._lock:
            if self._transport is not None and not self._transport.closed:
                return
            transport = self._connect()
            self._transport = transport
            self._reader = FrameReader(transport.recv_exact)
            self._seq = 0

    @property
    def connected(self) -> bool:
        return self._transport is not None and not self._transport.closed

    def close(self) -> None:
        with self._lock:
            self._drop_connection()

    def _drop_connection(self) -> None:
        self._forget_session()
        if self._transport is not None:
            try:
                self._transport.close()
            finally:
                self._transport = None
                self._reader = None

    # -- raw request ------------------------------------------------------- #
    def request(
        self,
        method: Method | str,
        params: Mapping[str, Any] | None = None,
        *,
        token: str | None = None,
        timeout: float | None = None,
        use_session_token: bool = True,
    ) -> dict[str, Any]:
        """Send one request and return its ``result`` object."""

        with self._lock:
            if self._transport is None or self._reader is None:
                raise ConnectionClosedError("not connected to the maintenance service")
            if token is None and use_session_token and self._token is not None:
                token = self._token.decode("ascii")
            self._seq += 1
            request_id = secrets.token_hex(16)
            frame = encode_frame(build_request(request_id, self._seq, method, params, token))
            effective_timeout = self._read_timeout if timeout is None else timeout
            self._transport.set_timeout(effective_timeout)
            try:
                self._transport.send(frame)
                response = self._reader.read_message()
            except TransportError:
                self._drop_connection()
                raise
            if response.get("id") != request_id:
                self._drop_connection()
                raise ProtocolError("the response does not match the request")
            return parse_response(response)

    # -- high level API ---------------------------------------------------- #
    def ping(self) -> dict[str, Any]:
        return self.request(Method.PING, use_session_token=False)

    def login(self, username: str, password: str | bytes) -> SessionInfo:
        """Authenticate with the challenge-response flow and store the token."""

        challenge = self.request(Method.AUTH_CHALLENGE, {"username": username}, use_session_token=False)
        client_nonce, proof = self._build_proof(challenge, password)
        result = self.request(
            Method.AUTH_LOGIN,
            {
                "username": challenge["username"],
                "challenge_id": challenge["challenge_id"],
                "client_nonce": client_nonce,
                "proof": proof,
            },
            use_session_token=False,
        )
        self._token = bytearray(str(result["token"]).encode("ascii"))
        self._session = SessionInfo.from_dict(result["session"])
        return self._session

    def elevate(self, password: str | bytes) -> SessionInfo:
        """Confirm the password again to open the privileged-operation window."""

        if self._token is None or self._session is None:
            raise ConnectionClosedError("no active session")
        challenge = self.request(Method.AUTH_CHALLENGE, {"username": self._session.username})
        client_nonce, proof = self._build_proof(challenge, password)
        result = self.request(
            Method.AUTH_ELEVATE,
            {"challenge_id": challenge["challenge_id"], "client_nonce": client_nonce, "proof": proof},
        )
        self._session = SessionInfo.from_dict(result["session"])
        return self._session

    @staticmethod
    def _build_proof(challenge: dict[str, Any], password: str | bytes) -> tuple[str, str]:
        """Derive ``(client_nonce, proof)`` for a challenge; wipes the key afterwards."""

        kdf = challenge["kdf"]
        if kdf.get("algorithm") != "argon2id":
            raise ProtocolError(f"unsupported key derivation algorithm: {kdf.get('algorithm')!r}")
        salt = bytes.fromhex(str(challenge["salt"]))
        params = Argon2Params(
            time_cost=int(kdf["time_cost"]),
            memory_cost=int(kdf["memory_cost"]),
            parallelism=int(kdf["parallelism"]),
            hash_len=int(kdf["hash_len"]),
            salt_len=len(salt),
        )
        secret = bytearray(password.encode("utf-8") if isinstance(password, str) else bytes(password))
        try:
            key = bytearray(derive_key(bytes(secret), salt, params, int(kdf.get("version", ARGON2_VERSION))))
        finally:
            _wipe(secret)
        try:
            client_nonce = new_nonce()
            canonical = str(challenge["username"])
            proof = compute_proof(
                bytes(key), canonical, bytes.fromhex(str(challenge["server_nonce"])), client_nonce
            )
        finally:
            _wipe(key)
        return client_nonce.hex(), proof.hex()

    def status(self) -> SessionInfo:
        self._session = SessionInfo.from_dict(self.request(Method.SESSION_STATUS)["session"])
        return self._session

    def logout(self) -> None:
        try:
            if self._token is not None and self.connected:
                self.request(Method.SESSION_LOGOUT)
        finally:
            with self._lock:
                self._forget_session()

    def _forget_session(self) -> None:
        if self._token is not None:
            _wipe(self._token)
            self._token = None
        self._session = None

    def catalog(self) -> list[dict[str, Any]]:
        return list(self.request(Method.MAINTENANCE_CATALOG)["actions"])

    def execute(
        self,
        action_id: str,
        params: Mapping[str, Any] | None = None,
        *,
        confirm: bool = False,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        """Run an allow-listed action; ``timeout`` should exceed the action's own."""

        return self.request(
            Method.MAINTENANCE_EXECUTE,
            {"action_id": action_id, "params": dict(params or {}), "confirm": bool(confirm)},
            timeout=timeout,
        )["result"]

    @property
    def has_session(self) -> bool:
        return self._token is not None

    @property
    def session(self) -> SessionInfo | None:
        """Last known session snapshot (``None`` when logged out)."""

        return self._session
