"""IPC wire protocol: framing, message schema and validation.

Framing
    ``[4-byte big-endian length][UTF-8 JSON body]`` over a byte-mode named pipe.
    The length never exceeds :data:`MAX_FRAME_BYTES`.

Request
    ``{"v": 1, "id": "<unique id>", "seq": <n>, "method": "<name>",
       "params": {...}, "token": "<session token or null>"}``

Response
    ``{"v": 1, "id": "<same id>", "ok": true,  "result": {...}}``
    ``{"v": 1, "id": "<same id>", "ok": false, "error": {"code", "message", "details"}}``

Anti-replay
    ``seq`` must increase strictly on every request of a connection and ``id``
    must be unique for that connection. The session token is bound to the
    connection it was issued on, so it cannot be replayed from another one.
"""

from __future__ import annotations

import json
import re
import struct
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from enum import Enum
from typing import Any

from core.codes import ErrorCode
from core.exceptions import ConnectionClosedError, MaintenanceError, ProtocolError

PROTOCOL_VERSION = 1
MAX_FRAME_BYTES = 1024 * 1024
HEADER_STRUCT = struct.Struct(">I")
MAX_PARAMS_BYTES = 256 * 1024

_ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
_METHOD_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}\.[a-z][a-z0-9_]{0,31}$")
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{16,256}$")
_REQUEST_KEYS = frozenset({"v", "id", "seq", "method", "params", "token"})
_RESPONSE_KEYS = frozenset({"v", "id", "ok", "result", "error"})
_MAX_SEQ = 2**53


class Method(str, Enum):
    """Every method the service understands."""

    PING = "system.ping"
    AUTH_CHALLENGE = "auth.challenge"
    AUTH_LOGIN = "auth.login"
    AUTH_ELEVATE = "auth.elevate"
    SESSION_STATUS = "session.status"
    SESSION_LOGOUT = "session.logout"
    MAINTENANCE_CATALOG = "maintenance.catalog"
    MAINTENANCE_EXECUTE = "maintenance.execute"
    MAINTENANCE_CONSOLE = "maintenance.console"


UNAUTHENTICATED_METHODS = frozenset({Method.PING.value, Method.AUTH_CHALLENGE.value, Method.AUTH_LOGIN.value})


# --------------------------------------------------------------------------- #
# Framing
# --------------------------------------------------------------------------- #
def encode_frame(payload: Mapping[str, Any]) -> bytes:
    try:
        body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ProtocolError(f"message is not JSON-serialisable: {exc}") from exc
    if len(body) > MAX_FRAME_BYTES:
        raise ProtocolError("message exceeds the maximum frame size")
    return HEADER_STRUCT.pack(len(body)) + body


def decode_frame(body: bytes) -> dict[str, Any]:
    try:
        message = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError("frame is not valid UTF-8 JSON") from exc
    if not isinstance(message, dict):
        raise ProtocolError("frame must contain a JSON object")
    return message


class FrameReader:
    """Reads length-prefixed JSON messages from a ``recv_exact`` callable."""

    def __init__(self, recv_exact: Callable[[int], bytes]) -> None:
        self._recv_exact = recv_exact

    def read_message(self) -> dict[str, Any]:
        header = self._read(HEADER_STRUCT.size)
        (length,) = HEADER_STRUCT.unpack(header)
        if length == 0:
            raise ProtocolError("empty frame")
        if length > MAX_FRAME_BYTES:
            raise ProtocolError("frame exceeds the maximum frame size")
        return decode_frame(self._read(length))

    def _read(self, size: int) -> bytes:
        data = self._recv_exact(size)
        if len(data) != size:
            raise ConnectionClosedError("connection closed while reading a frame")
        return data


# --------------------------------------------------------------------------- #
# Request / response
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Request:
    id: str
    seq: int
    method: str
    params: dict[str, Any]
    token: str | None = None

    @classmethod
    def from_dict(cls, data: Any) -> Request:
        if not isinstance(data, dict):
            raise ProtocolError("request must be a JSON object")
        unknown = sorted(set(data) - _REQUEST_KEYS)
        if unknown:
            raise ProtocolError(f"unknown request field(s): {', '.join(unknown)}")
        if data.get("v") != PROTOCOL_VERSION:
            raise ProtocolError("unsupported protocol version")
        request_id = data.get("id")
        if not isinstance(request_id, str) or not _ID_RE.match(request_id):
            raise ProtocolError("invalid request id")
        seq = data.get("seq")
        if isinstance(seq, bool) or not isinstance(seq, int) or not 1 <= seq <= _MAX_SEQ:
            raise ProtocolError("invalid request sequence number")
        method = data.get("method")
        if not isinstance(method, str) or not _METHOD_RE.match(method):
            raise ProtocolError("invalid method name")
        params = data.get("params", {})
        if params is None:
            params = {}
        if not isinstance(params, dict):
            raise ProtocolError("params must be a JSON object")
        token = data.get("token")
        if token is not None and (not isinstance(token, str) or not _TOKEN_RE.match(token)):
            raise ProtocolError("invalid session token")
        return cls(id=request_id, seq=seq, method=method, params=params, token=token)

    def to_dict(self) -> dict[str, Any]:
        return {
            "v": PROTOCOL_VERSION,
            "id": self.id,
            "seq": self.seq,
            "method": self.method,
            "params": self.params,
            "token": self.token,
        }


def success_response(request_id: str | None, result: Mapping[str, Any]) -> dict[str, Any]:
    return {"v": PROTOCOL_VERSION, "id": request_id, "ok": True, "result": dict(result)}


def error_response(
    request_id: str | None,
    code: ErrorCode,
    message: str,
    details: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "v": PROTOCOL_VERSION,
        "id": request_id,
        "ok": False,
        "error": {
            "code": code.value,
            "message": message,
            "details": dict(details or {}),
        },
    }


def build_request(
    request_id: str,
    seq: int,
    method: Method | str,
    params: Mapping[str, Any] | None = None,
    token: str | None = None,
) -> dict[str, Any]:
    return {
        "v": PROTOCOL_VERSION,
        "id": request_id,
        "seq": seq,
        "method": method.value if isinstance(method, Method) else method,
        "params": dict(params or {}),
        "token": token,
    }


def parse_response(data: Any) -> dict[str, Any]:
    """Return the ``result`` object of a response or raise :class:`MaintenanceError`."""

    if not isinstance(data, dict) or data.get("v") != PROTOCOL_VERSION:
        raise ProtocolError("malformed response")
    unknown = sorted(set(data) - _RESPONSE_KEYS)
    if unknown:
        raise ProtocolError(f"unknown response field(s): {', '.join(unknown)}")
    if data.get("ok") is True:
        result = data.get("result", {})
        if not isinstance(result, dict):
            raise ProtocolError("malformed response result")
        return result
    error = data.get("error")
    if not isinstance(error, dict):
        raise ProtocolError("malformed error response")
    try:
        code = ErrorCode(str(error.get("code")))
    except ValueError:
        code = ErrorCode.INTERNAL_ERROR
    message = str(error.get("message") or code.value)
    details = error.get("details")
    raise MaintenanceError(message, code=code, details=details if isinstance(details, dict) else {})
