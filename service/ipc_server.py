"""IPC server: request dispatching, connection handling and the named pipe.

``RequestDispatcher`` is transport agnostic and contains all protocol rules
(validation, replay protection, authentication, authorisation). ``NamedPipeServer``
adds the Windows specifics: pipe creation with a restricted DACL, acceptance of
connections and verification of the client's identity.
"""

from __future__ import annotations

import contextlib
import secrets
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from audit.audit_logger import AuditEvent
from core.codes import ErrorCode
from core.exceptions import (
    ConnectionClosedError,
    MaintenanceError,
    ProtocolError,
    ReplayError,
    TransportError,
    TransportTimeoutError,
    UnsupportedPlatformError,
)
from core.models import PeerInfo
from core.protocol import (
    FrameReader,
    Method,
    Request,
    encode_frame,
    error_response,
    success_response,
)
from core.transport import PipeStream, Transport
from core.version import SERVICE_NAME, VERSION
from core.win32_utils import PRIVILEGED_SIDS, is_windows

MAX_SEEN_IDS = 512
DEFAULT_RATE_LIMIT = 30  # requests per second and connection
DEFAULT_IDLE_READ_TIMEOUT = 300.0

# Win32 constants that pywin32 does not export by name.
FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000
FILE_FLAG_OVERLAPPED = 0x40000000
PIPE_REJECT_REMOTE_CLIENTS = 0x00000008
ERROR_ACCESS_DENIED = 5
ERROR_PIPE_BUSY = 231
ERROR_PIPE_CONNECTED = 535
ERROR_IO_PENDING = 997
PIPE_BUFFER_SIZE = 65536


@dataclass
class ConnectionState:
    """Per-connection protocol state used for replay and rate protection."""

    connection_id: str
    peer: PeerInfo
    last_seq: int = 0
    authenticated: bool = False
    seen_ids: OrderedDict[str, None] = field(default_factory=OrderedDict)
    _recent: deque[float] = field(default_factory=deque)

    def check_replay(self, request: Request) -> None:
        if request.seq <= self.last_seq:
            raise ReplayError("the request sequence number was already used")
        if request.id in self.seen_ids:
            raise ReplayError("the request id was already used")
        self.last_seq = request.seq
        self.seen_ids[request.id] = None
        while len(self.seen_ids) > MAX_SEEN_IDS:
            self.seen_ids.popitem(last=False)

    def check_rate(self, now: float, limit: int) -> None:
        window = self._recent
        while window and now - window[0] >= 1.0:
            window.popleft()
        if len(window) >= limit:
            raise MaintenanceError("too many requests", code=ErrorCode.TOO_MANY_REQUESTS)
        window.append(now)


class RequestDispatcher:
    """Validates and routes one request; always returns a response object."""

    def __init__(
        self,
        auth_handler: Any,
        session_manager: Any,
        command_manager: Any,
        audit: Any,
        *,
        clock: Callable[[], float] = time.monotonic,
        rate_limit: int = DEFAULT_RATE_LIMIT,
    ) -> None:
        self._auth = auth_handler
        self._sessions = session_manager
        self._commands = command_manager
        self._audit = audit
        self._clock = clock
        self._rate_limit = rate_limit

    def new_connection(self, peer: PeerInfo) -> ConnectionState:
        return ConnectionState(connection_id=secrets.token_hex(16), peer=peer)

    def on_disconnect(self, state: ConnectionState) -> None:
        self._sessions.on_disconnect(state.connection_id, "ipc_disconnected")

    # -- routing ----------------------------------------------------------- #
    def handle(self, raw: Any, state: ConnectionState) -> dict[str, Any]:
        request_id = raw.get("id") if isinstance(raw, dict) and isinstance(raw.get("id"), str) else None
        try:
            request = Request.from_dict(raw)
            request_id = request.id
            state.check_rate(self._clock(), self._rate_limit)
            state.check_replay(request)
            result = self._route(request, state)
            return success_response(request.id, result)
        except MaintenanceError as exc:
            return error_response(request_id, exc.code, exc.message, exc.details)
        except Exception as exc:  # noqa: BLE001 - the service must survive any handler bug
            self._audit.log(
                AuditEvent.SERVICE_ERROR,
                component="ipc_dispatcher",
                error=f"{type(exc).__name__}: {exc}",
                connection_id=state.connection_id,
            )
            return error_response(request_id, ErrorCode.INTERNAL_ERROR, "the request could not be processed")

    def _route(self, request: Request, state: ConnectionState) -> dict[str, Any]:
        method = request.method
        if method == Method.PING.value:
            return {
                "service": SERVICE_NAME,
                "version": VERSION,
                "server_time": datetime.now(UTC).isoformat(timespec="seconds"),
            }
        if method == Method.AUTH_CHALLENGE.value:
            return self._auth.challenge(request.params, state.peer)
        if method == Method.AUTH_LOGIN.value:
            result = self._auth.login(request.params, state.connection_id, state.peer)
            state.authenticated = True
            return result

        touch = method != Method.SESSION_STATUS.value
        session = self._sessions.resolve(request.token, state.connection_id, touch=touch)

        if method == Method.SESSION_STATUS.value:
            return {"session": self._sessions.status(session).to_dict()}
        if method == Method.SESSION_LOGOUT.value:
            return self._auth.logout(session)
        if method == Method.AUTH_ELEVATE.value:
            return self._auth.elevate(request.params, session)
        if method == Method.MAINTENANCE_CATALOG.value:
            return {
                "actions": self._commands.registry.catalog().to_list(),
                "console": self._commands.console_info(),
            }
        if method == Method.MAINTENANCE_EXECUTE.value:
            return self._execute(request.params, session)
        if method == Method.MAINTENANCE_CONSOLE.value:
            return self._console(request.params, session)
        raise ProtocolError(f"unknown method: {method}")

    def _execute(self, params: dict[str, Any], session: Any) -> dict[str, Any]:
        action_id = params.get("action_id")
        if not isinstance(action_id, str):
            raise MaintenanceError("action_id is required", code=ErrorCode.INVALID_PARAMS)
        confirmed = params.get("confirm") is True
        elevated = self._sessions.is_elevated(session)
        self._sessions.begin_activity(session)
        try:
            result = self._commands.execute(
                action_id,
                params.get("params"),
                session,
                elevated=elevated,
                confirmed=confirmed,
            )
        finally:
            self._sessions.end_activity(session)
        return {"result": result.to_dict()}

    def _console(self, params: dict[str, Any], session: Any) -> dict[str, Any]:
        self._sessions.begin_activity(session)
        try:
            result = self._commands.execute_console(
                params.get("shell", "powershell"),
                params.get("command"),
                params.get("cwd"),
                session,
                timeout_seconds=params.get("timeout"),
                elevated=self._sessions.is_elevated(session),
            )
        finally:
            self._sessions.end_activity(session)
        return {"result": result.to_dict()}


class ConnectionHandler:
    """Serves one client connection: read frame, dispatch, write response."""

    def __init__(
        self,
        dispatcher: RequestDispatcher,
        transport: Transport,
        state: ConnectionState,
        *,
        stop_event: threading.Event | None = None,
        idle_timeout: float = DEFAULT_IDLE_READ_TIMEOUT,
    ) -> None:
        self._dispatcher = dispatcher
        self._transport = transport
        self._state = state
        self._stop = stop_event or threading.Event()
        self._idle_timeout = idle_timeout
        self._reader = FrameReader(transport.recv_exact)
        self._finished = threading.Event()

    @property
    def state(self) -> ConnectionState:
        return self._state

    def serve(self) -> None:
        """Run until the peer disconnects, the protocol breaks or stop is set."""

        self._transport.set_timeout(self._idle_timeout)
        monitor = threading.Thread(target=self._watch_disconnect, name="ipc-disconnect", daemon=True)
        monitor.start()
        try:
            while not self._stop.is_set():
                try:
                    message = self._reader.read_message()
                except TransportTimeoutError:
                    break  # idle for too long: drop the connection
                response = self._dispatcher.handle(message, self._state)
                self._transport.send(encode_frame(response))
        except (ConnectionClosedError, TransportError, ProtocolError):
            pass
        finally:
            self._finished.set()
            self._dispatcher.on_disconnect(self._state)
            self._transport.close()
            monitor.join(timeout=1)

    def _watch_disconnect(self) -> None:
        # A synchronous command handler cannot read EOF until the command
        # finishes. Probe without consuming frames so Exit revokes the session
        # and cancels its shell even while that handler is running.
        while not self._finished.wait(0.1):
            if self._stop.is_set() or self._transport.peer_disconnected():
                self._dispatcher.on_disconnect(self._state)
                self._transport.close()
                return


class NamedPipeServer:
    """Windows named-pipe server with a restricted DACL and client checks."""

    def __init__(
        self,
        pipe_name: str,
        dispatcher: RequestDispatcher,
        audit: Any,
        *,
        allowed_sids: list[str],
        max_connections: int = 4,
        idle_timeout: float = DEFAULT_IDLE_READ_TIMEOUT,
    ) -> None:
        if not is_windows():
            raise UnsupportedPlatformError("the named pipe server requires Windows")
        self._pipe_name = pipe_name if pipe_name.startswith("\\\\.\\pipe\\") else rf"\\.\pipe\{pipe_name}"
        self._dispatcher = dispatcher
        self._audit = audit
        self._allowed_sids = set(allowed_sids) | set(PRIVILEGED_SIDS)
        self._max_connections = max(1, max_connections)
        self._idle_timeout = idle_timeout
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []

    # -- lifecycle --------------------------------------------------------- #
    def start(self) -> None:
        """Create the first pipe instance (fails if the name is taken) then accept."""

        first_handle = self._create_instance(first=True)
        for index in range(self._max_connections):
            initial = first_handle if index == 0 else None
            thread = threading.Thread(
                target=self._worker, args=(initial,), name=f"ipc-pipe-{index}", daemon=True
            )
            thread.start()
            self._threads.append(thread)
        self._audit.log(
            AuditEvent.SERVICE_STARTED,
            component="ipc_server",
            pipe=self._pipe_name,
            allowed_sids=sorted(self._allowed_sids),
            max_connections=self._max_connections,
        )

    def stop(self) -> None:
        self._stop.set()
        for thread in self._threads:
            thread.join(timeout=10)
        self._threads.clear()
        self._audit.log(AuditEvent.SERVICE_STOPPED, component="ipc_server")

    # -- internals --------------------------------------------------------- #
    def _create_instance(self, *, first: bool) -> Any:
        import pywintypes
        import win32pipe

        from core.win32_utils import pipe_sddl, security_attributes_from_sddl

        attributes = security_attributes_from_sddl(pipe_sddl(sorted(self._allowed_sids)))
        open_mode = win32pipe.PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED
        if first:
            open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE
        pipe_mode = (
            win32pipe.PIPE_TYPE_BYTE
            | win32pipe.PIPE_READMODE_BYTE
            | win32pipe.PIPE_WAIT
            | PIPE_REJECT_REMOTE_CLIENTS
        )
        try:
            return win32pipe.CreateNamedPipe(
                self._pipe_name,
                open_mode,
                pipe_mode,
                self._max_connections,
                PIPE_BUFFER_SIZE,
                PIPE_BUFFER_SIZE,
                0,
                attributes,
            )
        except pywintypes.error as exc:
            if exc.winerror == ERROR_ACCESS_DENIED:
                raise MaintenanceError(
                    f"the pipe name {self._pipe_name!r} is already in use by another process"
                ) from exc
            if exc.winerror == ERROR_PIPE_BUSY:
                raise MaintenanceError("all pipe instances are busy") from exc
            raise MaintenanceError(f"cannot create the named pipe (winerror {exc.winerror})") from exc

    @staticmethod
    def _close_handle(handle: Any) -> None:
        import win32api

        try:
            win32api.CloseHandle(handle)
        except Exception:  # noqa: BLE001 - best effort
            pass

    def _worker(self, initial_handle: Any = None) -> None:
        pending = initial_handle
        while not self._stop.is_set():
            if pending is not None:
                handle, pending = pending, None
            else:
                try:
                    handle = self._create_instance(first=False)
                except MaintenanceError:
                    time.sleep(0.5)
                    continue
            try:
                if self._accept(handle):
                    self._serve(handle)  # takes ownership of the handle
                else:
                    self._close_handle(handle)
            except Exception as exc:  # noqa: BLE001 - one bad connection must not stop the server
                self._audit.log(
                    AuditEvent.SERVICE_ERROR,
                    component="ipc_server",
                    error=f"{type(exc).__name__}: {exc}",
                )
                self._close_handle(handle)
        if pending is not None:
            self._close_handle(pending)

    def _accept(self, handle: Any) -> bool:
        """Wait for a client; returns ``True`` when the pipe is connected."""

        import pywintypes
        import win32api
        import win32event
        import win32file
        import win32pipe

        overlapped = pywintypes.OVERLAPPED()
        overlapped.hEvent = win32event.CreateEvent(None, True, False, None)
        try:
            try:
                result = win32pipe.ConnectNamedPipe(handle, overlapped)
            except pywintypes.error as exc:
                self._audit.log(
                    AuditEvent.SERVICE_ERROR, component="ipc_server", error=f"connect failed: {exc.winerror}"
                )
                return False
            if result in (0, ERROR_PIPE_CONNECTED):
                return True
            if result != ERROR_IO_PENDING:
                return False
            while not self._stop.is_set():
                if win32event.WaitForSingleObject(overlapped.hEvent, 500) == win32event.WAIT_OBJECT_0:
                    return True
            with contextlib.suppress(Exception):
                win32file.CancelIo(handle)
            with contextlib.suppress(Exception):
                win32file.GetOverlappedResult(handle, overlapped, True)
            return False
        finally:
            with contextlib.suppress(Exception):
                win32api.CloseHandle(overlapped.hEvent)

    def _serve(self, handle: Any) -> None:
        """Verify the client and serve the connection. Takes ownership of ``handle``."""

        import win32pipe

        from core.win32_utils import peer_info_from_pid

        try:
            pid = win32pipe.GetNamedPipeClientProcessId(handle)
            peer = peer_info_from_pid(pid)
        except Exception as exc:  # noqa: BLE001 - cannot identify the client: refuse
            self._audit.log(AuditEvent.ACCESS_DENIED, reason="client_identity_unavailable", error=str(exc))
            self._close_handle(handle)
            return
        if peer.sid not in self._allowed_sids:
            self._audit.log(
                AuditEvent.ACCESS_DENIED,
                reason="client_not_allowed",
                peer_pid=peer.pid,
                peer_sid=peer.sid,
                peer_account=peer.account,
            )
            self._close_handle(handle)
            return
        transport = PipeStream(handle, timeout=self._idle_timeout)
        state = self._dispatcher.new_connection(peer)
        ConnectionHandler(
            self._dispatcher,
            transport,
            state,
            stop_event=self._stop,
            idle_timeout=self._idle_timeout,
        ).serve()


__all__ = [
    "ConnectionHandler",
    "ConnectionState",
    "NamedPipeServer",
    "RequestDispatcher",
]
