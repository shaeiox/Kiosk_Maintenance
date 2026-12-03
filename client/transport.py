"""Client-side transports.

``connect_named_pipe`` is the transport used by the installed product.
``connect_socket`` exists for the development runner and the automated tests,
which exercise the same protocol stack on non-Windows hosts.
"""

from __future__ import annotations

import socket
import time

from core.exceptions import ServiceUnavailableError, TransportError, UnsupportedPlatformError
from core.transport import PipeStream, SocketStream, Transport

GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
OPEN_EXISTING = 3
FILE_FLAG_OVERLAPPED = 0x40000000
ERROR_FILE_NOT_FOUND = 2
ERROR_PIPE_BUSY = 231
_RETRY_INTERVAL = 0.25


def connect_named_pipe(
    pipe_name: str,
    *,
    timeout: float = 60.0,
    connect_timeout: float = 5.0,
    verify_server: bool = True,
) -> Transport:
    """Connect to the service's named pipe.

    The server process is verified to run as LocalSystem before any data is
    sent, which defeats named-pipe squatting by a process running as the kiosk
    user.
    """

    try:
        import pywintypes
        import win32file
        import win32pipe

        from core.win32_utils import verify_server_is_local_system
    except ImportError as exc:  # pragma: no cover - Windows only
        raise UnsupportedPlatformError("named pipes require pywin32 on Windows") from exc

    full_name = pipe_name if pipe_name.startswith("\\\\.\\pipe\\") else rf"\\.\pipe\{pipe_name}"
    deadline = time.monotonic() + max(0.1, connect_timeout)
    while True:
        try:
            handle = win32file.CreateFile(
                full_name,
                GENERIC_READ | GENERIC_WRITE,
                0,
                None,
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                None,
            )
            break
        except pywintypes.error as exc:
            if exc.winerror == ERROR_PIPE_BUSY:
                remaining_ms = int((deadline - time.monotonic()) * 1000)
                if remaining_ms <= 0:
                    raise ServiceUnavailableError("the maintenance service is busy") from exc
                try:
                    win32pipe.WaitNamedPipe(full_name, remaining_ms)
                except pywintypes.error as wait_exc:
                    if wait_exc.winerror != ERROR_FILE_NOT_FOUND:
                        raise TransportError("cannot wait for the named pipe") from wait_exc
                continue
            if exc.winerror == ERROR_FILE_NOT_FOUND:
                if time.monotonic() < deadline:
                    time.sleep(_RETRY_INTERVAL)
                    continue
                raise ServiceUnavailableError(
                    "the maintenance service is not running (named pipe not found)"
                ) from exc
            raise TransportError(f"cannot connect to the named pipe (winerror {exc.winerror})") from exc

    if verify_server:
        try:
            verify_server_is_local_system(handle)
        except Exception:
            import win32api

            win32api.CloseHandle(handle)
            raise
    return PipeStream(handle, timeout=timeout)


def connect_socket(host: str, port: int, *, timeout: float = 60.0) -> Transport:
    """Connect to a development server over TCP (loopback only)."""

    if host not in ("127.0.0.1", "localhost", "::1"):
        raise TransportError("the development transport only accepts loopback connections")
    sock = socket.create_connection((host, port), timeout=timeout)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return SocketStream(sock, timeout=timeout)
