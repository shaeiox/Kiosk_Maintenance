"""Byte-stream transports used by the IPC client and the IPC server.

A transport moves raw bytes; framing and message validation live in
:mod:`core.protocol`. Two implementations are provided:

``PipeStream``
    A connected Windows named-pipe handle. All I/O is overlapped so that a
    hung peer can never block a thread forever.
``SocketStream``
    A connected stream socket. It exists for development and for the automated
    tests, which exercise the complete protocol stack on non-Windows hosts. It
    is never used by the installed product.
"""

from __future__ import annotations

import contextlib
import socket
import time
from abc import ABC, abstractmethod

from core.exceptions import (
    ConnectionClosedError,
    TransportError,
    TransportTimeoutError,
    UnsupportedPlatformError,
)

# Win32 constants (win32con / winerror are not importable off Windows).
ERROR_BROKEN_PIPE = 109
ERROR_NO_DATA = 232
ERROR_PIPE_NOT_CONNECTED = 233
ERROR_IO_PENDING = 997
ERROR_OPERATION_ABORTED = 995
ERROR_INVALID_HANDLE = 6
ERROR_HANDLE_EOF = 38


class Transport(ABC):
    """A bidirectional, reliable byte stream with a per-operation deadline."""

    @abstractmethod
    def send(self, data: bytes) -> None:
        """Send every byte of ``data`` or raise."""

    @abstractmethod
    def recv_exact(self, size: int) -> bytes:
        """Receive exactly ``size`` bytes or raise."""

    @abstractmethod
    def close(self) -> None:
        """Release the underlying resource. Safe to call more than once."""

    @abstractmethod
    def set_timeout(self, seconds: float) -> None:
        """Set the deadline used by subsequent send/receive operations."""

    @property
    def closed(self) -> bool:
        return False


class SocketStream(Transport):
    """Transport over a connected :class:`socket.socket` (development/tests)."""

    def __init__(self, sock: socket.socket, timeout: float = 60.0) -> None:
        self._socket = sock
        self._closed = False
        self.set_timeout(timeout)

    def set_timeout(self, seconds: float) -> None:
        try:
            self._socket.settimeout(max(0.1, float(seconds)))
        except OSError as exc:  # pragma: no cover - socket already gone
            raise TransportError(f"cannot set socket timeout: {exc}") from exc

    def send(self, data: bytes) -> None:
        if self._closed:
            raise ConnectionClosedError("transport is closed")
        try:
            self._socket.sendall(data)
        except TimeoutError as exc:
            raise TransportTimeoutError("timed out while sending") from exc
        except OSError as exc:
            raise ConnectionClosedError(f"send failed: {exc}") from exc

    def recv_exact(self, size: int) -> bytes:
        if self._closed:
            raise ConnectionClosedError("transport is closed")
        chunks = bytearray()
        while len(chunks) < size:
            try:
                chunk = self._socket.recv(size - len(chunks))
            except TimeoutError as exc:
                raise TransportTimeoutError("timed out while receiving") from exc
            except OSError as exc:
                raise ConnectionClosedError(f"receive failed: {exc}") from exc
            if not chunk:
                raise ConnectionClosedError("peer closed the connection")
            chunks += chunk
        return bytes(chunks)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._socket.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self._socket.close()
        except OSError:
            pass

    @property
    def closed(self) -> bool:
        return self._closed


class PipeStream(Transport):
    """Transport over a connected Windows named-pipe handle (overlapped I/O).

    ``pywin32`` is imported lazily so that this module can be imported on any
    platform for type checking and tests.
    """

    def __init__(self, handle: object, timeout: float = 60.0) -> None:
        try:
            import pywintypes  # noqa: F401
            import win32api  # noqa: F401
            import win32event  # noqa: F401
            import win32file  # noqa: F401
        except ImportError as exc:  # pragma: no cover - Windows only
            raise UnsupportedPlatformError("named pipes require pywin32 on Windows") from exc
        self._handle = handle
        self._timeout = max(0.1, float(timeout))
        self._closed = False

    # -- helpers ---------------------------------------------------------- #
    def _new_overlapped(self) -> object:
        import pywintypes
        import win32event

        overlapped = pywintypes.OVERLAPPED()
        overlapped.hEvent = win32event.CreateEvent(None, True, False, None)
        return overlapped

    @staticmethod
    def _close_overlapped(overlapped: object) -> None:
        import win32api

        handle = overlapped.hEvent
        if handle is not None:
            win32api.CloseHandle(handle)
            overlapped.hEvent = None

    def _wait(self, overlapped: object, what: str) -> None:
        import win32event

        deadline = time.monotonic() + self._timeout
        while True:
            remaining_ms = int((deadline - time.monotonic()) * 1000)
            if remaining_ms <= 0:
                raise TransportTimeoutError(f"timed out while {what}")
            if win32event.WaitForSingleObject(overlapped.hEvent, remaining_ms) == win32event.WAIT_OBJECT_0:
                return

    def _cancel_and_drain(self, overlapped: object) -> None:
        """Cancel a pending operation and wait until the kernel is done with it."""

        import win32file

        with contextlib.suppress(Exception):  # best effort
            win32file.CancelIo(self._handle)
        with contextlib.suppress(Exception):  # the operation was aborted
            win32file.GetOverlappedResult(self._handle, overlapped, True)

    def _translate(self, exc: Exception) -> TransportError:
        winerror = getattr(exc, "winerror", None)
        closed_codes = (
            ERROR_BROKEN_PIPE,
            ERROR_NO_DATA,
            ERROR_PIPE_NOT_CONNECTED,
            ERROR_INVALID_HANDLE,
            ERROR_HANDLE_EOF,
        )
        if winerror in closed_codes:
            return ConnectionClosedError("the named pipe was closed by the peer")
        if winerror == ERROR_OPERATION_ABORTED:
            return ConnectionClosedError("the named pipe operation was aborted")
        return TransportError(f"named pipe I/O failed (winerror={winerror})")

    # -- Transport -------------------------------------------------------- #
    def set_timeout(self, seconds: float) -> None:
        self._timeout = max(0.1, float(seconds))

    def send(self, data: bytes) -> None:
        if self._closed:
            raise ConnectionClosedError("transport is closed")
        import pywintypes
        import win32file

        total = 0
        while total < len(data):
            overlapped = self._new_overlapped()
            try:
                try:
                    err, written = win32file.WriteFile(self._handle, data[total:], overlapped)
                except pywintypes.error as exc:
                    raise self._translate(exc) from exc
                if err == ERROR_IO_PENDING:
                    try:
                        self._wait(overlapped, "sending")
                    except TransportTimeoutError:
                        self._cancel_and_drain(overlapped)
                        raise
                    try:
                        written = win32file.GetOverlappedResult(self._handle, overlapped, True)
                    except pywintypes.error as exc:
                        raise self._translate(exc) from exc
                if not written:
                    raise ConnectionClosedError("the named pipe accepted no data")
                total += written
            finally:
                self._close_overlapped(overlapped)

    def recv_exact(self, size: int) -> bytes:
        if self._closed:
            raise ConnectionClosedError("transport is closed")
        import pywintypes
        import win32file

        chunks = bytearray()
        while len(chunks) < size:
            overlapped = self._new_overlapped()
            try:
                try:
                    err, buffer = win32file.ReadFile(self._handle, size - len(chunks), overlapped)
                except pywintypes.error as exc:
                    raise self._translate(exc) from exc
                if err == ERROR_IO_PENDING:
                    try:
                        self._wait(overlapped, "receiving")
                    except TransportTimeoutError:
                        self._cancel_and_drain(overlapped)
                        raise
                try:
                    transferred = win32file.GetOverlappedResult(self._handle, overlapped, True)
                except pywintypes.error as exc:
                    raise self._translate(exc) from exc
                if not transferred:
                    raise ConnectionClosedError("the named pipe was closed by the peer")
                chunks += bytes(buffer[:transferred])
            finally:
                self._close_overlapped(overlapped)
        return bytes(chunks)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        import win32api

        with contextlib.suppress(Exception):  # best effort
            win32api.CloseHandle(self._handle)

    @property
    def closed(self) -> bool:
        return self._closed
