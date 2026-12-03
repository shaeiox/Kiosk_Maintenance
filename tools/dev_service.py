"""Development runner for the service on non-Windows hosts.

Starts the real :class:`~service.host.ServiceHost` and exposes it on a
**loopback TCP socket** so that the UI and the tests can exercise the complete
protocol stack without Windows named pipes.

This transport is for development only: it has no ACL and no LocalSystem
server check, and the launcher and UI refuse to use it unless ``--connect`` is
given explicitly.

Usage::

    python -m tools.dev_service --create-admin admin
    python -m ui.app --connect 127.0.0.1:8765
"""

from __future__ import annotations

import argparse
import getpass
import os
import signal
import socket
import sys
import threading
from pathlib import Path
from typing import Any

if __package__ in (None, ""):  # pragma: no cover - direct script execution
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core import paths
from core.config import load_config
from core.exceptions import ConfigError, CredentialStoreError
from core.models import Role
from core.transport import SocketStream
from core.win32_utils import current_process_sid, is_windows, secure_data_directory
from service.host import ServiceHost
from service.ipc_server import ConnectionHandler

LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "::1")


class DevIpcServer:
    """Accepts loopback connections and serves each with a ``ConnectionHandler``."""

    def __init__(
        self,
        host: ServiceHost,
        address: tuple[str, int] = ("127.0.0.1", 0),
        *,
        read_timeout: float = 300.0,
    ) -> None:
        if address[0] not in LOOPBACK_HOSTS:
            raise ValueError("the development server only binds to loopback addresses")
        self._host = host
        self._read_timeout = read_timeout
        self._socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._socket.bind(address)
        self._socket.listen(8)
        self._socket.settimeout(0.5)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._clients: list[threading.Thread] = []

    @property
    def address(self) -> tuple[str, int]:
        host, port = self._socket.getsockname()[:2]
        return str(host), int(port)

    def start(self) -> tuple[str, int]:
        self._thread = threading.Thread(target=self._accept_loop, name="dev-ipc", daemon=True)
        self._thread.start()
        return self.address

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
        for thread in self._clients:
            thread.join(timeout=2)
        try:
            self._socket.close()
        except OSError:
            pass

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                client, _address = self._socket.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            thread = threading.Thread(target=self._serve, args=(client,), daemon=True)
            thread.start()
            self._clients = [item for item in self._clients if item.is_alive()]
            self._clients.append(thread)

    def _serve(self, client: socket.socket) -> None:
        from core.models import PeerInfo

        client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        state = self._host.dispatcher.new_connection(PeerInfo(pid=0, sid="dev", account="dev", session_id=-1))
        ConnectionHandler(
            self._host.dispatcher,
            SocketStream(client, timeout=self._read_timeout),
            state,
            stop_event=self._stop,
            idle_timeout=self._read_timeout,
        ).serve()


def create_admin(host: ServiceHost, username: str, password: str | None = None) -> None:
    secret = password or getpass.getpass(f"Password for {username} (min 12 chars): ")
    try:
        existing = host.credential_store.get(username)
        if existing is None:
            host.credential_store.add_user(username, secret, Role.ADMIN)
            print(f"created administrator {username!r}")
        else:
            host.credential_store.set_role(username, Role.ADMIN)
            host.credential_store.set_disabled(username, False)
            host.credential_store.set_password(username, secret)
            print(f"updated administrator {username!r}")
    except CredentialStoreError as exc:
        print(f"cannot create the administrator: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="dev-service", description=__doc__)
    parser.add_argument("--config", type=Path, default=None)
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=None,
        help="development data directory (defaults to .dev_data in the project root)",
    )
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--create-admin", metavar="USER", default=None)
    parser.add_argument(
        "--password", default=None, help="password for --create-admin (prompted when omitted)"
    )
    return parser


def _resolve_dev_data_dir(explicit: Path | None) -> Path:
    if explicit is not None:
        return explicit
    if os.environ.get("KIOSK_MAINTENANCE_HOME"):
        return paths.base_dir()
    if is_windows():
        return paths.user_log_dir().parent / "dev"
    return paths.project_root() / ".dev_data"


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.host not in LOOPBACK_HOSTS:
        print("error: the development server only binds to loopback addresses", file=sys.stderr)
        return 2
    data_dir = _resolve_dev_data_dir(args.data_dir)
    print(f"using development data directory: {data_dir}")
    cfg_path = args.config if args.config is not None else data_dir / "config.json"
    try:
        config = load_config(cfg_path)
    except ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    dev_sid = current_process_sid()
    extra_sids = (dev_sid,) if dev_sid else ()
    secure_data_directory(data_dir, extra_full_sids=extra_sids)
    host = ServiceHost(config, data_dir=data_dir, extra_full_sids=extra_sids)
    if args.create_admin:
        create_admin(host, args.create_admin, args.password)
    server = DevIpcServer(host, (args.host, args.port))
    host.start(ipc_server=server)
    address = server.address
    print(f"development service listening on {address[0]}:{address[1]} (Ctrl+C to stop)")
    stop = threading.Event()

    def _handle_signal(_signum: int, _frame: Any) -> None:
        stop.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, _handle_signal)
        except (ValueError, OSError):  # pragma: no cover
            pass
    try:
        while not stop.wait(0.5):
            pass
    finally:
        server.stop()
        host.stop()
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
