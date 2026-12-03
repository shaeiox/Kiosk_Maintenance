"""Shared pytest fixtures.

The whole protocol stack (dispatcher, session manager, command manager,
authentication) is platform neutral, so the tests build the real
:class:`ServiceHost` and talk to it through a socket pair with the real
:class:`IpcClient`. Only the Windows named-pipe transport itself is replaced.
"""

from __future__ import annotations

import socket
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from audit.audit_logger import MemoryAuditLogger
from client.ipc_client import IpcClient
from core.config import AppConfig, AuthConfig, CommandConfig, ServiceConfig, SessionConfig
from core.models import Role
from core.transport import SocketStream
from service.command_manager import ProcessOutcome
from service.host import ServiceHost
from service.ipc_server import ConnectionHandler

ADMIN_USER = "admin"
ADMIN_PASSWORD = "correct horse battery staple"
OPERATOR_USER = "operator"
OPERATOR_PASSWORD = "operator passphrase 123"


class FakeRunner:
    """Records process launches instead of starting anything."""

    def __init__(self, outcome: ProcessOutcome | None = None) -> None:
        self.calls: list[dict[str, Any]] = []
        self.outcome = outcome or ProcessOutcome(exit_code=0, stdout=b"fake output\n")

    def run(
        self,
        argv: list[str],
        *,
        env: Any,
        cwd: Any,
        timeout: float,
        cancel_event: threading.Event | None = None,
    ) -> ProcessOutcome:
        self.calls.append({"argv": list(argv), "env": dict(env), "cwd": cwd, "timeout": timeout})
        return self.outcome


def make_config(**overrides: Any) -> AppConfig:
    config = AppConfig(
        service=ServiceConfig(pipe_name="KioskMaintenanceTest", allowed_accounts=("KioskUser",)),
        auth=AuthConfig(argon2_memory_cost=8192, argon2_time_cost=1, argon2_parallelism=1),
        session=SessionConfig(idle_timeout_seconds=60, max_lifetime_seconds=600, elevation_window_seconds=60),
        command=CommandConfig(max_output_bytes=4096),
    )
    return config.with_overrides(**overrides) if overrides else config


@pytest.fixture
def memory_audit() -> MemoryAuditLogger:
    return MemoryAuditLogger()


@pytest.fixture
def runner() -> FakeRunner:
    return FakeRunner()


@pytest.fixture
def host(tmp_path: Path, memory_audit: MemoryAuditLogger, runner: FakeRunner) -> ServiceHost:
    service = ServiceHost(make_config(), audit=memory_audit, runner=runner, data_dir=tmp_path / "data")
    service.credential_store.add_user(ADMIN_USER, ADMIN_PASSWORD, Role.ADMIN)
    service.credential_store.add_user(OPERATOR_USER, OPERATOR_PASSWORD, Role.OPERATOR)
    return service


class Harness:
    """A live client connected to a ``ConnectionHandler`` running in a thread."""

    def __init__(self, host: ServiceHost, read_timeout: float = 10.0) -> None:
        self.host = host
        self._server_sock, client_sock = socket.socketpair()
        self._server_sock.settimeout(read_timeout)
        self._stop = threading.Event()
        self._state = host.dispatcher.new_connection(_peer())
        self._thread = threading.Thread(
            target=ConnectionHandler(
                host.dispatcher,
                SocketStream(self._server_sock, timeout=read_timeout),
                self._state,
                stop_event=self._stop,
                idle_timeout=read_timeout,
            ).serve,
            daemon=True,
        )
        self._thread.start()
        self.client = IpcClient(
            lambda: SocketStream(client_sock, timeout=read_timeout), read_timeout=read_timeout
        )
        self.client.connect()
        self.connection_id = self._state.connection_id

    def close(self) -> None:
        self.client.close()
        self._stop.set()
        self._thread.join(timeout=5)


def _peer() -> Any:
    from core.models import PeerInfo

    return PeerInfo(pid=4242, sid="S-1-5-21-1-2-3-1001", account="TEST\\KioskUser", session_id=1)


@pytest.fixture
def harness(host: ServiceHost) -> Iterator[Harness]:
    live = Harness(host)
    try:
        yield live
    finally:
        live.close()


@pytest.fixture
def admin_client(harness: Harness) -> IpcClient:
    harness.client.login(ADMIN_USER, ADMIN_PASSWORD)
    return harness.client


@pytest.fixture
def operator_client(harness: Harness) -> IpcClient:
    harness.client.login(OPERATOR_USER, OPERATOR_PASSWORD)
    return harness.client
