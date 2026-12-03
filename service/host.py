"""Service composition root.

``ServiceHost`` wires the configuration, credential store, authentication,
session management, command execution, audit log and IPC server together. It is
platform neutral so that the automated tests and the development runner can
build exactly the same object graph as the Windows service.
"""

from __future__ import annotations

import contextlib
import os
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from audit.audit_logger import AuditEvent, AuditLogger, build_audit_logger, host_info
from authentication.auth_manager import AuthManager, AuthPolicy
from authentication.credential_store import Argon2Params, CredentialStore
from core import paths
from core.config import AppConfig, load_config
from core.exceptions import ConfigError, CredentialStoreError
from core.win32_utils import (
    PRIVILEGED_SIDS,
    audit_path_permissions,
    harden_path,
    lookup_account_sid,
    secure_data_directory,
)
from service.auth_handler import AuthHandler
from service.catalog import ActionRegistry, build_builtin_registry, load_extra_commands
from service.command_manager import CommandManager, ProcessRunner
from service.ipc_server import NamedPipeServer, RequestDispatcher
from service.operations.base import OperationContext
from service.session_manager import SessionManager


class ServiceHost:
    """Owns every server-side component and their lifecycle."""

    def __init__(
        self,
        config: AppConfig,
        *,
        audit: Any | None = None,
        runner: ProcessRunner | None = None,
        clock: Callable[[], float] = time.monotonic,
        registry: ActionRegistry | None = None,
        data_dir: Path | None = None,
        extra_full_sids: tuple[str, ...] = (),
    ) -> None:
        self.config = config
        self.data_dir = data_dir or paths.base_dir()
        self._extra_full_sids = tuple(sid for sid in extra_full_sids if sid)
        self._clock = clock
        self.audit = audit or build_audit_logger(config.audit, self.data_dir / "logs")
        self.credential_store = CredentialStore(
            self.data_dir / "credentials.json",
            Argon2Params.from_config(config.auth),
            extra_full_sids=self._extra_full_sids,
        )
        self.auth = AuthManager(self.credential_store, AuthPolicy.from_config(config.auth), clock=clock)
        self.sessions = SessionManager(config.session, self.audit, clock=clock)
        self.registry = registry or build_builtin_registry()
        self.commands = CommandManager(
            self.registry,
            config.command,
            self.audit,
            OperationContext(config=config),
            runner=runner,
            clock=clock,
        )
        self.auth_handler = AuthHandler(self.auth, self.sessions, self.audit)
        self.dispatcher = RequestDispatcher(
            self.auth_handler,
            self.sessions,
            self.commands,
            self.audit,
            clock=clock,
        )
        self._ipc_server: Any | None = None
        self._reaper: threading.Thread | None = None
        self._stop = threading.Event()
        self._started = False

    # -- startup checks ---------------------------------------------------- #
    def prepare(self) -> list[str]:
        """Harden the data directory, load extensions and return allowed SIDs.

        Raises :class:`MaintenanceError` when the installation is not safe to
        serve (for example when the configuration file is writable by the kiosk
        user).
        """

        trusted = PRIVILEGED_SIDS | frozenset(self._extra_full_sids)
        problems = secure_data_directory(self.data_dir, extra_full_sids=self._extra_full_sids)
        if problems:
            raise ConfigError("the data directory is not protected: " + "; ".join(problems))
        env_cfg = os.environ.get(paths.ENV_CONFIG)
        config_file = Path(env_cfg) if env_cfg else self.data_dir / "config.json"
        if config_file.exists():
            problems = audit_path_permissions(config_file, trusted, check_read=False)
            if problems:
                raise ConfigError(
                    "the configuration file is writable by untrusted accounts: " + "; ".join(problems)
                )
        log_dir = self.data_dir / "logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        harden_path(log_dir, directory=True, extra_full_sids=self._extra_full_sids, inheritable=True)
        problems = audit_path_permissions(log_dir, trusted, check_read=False)
        if problems:
            raise ConfigError("the audit log directory is not protected: " + "; ".join(problems))

        extra = self.config.command.extra_commands_file
        if extra:
            try:
                added = load_extra_commands(extra, self.registry, trusted_sids=trusted)
                self.audit.log(AuditEvent.SERVICE_STARTED, component="catalog", extra_commands=added)
            except ConfigError as exc:
                self.audit.log(AuditEvent.SERVICE_ERROR, component="catalog", error=exc.message)

        try:
            self.credential_store.load()
            if self.credential_store.missing:
                self.audit.log(
                    AuditEvent.SERVICE_ERROR,
                    component="credential_store",
                    error="no credential store found; no operator can log in until one is created",
                )
        except CredentialStoreError as exc:
            self.audit.log(AuditEvent.SERVICE_ERROR, component="credential_store", error=exc.message)

        allowed_sids: list[str] = []
        for account in self.config.service.allowed_accounts:
            try:
                allowed_sids.append(lookup_account_sid(account))
            except Exception as exc:  # noqa: BLE001 - an unknown account must not stop the service
                self.audit.log(
                    AuditEvent.SERVICE_ERROR,
                    component="ipc_server",
                    error=f"cannot resolve allowed account {account!r}: {exc}",
                )
        if not allowed_sids:
            self.audit.log(
                AuditEvent.SERVICE_ERROR,
                component="ipc_server",
                error="no kiosk account is allowed to connect; only administrators can use the pipe",
            )
        return allowed_sids

    # -- lifecycle --------------------------------------------------------- #
    def start(self, ipc_server: Any | None = None) -> None:
        """Start the IPC server and the session reaper."""

        if self._started:
            return
        allowed_sids = self.prepare()
        if ipc_server is None:
            ipc_server = NamedPipeServer(
                self.config.service.pipe_name,
                self.dispatcher,
                self.audit,
                allowed_sids=allowed_sids,
                max_connections=self.config.service.max_connections,
                idle_timeout=float(self.config.session.idle_timeout_seconds + 60),
            )
        self._ipc_server = ipc_server
        self._stop.clear()
        self._ipc_server.start()
        self._reaper = threading.Thread(target=self._reap_loop, name="session-reaper", daemon=True)
        self._reaper.start()
        self._started = True
        self.audit.log(AuditEvent.SERVICE_STARTED, component="service", **host_info())

    def stop(self) -> None:
        if not self._started:
            return
        self._stop.set()
        if self._reaper is not None:
            self._reaper.join(timeout=5)
            self._reaper = None
        if self._ipc_server is not None:
            with contextlib.suppress(Exception):
                self._ipc_server.stop()
            self._ipc_server = None
        self.sessions.terminate_all("service_stopped")
        self._started = False
        self.audit.log(AuditEvent.SERVICE_STOPPED, component="service")
        with contextlib.suppress(Exception):
            self.audit.close()

    def _reap_loop(self) -> None:
        interval = self.config.session.reaper_interval_seconds
        while not self._stop.wait(interval):
            try:
                self.sessions.reap_expired()
            except Exception as exc:  # noqa: BLE001 - the reaper must never die
                self.audit.log(AuditEvent.SERVICE_ERROR, component="session_reaper", error=str(exc))

    # -- convenience ------------------------------------------------------- #
    @classmethod
    def from_config_file(cls, path: str | Path | None = None, **kwargs: Any) -> ServiceHost:
        return cls(load_config(path), **kwargs)


__all__ = ["AuditLogger", "ServiceHost"]
