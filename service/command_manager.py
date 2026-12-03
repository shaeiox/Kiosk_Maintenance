"""Controlled execution of maintenance actions (FR-05, FR-06).

The command manager is the only component that starts processes or performs
privileged Win32 calls, and it only ever does so for actions that are present
in the allow-list. It enforces, in this order:

1. the action exists;
2. the session's role is allowed to request it;
3. privileged actions have a fresh step-up elevation and an explicit
   confirmation;
4. every parameter passes its declared validation.

External commands are started without a shell, with an absolute executable
path, a minimal environment and a timeout.
"""

from __future__ import annotations

import contextlib
import os
import re
import subprocess
import threading
import time
from abc import ABC, abstractmethod
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from audit.audit_logger import AuditEvent
from core.codes import ErrorCode
from core.config import CommandConfig
from core.exceptions import (
    ActionNotFoundError,
    AuthorizationError,
    ExecutionError,
    MaintenanceError,
)
from core.models import ActionResult, ActionSpec, Privilege, ShellKind
from service.catalog import ActionDefinition, ActionRegistry
from service.operations.base import OperationContext
from service.session_manager import Session

CREATE_NO_WINDOW = 0x08000000
_PLACEHOLDER_RE = re.compile(r"^\{([a-z][a-z0-9_]{0,31})\}$")
_OUTPUT_EXCERPT_LENGTH = 500


@dataclass(frozen=True)
class ProcessOutcome:
    exit_code: int
    stdout: bytes = b""
    stderr: bytes = b""
    timed_out: bool = False
    spawn_error: str = ""


class ProcessRunner(ABC):
    """Starts an external program and captures its output."""

    @abstractmethod
    def run(
        self,
        argv: list[str],
        *,
        env: Mapping[str, str],
        cwd: str | None,
        timeout: float,
    ) -> ProcessOutcome:
        """Run ``argv`` to completion, or kill it after ``timeout`` seconds."""


class SubprocessRunner(ProcessRunner):
    """Production runner: ``subprocess.Popen`` without a shell."""

    def run(
        self,
        argv: list[str],
        *,
        env: Mapping[str, str],
        cwd: str | None,
        timeout: float,
    ) -> ProcessOutcome:
        kwargs: dict[str, Any] = {
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "cwd": cwd,
            "env": dict(env),
        }
        if os.name == "nt":
            kwargs["creationflags"] = CREATE_NO_WINDOW
        else:
            kwargs["start_new_session"] = True
        try:
            # The argument list is built from allow-listed templates and
            # validated parameters; no shell is involved (shell=False).
            process = subprocess.Popen(argv, **kwargs)  # noqa: S603
        except (OSError, ValueError) as exc:
            return ProcessOutcome(exit_code=-1, spawn_error=str(exc))
        try:
            stdout, stderr = process.communicate(timeout=timeout)
            return ProcessOutcome(exit_code=process.returncode, stdout=stdout, stderr=stderr)
        except subprocess.TimeoutExpired:
            self._kill_tree(process)
            with contextlib.suppress(Exception):
                stdout, stderr = process.communicate(timeout=10)
            return ProcessOutcome(exit_code=-1, stdout=stdout, stderr=stderr, timed_out=True)

    @staticmethod
    def _kill_tree(process: subprocess.Popen) -> None:
        if os.name == "nt":
            system_root = os.environ.get("SYSTEMROOT", r"C:\Windows")
            taskkill = os.path.join(system_root, "System32", "taskkill.exe")
            with contextlib.suppress(Exception):
                subprocess.run(  # noqa: S603
                    [taskkill, "/F", "/T", "/PID", str(process.pid)],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    timeout=15,
                    creationflags=CREATE_NO_WINDOW,
                )
        else:
            import signal

            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(os.getpgid(process.pid), signal.SIGKILL)
        with contextlib.suppress(Exception):
            process.kill()


def console_encoding() -> str:
    """Encoding used by console tools (OEM code page on Windows)."""

    if os.name == "nt":
        try:
            import ctypes

            return f"cp{ctypes.windll.kernel32.GetOEMCP()}"  # type: ignore[attr-defined]
        except Exception:  # noqa: BLE001 - fall back to UTF-8
            return "utf-8"
    return "utf-8"


def _decode(data: bytes, encoding: str) -> str:
    return data.decode(encoding, errors="replace")


def _env_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _excerpt(*texts: str) -> str:
    for text in texts:
        if text.strip():
            cleaned = " ".join(text.split())
            return cleaned[:_OUTPUT_EXCERPT_LENGTH]
    return ""


class CommandManager:
    """Validates requests against the allow-list and executes them."""

    def __init__(
        self,
        registry: ActionRegistry,
        config: CommandConfig,
        audit: Any,
        context: OperationContext,
        *,
        runner: ProcessRunner | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._registry = registry
        self._config = config
        self._audit = audit
        self._context = context
        self._runner = runner or SubprocessRunner()
        self._clock = clock
        self._slots = threading.BoundedSemaphore(max(1, context.config.service.max_concurrent_commands))
        self._encoding = console_encoding()

    @property
    def registry(self) -> ActionRegistry:
        return self._registry

    # -- public API -------------------------------------------------------- #
    def execute(
        self,
        action_id: str,
        raw_params: Any,
        session: Session,
        *,
        elevated: bool,
        confirmed: bool = False,
    ) -> ActionResult:
        definition = self._registry.get(str(action_id))
        if definition is None:
            self._denied(session, action_id, "unknown_action")
            raise ActionNotFoundError(f"unknown action: {action_id!r}")
        spec = definition.spec
        if not session.role.allows(spec.privilege):
            self._denied(session, action_id, "role_not_permitted")
            raise AuthorizationError(
                f"role {session.role.value!r} may not run {action_id!r}",
                code=ErrorCode.NOT_AUTHORIZED,
            )
        if spec.privilege is Privilege.PRIVILEGED:
            if not elevated:
                self._denied(session, action_id, "elevation_required")
                raise AuthorizationError(
                    "this operation requires a fresh password confirmation",
                    code=ErrorCode.ELEVATION_REQUIRED,
                )
            if spec.confirm and not confirmed:
                self._denied(session, action_id, "confirmation_required")
                raise AuthorizationError(
                    "this operation must be confirmed explicitly",
                    code=ErrorCode.CONFIRMATION_REQUIRED,
                )
        params = spec.validate_params(raw_params)

        base_fields = {
            "action_id": spec.id,
            "title": spec.title,
            "shell": spec.shell.value,
            "privilege": spec.privilege.value,
            "params": params,
            "username": session.username,
            "role": session.role.value,
            "session_id": session.session_id,
            "connection_id": session.connection_id,
        }
        self._audit.log(AuditEvent.COMMAND_EXECUTED, **base_fields)
        if spec.privilege is Privilege.PRIVILEGED:
            self._audit.log(AuditEvent.PRIVILEGED_OPERATION, **base_fields)

        if not self._slots.acquire(blocking=False):
            raise MaintenanceError(
                "too many maintenance actions are running; try again shortly",
                code=ErrorCode.TOO_MANY_REQUESTS,
            )
        started = self._clock()
        try:
            result = self._dispatch(definition, params)
        except MaintenanceError as exc:
            self._audit.log(
                AuditEvent.COMMAND_RESULT,
                action_id=spec.id,
                username=session.username,
                session_id=session.session_id,
                ok=False,
                exit_code=-1,
                duration_ms=int((self._clock() - started) * 1000),
                error=exc.message,
            )
            raise
        except Exception as exc:
            self._audit.log(
                AuditEvent.COMMAND_RESULT,
                action_id=spec.id,
                username=session.username,
                session_id=session.session_id,
                ok=False,
                exit_code=-1,
                duration_ms=int((self._clock() - started) * 1000),
                error=f"unexpected error: {type(exc).__name__}",
            )
            raise ExecutionError("the action failed unexpectedly") from exc
        finally:
            self._slots.release()

        result.duration_ms = int((self._clock() - started) * 1000)
        self._audit.log(
            AuditEvent.COMMAND_RESULT,
            action_id=spec.id,
            username=session.username,
            session_id=session.session_id,
            ok=result.ok,
            exit_code=result.exit_code,
            duration_ms=result.duration_ms,
            truncated=result.truncated,
            output_excerpt=_excerpt(result.stdout, result.stderr),
        )
        return result

    # -- internals --------------------------------------------------------- #
    def _denied(self, session: Session, action_id: Any, reason: str) -> None:
        self._audit.log(
            AuditEvent.ACCESS_DENIED,
            action_id=str(action_id),
            reason=reason,
            username=session.username,
            role=session.role.value,
            session_id=session.session_id,
            connection_id=session.connection_id,
        )

    def _dispatch(self, definition: ActionDefinition, params: dict[str, Any]) -> ActionResult:
        if definition.native is not None:
            result = definition.native(params, self._context)
            if result.action_id != definition.spec.id:  # pragma: no cover - defensive
                result.action_id = definition.spec.id
            return result
        return self._run_template(definition.spec, definition, params)

    def _run_template(
        self, spec: ActionSpec, definition: ActionDefinition, params: dict[str, Any]
    ) -> ActionResult:
        template = definition.template
        if template is None:  # pragma: no cover - guaranteed by ActionDefinition
            raise ExecutionError(f"{spec.id} has no command template")
        env = self._child_env(params)
        if template.shell is ShellKind.CMD:
            argv = [self._executable(template.argv[0])]
            argv.extend(self._substitute(token, params) for token in template.argv[1:])
            out_encoding = self._encoding
        else:
            argv = self._powershell_argv(template.script)
            out_encoding = "utf-8"
        timeout = float(min(spec.timeout, self._config.max_timeout_seconds))
        outcome = self._runner.run(argv, env=env, cwd=self._system32(), timeout=timeout)
        if outcome.spawn_error:
            raise ExecutionError(f"cannot start {template.shell.value} command: {outcome.spawn_error}")
        limit = self._config.max_output_bytes
        truncated = len(outcome.stdout) > limit or len(outcome.stderr) > limit
        stdout = _decode(outcome.stdout[:limit], out_encoding)
        stderr = _decode(outcome.stderr[:limit], out_encoding)
        if outcome.timed_out:
            stderr += f"\nThe command exceeded its {timeout:.0f}s time limit and was terminated.\n"
        return ActionResult(
            action_id=spec.id,
            ok=outcome.exit_code == 0 and not outcome.timed_out,
            exit_code=outcome.exit_code,
            stdout=stdout,
            stderr=stderr,
            truncated=truncated,
        )

    @staticmethod
    def _substitute(token: str, params: dict[str, Any]) -> str:
        placeholder = _PLACEHOLDER_RE.match(token)
        if placeholder:
            return _env_value(params[placeholder.group(1)])
        return token

    def _system_root(self) -> str:
        return os.environ.get("SYSTEMROOT", r"C:\Windows") if os.name == "nt" else os.sep

    def _system32(self) -> str | None:
        if os.name != "nt":
            return None
        return os.path.join(self._system_root(), "System32")

    def _executable(self, name: str) -> str:
        """Absolute path of a System32 tool (avoids PATH search hijacking)."""

        system32 = self._system32()
        return os.path.join(system32, name) if system32 else name

    def _powershell_argv(self, script: str) -> list[str]:
        if os.name == "nt":
            exe = os.path.join(self._system_root(), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
        else:
            exe = "powershell"
        utf8_preamble = "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        return [
            exe,
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-OutputFormat",
            "Text",
            "-Command",
            utf8_preamble + script,
        ]

    def _child_env(self, params: dict[str, Any]) -> dict[str, str]:
        """Minimal environment for a child process plus the validated parameters."""

        if os.name == "nt":
            root = self._system_root()
            system32 = os.path.join(root, "System32")
            ps_home = os.path.join(system32, "WindowsPowerShell", "v1.0")
            temp = os.environ.get("TEMP") or os.path.join(root, "Temp")
            drive, _ = os.path.splitdrive(root)
            env = {
                "SystemDrive": os.environ.get("SYSTEMDRIVE") or drive or "C:",
                "SystemRoot": root,
                "windir": root,
                "COMPUTERNAME": os.environ.get("COMPUTERNAME", ""),
                "PATH": os.pathsep.join(
                    [
                        system32,
                        root,
                        os.path.join(system32, "wbem"),
                        ps_home,
                    ]
                ),
                "PSModulePath": os.path.join(ps_home, "Modules"),
                "PATHEXT": ".COM;.EXE;.BAT;.CMD",
                "COMSPEC": os.path.join(system32, "cmd.exe"),
                "TEMP": temp,
                "TMP": temp,
                "NUMBER_OF_PROCESSORS": str(os.cpu_count() or 1),
                "PROCESSOR_ARCHITECTURE": os.environ.get("PROCESSOR_ARCHITECTURE", "AMD64"),
            }
        else:
            env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C.UTF-8"}
        for name, value in params.items():
            env[f"MM_PARAM_{name.upper()}"] = _env_value(value)
        return env
