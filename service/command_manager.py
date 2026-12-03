"""Controlled execution of maintenance actions (FR-05, FR-06).

The command manager is the only component that starts processes or performs
privileged Win32 calls. Catalog actions are allow-listed and enforce, in this order:

1. the action exists;
2. the session's role is allowed to request it;
3. privileged actions have a fresh step-up elevation and an explicit
   confirmation;
4. every parameter passes its declared validation.

External commands are started without a shell, with an absolute executable
path, a minimal environment and a timeout. The separately gated administrator
console accepts free-form commands only with a fresh elevation; it is audited
and can be disabled by configuration.
"""

from __future__ import annotations

import contextlib
import json
import math
import os
import re
import shutil
import subprocess
import threading
import time
from abc import ABC, abstractmethod
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from audit.audit_logger import AuditEvent
from core.codes import ErrorCode
from core.config import CommandConfig
from core.exceptions import (
    ActionNotFoundError,
    AuthorizationError,
    ExecutionError,
    InvalidParamsError,
    MaintenanceError,
)
from core.models import ActionResult, ActionSpec, Privilege, Role, ShellKind
from core.protocol import MAX_FRAME_BYTES
from service.catalog import ActionDefinition, ActionRegistry
from service.operations.base import OperationContext
from service.session_manager import Session

CREATE_NO_WINDOW = 0x08000000
MAX_CONSOLE_COMMAND_LENGTH = 8192
_PLACEHOLDER_RE = re.compile(r"^\{([a-z][a-z0-9_]{0,31})\}$")
_CMD_CD_RE = re.compile(r"^(?:cd|chdir)(?:(?:\s+(/d\s+)?|(?=[.\\/]))(.*))?$", re.IGNORECASE)
_DRIVE_ONLY_RE = re.compile(r"^([A-Za-z]:)\\?$")
_OUTPUT_EXCERPT_LENGTH = 500
_CWD_SENTINEL = "__MM_CWD__="
_PS_INTERACTIVE_SCRIPT = (
    "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
    "$OutputEncoding = [System.Text.Encoding]::UTF8; "
    "$ErrorActionPreference = 'Stop'; "
    "$global:LASTEXITCODE = 0; "
    "$__mm_ec = 0; "
    "try { "
    "$__mm_sb = [ScriptBlock]::Create($env:MM_CONSOLE_CMD); "
    "& $__mm_sb | Out-String -Width 240 | ForEach-Object { [Console]::Out.Write($_) }; "
    "$__mm_ok = $?; "
    "if ($null -ne $LASTEXITCODE -and $LASTEXITCODE -ne 0) { $__mm_ec = [int]$LASTEXITCODE } "
    "elseif (-not $__mm_ok) { $__mm_ec = 1 } "
    "} catch { "
    "[Console]::Error.WriteLine(($_ | Out-String).TrimEnd()); "
    "$__mm_ec = 1 "
    "}; "
    f'[Console]::Out.WriteLine("`n{_CWD_SENTINEL}" + (Get-Location).Path); '
    "exit $__mm_ec"
)


@dataclass(frozen=True)
class ProcessOutcome:
    exit_code: int
    stdout: bytes = b""
    stderr: bytes = b""
    timed_out: bool = False
    spawn_error: str = ""
    cancelled: bool = False
    truncated: bool = False
    stdout_tail: bytes = b""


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
        cancel_event: threading.Event | None = None,
    ) -> ProcessOutcome:
        """Run ``argv`` to completion, or kill it after ``timeout`` seconds."""


class _OutputCapture:
    """Drain a pipe continuously without keeping unlimited output in memory."""

    def __init__(self, stream: Any, limit: int) -> None:
        self.done = threading.Event()
        self._stream = stream
        self._limit = limit
        self._head = bytearray()
        self._tail = b""
        self._total = 0
        self._lock = threading.Lock()
        threading.Thread(target=self._read, name="command-output", daemon=True).start()

    def _read(self) -> None:
        try:
            while chunk := self._stream.read(16384):
                with self._lock:
                    self._total += len(chunk)
                    self._head.extend(chunk[: max(0, self._limit - len(self._head))])
                    # Preserve the console location trailer even after truncation.
                    self._tail = (self._tail + chunk)[-8192:]
        except (OSError, ValueError):
            pass
        finally:
            self._stream.close()
            self.done.set()

    def snapshot(self) -> tuple[bytes, bytes, bool]:
        with self._lock:
            return bytes(self._head), self._tail, self._total > self._limit


class SubprocessRunner(ProcessRunner):
    """Production runner: bounded capture, cancellable processes, no implicit shell."""

    def __init__(self, output_limit: int = 262144) -> None:
        self._output_limit = output_limit

    @staticmethod
    def _popen_argv(argv: list[str]) -> list[str] | str:
        if os.name == "nt" and os.path.basename(argv[0]).casefold() == "cmd.exe":
            # list2cmdline's backslash quoting is for C runtimes, not CMD.
            # /S strips exactly this outer quote pair; embedded quotes are literal.
            return subprocess.list2cmdline(argv[:-1]) + ' "' + argv[-1] + '"'
        return argv

    def run(
        self,
        argv: list[str],
        *,
        env: Mapping[str, str],
        cwd: str | None,
        timeout: float,
        cancel_event: threading.Event | None = None,
    ) -> ProcessOutcome:
        if cancel_event is not None and cancel_event.is_set():
            return ProcessOutcome(exit_code=-1, cancelled=True)
        kwargs: dict[str, Any] = {
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "bufsize": 0,
            "cwd": cwd,
            "env": dict(env),
        }
        if os.name == "nt":
            kwargs["creationflags"] = CREATE_NO_WINDOW
        else:
            kwargs["start_new_session"] = True
        try:
            process = subprocess.Popen(self._popen_argv(argv), **kwargs)  # noqa: S603
        except (OSError, ValueError) as exc:
            return ProcessOutcome(exit_code=-1, spawn_error=str(exc))
        stdout = _OutputCapture(process.stdout, self._output_limit)
        stderr = _OutputCapture(process.stderr, self._output_limit)
        deadline = time.monotonic() + timeout
        timed_out = cancelled = False
        while True:
            if cancel_event is not None and cancel_event.is_set():
                cancelled = True
                break
            if process.poll() is not None and stdout.done.is_set() and stderr.done.is_set():
                break
            if time.monotonic() >= deadline:
                timed_out = True
                break
            # wait() alone would miss a descendant keeping stdout/stderr open.
            if cancel_event is not None:
                cancel_event.wait(0.05)
            else:
                time.sleep(0.05)
        if timed_out or cancelled:
            self._kill_tree(process)
            with contextlib.suppress(subprocess.TimeoutExpired):
                process.wait(timeout=2)
            stdout.done.wait(1)
            stderr.done.wait(1)
        out, tail, out_truncated = stdout.snapshot()
        err, _, err_truncated = stderr.snapshot()
        return ProcessOutcome(
            exit_code=-1 if timed_out or cancelled else process.returncode,
            stdout=out,
            stderr=err,
            timed_out=timed_out,
            cancelled=cancelled,
            truncated=out_truncated or err_truncated,
            stdout_tail=tail,
        )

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
        self._runner = runner or SubprocessRunner(config.max_output_bytes)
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
        truncated = outcome.truncated or len(outcome.stdout) > limit or len(outcome.stderr) > limit
        stdout = _decode(outcome.stdout[:limit], out_encoding)
        stderr = _decode(outcome.stderr[:limit], out_encoding)
        if outcome.cancelled:
            stderr += "\nThe command was cancelled because the maintenance session ended.\n"
        if outcome.timed_out:
            stderr += f"\nThe command exceeded its {timeout:.0f}s time limit and was terminated.\n"
        return ActionResult(
            action_id=spec.id,
            ok=outcome.exit_code == 0 and not outcome.timed_out and not outcome.cancelled,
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

    # -- interactive console ---------------------------------------------- #
    def console_info(self) -> dict[str, Any]:
        return {
            "enabled": self._config.enable_interactive_console,
            "default_cwd": self.default_console_cwd(),
            "timeout_seconds": self._resolve_console_timeout(None),
        }

    def default_console_cwd(self) -> str:
        system32 = self._system32()
        if system32 and os.path.isdir(system32):
            return system32
        return str(Path.cwd())

    def execute_console(
        self,
        shell_name: Any,
        command: Any,
        cwd: Any,
        session: Session,
        *,
        timeout_seconds: Any = None,
        elevated: bool = False,
    ) -> ActionResult:
        """Execute one command in the interactive administrator PowerShell/CMD console."""

        shell = str(shell_name or "powershell").strip().lower()
        action_id = f"console.{shell}"
        if not self._config.enable_interactive_console:
            self._denied(session, action_id, "interactive_console_disabled")
            raise AuthorizationError(
                "the interactive console is disabled by configuration",
                code=ErrorCode.NOT_AUTHORIZED,
            )
        if session.role is not Role.ADMIN:
            self._denied(session, action_id, "role_not_permitted")
            raise AuthorizationError(
                "only administrators may use the interactive console",
                code=ErrorCode.NOT_AUTHORIZED,
            )
        if not elevated:
            self._denied(session, action_id, "elevation_required")
            raise AuthorizationError(
                "the administrator console requires a fresh password confirmation",
                code=ErrorCode.ELEVATION_REQUIRED,
            )
        if shell not in ("powershell", "cmd"):
            raise InvalidParamsError("shell must be 'powershell' or 'cmd'")
        if not isinstance(command, str) or not command.strip():
            raise InvalidParamsError("command must be a non-empty string")
        if len(command) > MAX_CONSOLE_COMMAND_LENGTH:
            raise InvalidParamsError(f"command must be at most {MAX_CONSOLE_COMMAND_LENGTH} characters")
        if "\x00" in command:
            raise InvalidParamsError("command must not contain NUL characters")

        resolved_cwd = self._resolve_console_cwd(cwd)
        timeout = self._resolve_console_timeout(timeout_seconds)

        audit_fields = {
            "action_id": action_id,
            "title": f"Interactive {shell} command",
            "shell": shell,
            "privilege": Privilege.PRIVILEGED.value,
            "command": command,
            "cwd": resolved_cwd,
            "username": session.username,
            "role": session.role.value,
            "session_id": session.session_id,
            "connection_id": session.connection_id,
        }
        if not self._slots.acquire(blocking=False):
            self._denied(session, action_id, "concurrency_limit")
            raise MaintenanceError(
                "too many maintenance actions are running; try again shortly",
                code=ErrorCode.TOO_MANY_REQUESTS,
            )
        started = self._clock()
        try:
            self._audit.log(AuditEvent.COMMAND_EXECUTED, **audit_fields)
            self._audit.log(AuditEvent.PRIVILEGED_OPERATION, **audit_fields)
            result = self._run_console(action_id, shell, command, resolved_cwd, timeout, session.cancelled)
        except MaintenanceError as exc:
            self._audit.log(
                AuditEvent.COMMAND_RESULT,
                action_id=action_id,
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
                action_id=action_id,
                username=session.username,
                session_id=session.session_id,
                ok=False,
                exit_code=-1,
                duration_ms=int((self._clock() - started) * 1000),
                error=f"unexpected error: {type(exc).__name__}",
            )
            raise ExecutionError("the interactive command failed unexpectedly") from exc
        finally:
            self._slots.release()

        result.duration_ms = int((self._clock() - started) * 1000)
        self._audit.log(
            AuditEvent.COMMAND_RESULT,
            action_id=action_id,
            username=session.username,
            session_id=session.session_id,
            ok=result.ok,
            exit_code=result.exit_code,
            duration_ms=result.duration_ms,
            truncated=result.truncated,
            output_excerpt=_excerpt(result.stdout, result.stderr),
        )
        return result

    def _resolve_console_cwd(self, cwd: Any) -> str:
        if cwd is None or cwd == "":
            return self.default_console_cwd()
        if not isinstance(cwd, str) or "\x00" in cwd or len(cwd) > 1024:
            raise InvalidParamsError("invalid working directory")
        candidate = cwd.strip()
        if os.path.isabs(candidate) and os.path.isdir(candidate):
            return os.path.abspath(candidate)
        raise InvalidParamsError("the working directory does not exist on the service host")

    def _resolve_console_timeout(self, raw_timeout: Any) -> float:
        if raw_timeout is None:
            return float(min(max(self._config.default_timeout_seconds, 60), self._config.max_timeout_seconds))
        if isinstance(raw_timeout, bool) or not isinstance(raw_timeout, (int, float)):
            raise InvalidParamsError("timeout must be a number")
        value = float(raw_timeout)
        if not math.isfinite(value) or value <= 0:
            raise InvalidParamsError("timeout must be a finite positive number")
        return max(1.0, min(value, float(self._config.max_timeout_seconds)))

    def _console_env(self, command: str) -> dict[str, str]:
        env = self._child_env({})
        if os.name == "nt":
            for key in (
                "USERPROFILE",
                "HOMEDRIVE",
                "HOMEPATH",
                "APPDATA",
                "LOCALAPPDATA",
                "PROGRAMDATA",
                "ProgramFiles",
                "ProgramFiles(x86)",
                "CommonProgramFiles",
                "USERNAME",
                "USERDOMAIN",
            ):
                val = os.environ.get(key)
                if val:
                    env[key] = val
        else:
            for key in ("HOME", "USER", "LOGNAME"):
                val = os.environ.get(key)
                if val:
                    env[key] = val
        env["MM_CONSOLE_CMD"] = command
        return env

    def _run_console(
        self,
        action_id: str,
        shell: str,
        command: str,
        cwd: str,
        timeout: float,
        cancel_event: threading.Event | None = None,
    ) -> ActionResult:
        if shell == "cmd":
            builtin = self._try_cmd_chdir(action_id, command, cwd)
            if builtin is not None:
                return builtin

        env = self._console_env(command)
        if shell == "powershell":
            if os.name == "nt":
                exe = os.path.join(
                    self._system_root(), "System32", "WindowsPowerShell", "v1.0", "powershell.exe"
                )
                argv = [
                    exe,
                    "-NoLogo",
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-OutputFormat",
                    "Text",
                    "-Command",
                    _PS_INTERACTIVE_SCRIPT,
                ]
            else:
                # Do not silently execute PowerShell input as POSIX sh.
                argv = [
                    shutil.which("pwsh") or "pwsh",
                    "-NoLogo",
                    "-NoProfile",
                    "-NonInteractive",
                    "-OutputFormat",
                    "Text",
                    "-Command",
                    _PS_INTERACTIVE_SCRIPT,
                ]
            out_encoding = "utf-8"
        else:
            cmd_exe = self._executable("cmd.exe")
            # The free-form input is intentionally evaluated by CMD, never interpolated
            # into a PowerShell script or an allow-listed command template.
            argv = [cmd_exe, "/d", "/s", "/c", command]
            out_encoding = self._encoding

        outcome = self._runner.run(argv, env=env, cwd=cwd, timeout=timeout, cancel_event=cancel_event)
        if outcome.spawn_error:
            raise ExecutionError(f"cannot start {shell}: {outcome.spawn_error}")
        limit = self._config.max_output_bytes
        truncated = outcome.truncated or len(outcome.stdout) > limit or len(outcome.stderr) > limit
        # Read the directory trailer before limiting displayed output, so a long
        # directory listing does not discard the new prompt location.
        raw_stdout, new_cwd = _extract_cwd_sentinel(_decode(outcome.stdout, out_encoding), cwd)
        if outcome.stdout_tail:
            _, new_cwd = _extract_cwd_sentinel(_decode(outcome.stdout_tail, out_encoding), new_cwd)
        stdout = _decode(raw_stdout.encode(out_encoding, errors="replace")[:limit], out_encoding)
        stderr = _decode(outcome.stderr[:limit], out_encoding)
        if outcome.cancelled:
            stderr += "\nThe command was cancelled because the maintenance session ended.\n"
        if outcome.timed_out:
            stderr += f"\nThe command exceeded its {timeout:.0f}s time limit and was terminated.\n"
        # JSON escapes control characters (up to six bytes each). Never turn a
        # successful long command into a protocol disconnect with an oversized frame.
        wire_size = len(json.dumps([stdout, stderr], ensure_ascii=False).encode("utf-8"))
        if wire_size > MAX_FRAME_BYTES - 65536:
            safe_chars = (MAX_FRAME_BYTES - 65536) // 12
            stdout, stderr = stdout[:safe_chars], stderr[:safe_chars]
            truncated = True
        return ActionResult(
            action_id=action_id,
            ok=outcome.exit_code == 0 and not outcome.timed_out and not outcome.cancelled,
            exit_code=outcome.exit_code,
            stdout=stdout,
            stderr=stderr,
            data={"cwd": new_cwd, "shell": shell},
            truncated=truncated,
        )

    @staticmethod
    def _try_cmd_chdir(action_id: str, command: str, cwd: str) -> ActionResult | None:
        stripped = command.strip()
        if any(sep in stripped for sep in ("&", "|", ">", "<", "\n", "\r")):
            return None
        drive_match = _DRIVE_ONLY_RE.match(stripped)
        if drive_match:
            target = drive_match.group(1) + "\\"
        else:
            cd_match = _CMD_CD_RE.match(stripped)
            if not cd_match:
                return None
            raw_target = (cd_match.group(2) or "").strip().strip('"')
            if not raw_target:
                return ActionResult(
                    action_id=action_id,
                    ok=True,
                    exit_code=0,
                    stdout=f"{cwd}\n",
                    data={"cwd": cwd, "shell": "cmd"},
                )
            expanded = os.path.expandvars(os.path.expanduser(raw_target))
            target = expanded if os.path.isabs(expanded) else os.path.join(cwd, expanded)
        normalized = os.path.abspath(target)
        if os.path.isdir(normalized):
            return ActionResult(
                action_id=action_id,
                ok=True,
                exit_code=0,
                stdout="",
                data={"cwd": normalized, "shell": "cmd"},
            )
        return ActionResult(
            action_id=action_id,
            ok=False,
            exit_code=1,
            stderr="The system cannot find the path specified.\n",
            data={"cwd": cwd, "shell": "cmd"},
        )


def _extract_cwd_sentinel(stdout: str, fallback_cwd: str) -> tuple[str, str]:
    lines = stdout.splitlines(keepends=True)
    for index in range(len(lines) - 1, -1, -1):
        stripped = lines[index].rstrip("\r\n")
        if stripped.startswith(_CWD_SENTINEL):
            extracted = stripped[len(_CWD_SENTINEL) :].strip()
            del lines[index]
            cleaned = "".join(lines)
            return cleaned, (extracted or fallback_cwd)
    return stdout, fallback_cwd
