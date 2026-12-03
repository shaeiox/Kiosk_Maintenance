"""Configuration model.

All tunables live here. The configuration file never contains credentials; the
only secret-bearing file is the credential store, which is managed separately
(``authentication.credential_store``).

Loading is strict: unknown sections or keys are rejected instead of silently
ignored, so a typo in ``config.json`` cannot quietly weaken a security setting.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field, fields, replace
from pathlib import Path
from typing import Any

from core import paths
from core.exceptions import ConfigError
from core.fileio import write_json_atomic

_HOTKEY_RE = re.compile(r"^[A-Za-z]+(\+[A-Za-z]+)*\+[A-Za-z0-9]+$")
_PIPE_NAME_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,128}$")
_ACCOUNT_RE = re.compile(r"^[A-Za-z0-9_.\-\\ ]{1,128}$")
_EVENT_SOURCE_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")
_FILE_NAME_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")


def _fail(where: str, message: str) -> ConfigError:
    return ConfigError(f"{where}: {message}")


def _as_bool(where: str, value: Any) -> bool:
    if not isinstance(value, bool):
        raise _fail(where, "expected true or false")
    return value


def _as_int(where: str, value: Any, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise _fail(where, "expected an integer")
    if not minimum <= value <= maximum:
        raise _fail(where, f"must be between {minimum} and {maximum}")
    return value


def _as_float(where: str, value: Any, minimum: float, maximum: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise _fail(where, "expected a number")
    number = float(value)
    if not minimum <= number <= maximum:
        raise _fail(where, f"must be between {minimum} and {maximum}")
    return number


def _as_str(
    where: str,
    value: Any,
    *,
    allow_empty: bool = False,
    max_length: int = 256,
    pattern: re.Pattern[str] | None = None,
) -> str:
    if not isinstance(value, str):
        raise _fail(where, "expected a string")
    text = value.strip()
    if not text and not allow_empty:
        raise _fail(where, "must not be empty")
    if len(text) > max_length:
        raise _fail(where, f"must be at most {max_length} characters")
    if pattern is not None and not pattern.fullmatch(text):
        raise _fail(where, "has an invalid format")
    return text


def _as_str_list(
    where: str,
    value: Any,
    *,
    max_items: int = 32,
    max_length: int = 256,
    pattern: re.Pattern[str] | None = None,
) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)):
        raise _fail(where, "expected a list of strings")
    if len(value) > max_items:
        raise _fail(where, f"must contain at most {max_items} items")
    return tuple(
        _as_str(f"{where}[{index}]", item, max_length=max_length, pattern=pattern)
        for index, item in enumerate(value)
    )


def _keys(cls: type) -> set[str]:
    return {f.name for f in fields(cls)}


def _check_keys(section: str, data: Mapping[str, Any], allowed: set[str]) -> None:
    unknown = sorted(set(data) - allowed)
    if unknown:
        raise _fail(section, f"unknown key(s): {', '.join(unknown)}")


def _int(data: Mapping[str, Any], defaults: Any, section: str, key: str, minimum: int, maximum: int) -> int:
    return _as_int(f"{section}.{key}", data.get(key, getattr(defaults, key)), minimum, maximum)


def _float(
    data: Mapping[str, Any],
    defaults: Any,
    section: str,
    key: str,
    minimum: float,
    maximum: float,
) -> float:
    return _as_float(f"{section}.{key}", data.get(key, getattr(defaults, key)), minimum, maximum)


def _bool(data: Mapping[str, Any], defaults: Any, section: str, key: str) -> bool:
    return _as_bool(f"{section}.{key}", data.get(key, getattr(defaults, key)))


def _str(
    data: Mapping[str, Any],
    defaults: Any,
    section: str,
    key: str,
    *,
    allow_empty: bool = False,
    max_length: int = 256,
    pattern: re.Pattern[str] | None = None,
) -> str:
    return _as_str(
        f"{section}.{key}",
        data.get(key, getattr(defaults, key)),
        allow_empty=allow_empty,
        max_length=max_length,
        pattern=pattern,
    )


def _str_list(
    data: Mapping[str, Any],
    defaults: Any,
    section: str,
    key: str,
    *,
    max_items: int = 32,
    max_length: int = 256,
    pattern: re.Pattern[str] | None = None,
) -> tuple[str, ...]:
    return _as_str_list(
        f"{section}.{key}",
        data.get(key, getattr(defaults, key)),
        max_items=max_items,
        max_length=max_length,
        pattern=pattern,
    )


@dataclass(frozen=True)
class ServiceConfig:
    """IPC server settings (Windows service)."""

    pipe_name: str = "KioskMaintenance"
    allowed_accounts: tuple[str, ...] = ()
    max_connections: int = 4
    max_concurrent_commands: int = 2

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ServiceConfig:
        _check_keys("service", data, _keys(cls))
        d = cls()
        return cls(
            pipe_name=_str(data, d, "service", "pipe_name", pattern=_PIPE_NAME_RE),
            allowed_accounts=_str_list(data, d, "service", "allowed_accounts", pattern=_ACCOUNT_RE),
            max_connections=_int(data, d, "service", "max_connections", 1, 16),
            max_concurrent_commands=_int(data, d, "service", "max_concurrent_commands", 1, 8),
        )

    @property
    def full_pipe_name(self) -> str:
        return rf"\\.\pipe\{self.pipe_name}"


@dataclass(frozen=True)
class AuthConfig:
    """Password hashing and brute-force protection."""

    argon2_time_cost: int = 3
    argon2_memory_cost: int = 65536  # KiB -> 64 MiB
    argon2_parallelism: int = 4
    argon2_hash_len: int = 32
    argon2_salt_len: int = 16
    max_failed_attempts: int = 5
    lockout_seconds: int = 300
    max_lockout_seconds: int = 3600
    challenge_ttl_seconds: int = 60
    max_pending_challenges: int = 256

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AuthConfig:
        _check_keys("auth", data, _keys(cls))
        d = cls()
        return cls(
            argon2_time_cost=_int(data, d, "auth", "argon2_time_cost", 1, 16),
            argon2_memory_cost=_int(data, d, "auth", "argon2_memory_cost", 8192, 1048576),
            argon2_parallelism=_int(data, d, "auth", "argon2_parallelism", 1, 16),
            argon2_hash_len=_int(data, d, "auth", "argon2_hash_len", 16, 64),
            argon2_salt_len=_int(data, d, "auth", "argon2_salt_len", 16, 64),
            max_failed_attempts=_int(data, d, "auth", "max_failed_attempts", 1, 50),
            lockout_seconds=_int(data, d, "auth", "lockout_seconds", 1, 86400),
            max_lockout_seconds=_int(data, d, "auth", "max_lockout_seconds", 1, 604800),
            challenge_ttl_seconds=_int(data, d, "auth", "challenge_ttl_seconds", 5, 600),
            max_pending_challenges=_int(data, d, "auth", "max_pending_challenges", 8, 4096),
        )


@dataclass(frozen=True)
class SessionConfig:
    """Maintenance session lifetime rules."""

    idle_timeout_seconds: int = 600
    max_lifetime_seconds: int = 28800
    elevation_window_seconds: int = 300
    max_sessions: int = 1
    reaper_interval_seconds: float = 5.0

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SessionConfig:
        _check_keys("session", data, _keys(cls))
        d = cls()
        return cls(
            idle_timeout_seconds=_int(data, d, "session", "idle_timeout_seconds", 30, 86400),
            max_lifetime_seconds=_int(data, d, "session", "max_lifetime_seconds", 60, 604800),
            elevation_window_seconds=_int(data, d, "session", "elevation_window_seconds", 30, 3600),
            max_sessions=_int(data, d, "session", "max_sessions", 1, 4),
            reaper_interval_seconds=_float(data, d, "session", "reaper_interval_seconds", 0.5, 300.0),
        )


@dataclass(frozen=True)
class CommandConfig:
    """Execution limits for maintenance actions."""

    default_timeout_seconds: int = 30
    max_timeout_seconds: int = 300
    max_output_bytes: int = 262144
    extra_commands_file: str = ""
    enable_interactive_console: bool = True

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CommandConfig:
        _check_keys("command", data, _keys(cls))
        d = cls()
        return cls(
            default_timeout_seconds=_int(data, d, "command", "default_timeout_seconds", 1, 3600),
            max_timeout_seconds=_int(data, d, "command", "max_timeout_seconds", 1, 3600),
            max_output_bytes=_int(data, d, "command", "max_output_bytes", 4096, 4194304),
            extra_commands_file=_str(
                data, d, "command", "extra_commands_file", allow_empty=True, max_length=1024
            ),
            enable_interactive_console=_bool(data, d, "command", "enable_interactive_console"),
        )


@dataclass(frozen=True)
class AuditConfig:
    """Audit log settings."""

    log_file: str = "audit.log"
    max_bytes: int = 5_000_000
    backup_count: int = 5
    windows_event_log: bool = True
    event_source: str = "KioskMaintenance"

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AuditConfig:
        _check_keys("audit", data, _keys(cls))
        d = cls()
        return cls(
            log_file=_str(data, d, "audit", "log_file", pattern=_FILE_NAME_RE),
            max_bytes=_int(data, d, "audit", "max_bytes", 65536, 1_000_000_000),
            backup_count=_int(data, d, "audit", "backup_count", 0, 100),
            windows_event_log=_bool(data, d, "audit", "windows_event_log"),
            event_source=_str(data, d, "audit", "event_source", pattern=_EVENT_SOURCE_RE),
        )


@dataclass(frozen=True)
class LauncherConfig:
    """Hotkey daemon settings (runs in the kiosk user session)."""

    hotkey: str = "Ctrl+Alt+M"
    ui_command: tuple[str, ...] = ()
    retry_interval_seconds: int = 30

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> LauncherConfig:
        _check_keys("launcher", data, _keys(cls))
        d = cls()
        return cls(
            hotkey=_str(data, d, "launcher", "hotkey", max_length=64, pattern=_HOTKEY_RE),
            ui_command=_str_list(data, d, "launcher", "ui_command", max_items=16, max_length=1024),
            retry_interval_seconds=_int(data, d, "launcher", "retry_interval_seconds", 1, 3600),
        )


@dataclass(frozen=True)
class UiConfig:
    """Maintenance UI settings."""

    session_poll_seconds: int = 10
    read_timeout_seconds: float = 60.0
    restore_focus_title: str = ""

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> UiConfig:
        _check_keys("ui", data, _keys(cls))
        d = cls()
        return cls(
            session_poll_seconds=_int(data, d, "ui", "session_poll_seconds", 2, 300),
            read_timeout_seconds=_float(data, d, "ui", "read_timeout_seconds", 5.0, 3600.0),
            restore_focus_title=_str(data, d, "ui", "restore_focus_title", allow_empty=True, max_length=256),
        )


_SECTIONS: dict[str, type] = {
    "service": ServiceConfig,
    "auth": AuthConfig,
    "session": SessionConfig,
    "command": CommandConfig,
    "audit": AuditConfig,
    "launcher": LauncherConfig,
    "ui": UiConfig,
}


@dataclass(frozen=True)
class AppConfig:
    """Root configuration object."""

    service: ServiceConfig = field(default_factory=ServiceConfig)
    auth: AuthConfig = field(default_factory=AuthConfig)
    session: SessionConfig = field(default_factory=SessionConfig)
    command: CommandConfig = field(default_factory=CommandConfig)
    audit: AuditConfig = field(default_factory=AuditConfig)
    launcher: LauncherConfig = field(default_factory=LauncherConfig)
    ui: UiConfig = field(default_factory=UiConfig)

    @classmethod
    def from_dict(cls, data: Any) -> AppConfig:
        if not isinstance(data, Mapping):
            raise ConfigError("configuration must be a JSON object")
        unknown = sorted(set(data) - set(_SECTIONS))
        if unknown:
            raise ConfigError(f"unknown configuration section(s): {', '.join(unknown)}")
        kwargs: dict[str, Any] = {}
        for name, section_cls in _SECTIONS.items():
            raw = data.get(name, {})
            if not isinstance(raw, Mapping):
                raise ConfigError(f"{name}: expected an object")
            kwargs[name] = section_cls.from_dict(raw)
        return cls(**kwargs)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def with_overrides(self, **sections: Any) -> AppConfig:
        """Return a copy with whole sections replaced (used by tools and tests)."""

        for name in sections:
            if name not in _SECTIONS:
                raise ConfigError(f"unknown configuration section: {name}")
        return replace(self, **sections)


def parse_config_text(text: str, source: str = "config") -> AppConfig:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ConfigError(f"{source}: invalid JSON ({exc.msg} at line {exc.lineno})") from exc
    try:
        return AppConfig.from_dict(data)
    except ConfigError as exc:
        raise ConfigError(f"{source}: {exc.message}") from None


def load_config(path: str | Path | None = None) -> AppConfig:
    """Load the configuration file, falling back to defaults when absent.

    A malformed or invalid file is an error: silently falling back to defaults
    could change a security-relevant setting without anyone noticing.
    """

    target = Path(path) if path is not None else paths.config_path()
    if not target.exists():
        return AppConfig()
    try:
        text = target.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"{target}: cannot be read ({exc.strerror or exc})") from exc
    return parse_config_text(text, source=str(target))


def save_config(config: AppConfig, path: str | Path | None = None) -> Path:
    """Write the configuration atomically. Does not touch file permissions."""

    target = Path(path) if path is not None else paths.config_path()
    write_json_atomic(target, config.to_dict())
    return target
