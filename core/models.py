"""Domain models shared across the whole product.

These models are deliberately free of any Windows or GUI dependency so that the
service logic, the IPC layer and the UI all agree on one vocabulary and can be
unit-tested on any platform.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from core.codes import ErrorCode as ErrorCode  # re-exported for convenience
from core.exceptions import InvalidParamsError


class Role(str, Enum):
    """Maintenance roles, ordered from least to most capable."""

    VIEWER = "viewer"
    OPERATOR = "operator"
    ADMIN = "admin"

    @property
    def rank(self) -> int:
        return _ROLE_RANK[self]

    def allows(self, privilege: Privilege) -> bool:
        return self.rank >= _PRIVILEGE_RANK[privilege]

    @classmethod
    def parse(cls, value: Any) -> Role:
        if isinstance(value, Role):
            return value
        try:
            return cls(str(value).strip().lower())
        except ValueError as exc:
            raise ValueError(f"unknown role: {value!r}") from exc


_ROLE_RANK = {Role.VIEWER: 0, Role.OPERATOR: 1, Role.ADMIN: 2}


class Privilege(str, Enum):
    """How sensitive an action is.

    ``READ``       diagnostics that do not change the system.
    ``STANDARD``   low-risk state changes (for example flushing the DNS cache).
    ``PRIVILEGED`` destructive or security-relevant operations; they require the
                   ``admin`` role, a fresh step-up elevation and an explicit
                   confirmation from the operator.
    """

    READ = "read"
    STANDARD = "standard"
    PRIVILEGED = "privileged"

    @property
    def rank(self) -> int:
        return _PRIVILEGE_RANK[self]

    @classmethod
    def parse(cls, value: Any) -> Privilege:
        if isinstance(value, Privilege):
            return value
        try:
            return cls(str(value).strip().lower())
        except ValueError as exc:
            raise ValueError(f"unknown privilege: {value!r}") from exc


_PRIVILEGE_RANK = {Privilege.READ: 0, Privilege.STANDARD: 1, Privilege.PRIVILEGED: 2}


class ShellKind(str, Enum):
    """How an action is carried out by the service."""

    NATIVE = "native"  # implemented in Python (Win32 API / psutil)
    CMD = "cmd"  # allow-listed, parameterised cmd.exe tool
    POWERSHELL = "powershell"  # allow-listed, parameterised PowerShell script

    @classmethod
    def parse(cls, value: Any) -> ShellKind:
        if isinstance(value, ShellKind):
            return value
        try:
            return cls(str(value).strip().lower())
        except ValueError as exc:
            raise ValueError(f"unknown shell: {value!r}") from exc


class ParamType(str, Enum):
    STRING = "string"
    INTEGER = "integer"
    BOOLEAN = "boolean"
    CHOICE = "choice"

    @classmethod
    def parse(cls, value: Any) -> ParamType:
        if isinstance(value, ParamType):
            return value
        try:
            return cls(str(value).strip().lower())
        except ValueError as exc:
            raise ValueError(f"unknown parameter type: {value!r}") from exc


_ID_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$")
_PARAM_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")


@dataclass(frozen=True)
class ParamSpec:
    """Declaration and validator for one action parameter.

    Parameters are validated twice: the UI uses the same declaration to build
    the input form, and the service validates again before anything is
    executed. The service never trusts the client.
    """

    name: str
    type: ParamType
    description: str = ""
    required: bool = True
    default: Any = None
    pattern: str | None = None
    max_length: int = 256
    minimum: int | None = None
    maximum: int | None = None
    choices: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not _PARAM_NAME_RE.match(self.name):
            raise ValueError(f"invalid parameter name: {self.name!r}")
        if self.type is ParamType.CHOICE and not self.choices:
            raise ValueError(f"choice parameter {self.name!r} needs choices")
        if self.pattern is not None:
            re.compile(self.pattern)  # fail fast on a broken pattern
        if self.pattern is not None and self.type not in (ParamType.STRING, ParamType.CHOICE):
            raise ValueError("pattern is only valid for string/choice parameters")

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "type": self.type.value,
            "description": self.description,
            "required": self.required,
            "default": self.default,
            "pattern": self.pattern,
            "max_length": self.max_length,
            "minimum": self.minimum,
            "maximum": self.maximum,
            "choices": list(self.choices),
        }

    def validate(self, value: Any) -> Any:
        """Return the normalised value or raise :class:`InvalidParamsError`."""

        if value is None:
            if self.required and self.default is None:
                raise InvalidParamsError(f"parameter {self.name!r} is required")
            value = self.default
            if value is None:
                return None
        try:
            if self.type is ParamType.STRING or self.type is ParamType.CHOICE:
                return self._validate_string(value)
            if self.type is ParamType.INTEGER:
                return self._validate_integer(value)
            return self._validate_boolean(value)
        except InvalidParamsError as exc:
            raise InvalidParamsError(
                f"parameter {self.name!r}: {exc.message}",
                details={"parameter": self.name},
            ) from None

    def _validate_string(self, value: Any) -> str:
        if isinstance(value, bool) or not isinstance(value, (str, int)):
            raise InvalidParamsError("expected a string")
        text = str(value).strip()
        if not text:
            raise InvalidParamsError("must not be empty")
        if len(text) > self.max_length:
            raise InvalidParamsError(f"must be at most {self.max_length} characters")
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text):
            raise InvalidParamsError("must not contain control characters")
        if self.type is ParamType.CHOICE and text not in self.choices:
            raise InvalidParamsError(f"must be one of: {', '.join(self.choices)}")
        if self.pattern is not None and not re.fullmatch(self.pattern, text):
            raise InvalidParamsError("has an invalid format")
        return text

    def _validate_integer(self, value: Any) -> int:
        if isinstance(value, bool):
            raise InvalidParamsError("expected an integer")
        if isinstance(value, int):
            number = value
        elif isinstance(value, str) and re.fullmatch(r"[+-]?\d{1,12}", value.strip()):
            number = int(value.strip())
        else:
            raise InvalidParamsError("expected an integer")
        if self.minimum is not None and number < self.minimum:
            raise InvalidParamsError(f"must be at least {self.minimum}")
        if self.maximum is not None and number > self.maximum:
            raise InvalidParamsError(f"must be at most {self.maximum}")
        return number

    def _validate_boolean(self, value: Any) -> bool:
        if isinstance(value, bool):
            return value
        if isinstance(value, str) and value.strip().lower() in ("true", "false"):
            return value.strip().lower() == "true"
        raise InvalidParamsError("expected true or false")


@dataclass(frozen=True)
class ActionSpec:
    """A single allow-listed maintenance action.

    The service only ever executes what is described here; there is no generic
    "run this command line" entry point.
    """

    id: str
    category: str
    title: str
    description: str = ""
    privilege: Privilege = Privilege.READ
    shell: ShellKind = ShellKind.NATIVE
    params: tuple[ParamSpec, ...] = ()
    timeout: int = 30
    confirm: bool = False

    def __post_init__(self) -> None:
        if not _ID_RE.match(self.id):
            raise ValueError(f"invalid action id: {self.id!r}")
        if not re.fullmatch(r"[a-z][a-z0-9_]{0,31}", self.category):
            raise ValueError(f"invalid category: {self.category!r}")
        if self.timeout <= 0:
            raise ValueError("timeout must be positive")
        names = [p.name for p in self.params]
        if len(names) != len(set(names)):
            raise ValueError(f"duplicate parameter names in {self.id!r}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "category": self.category,
            "title": self.title,
            "description": self.description,
            "privilege": self.privilege.value,
            "shell": self.shell.value,
            "params": [p.to_dict() for p in self.params],
            "timeout": self.timeout,
            "confirm": self.confirm,
        }

    def validate_params(self, raw: Any) -> dict[str, Any]:
        """Validate a parameter mapping; unknown keys are rejected."""

        if raw is None:
            raw = {}
        if not isinstance(raw, dict):
            raise InvalidParamsError("params must be an object")
        known = {p.name for p in self.params}
        unknown = sorted(set(raw) - known)
        if unknown:
            raise InvalidParamsError(
                f"unknown parameter(s): {', '.join(unknown)}",
                details={"unknown": unknown},
            )
        validated: dict[str, Any] = {}
        for spec in self.params:
            value = spec.validate(raw.get(spec.name))
            if value is not None:
                validated[spec.name] = value
        return validated


@dataclass
class ActionResult:
    """Outcome of one action, as returned to the UI and written to the audit log."""

    action_id: str
    ok: bool = True
    exit_code: int = 0
    stdout: str = ""
    stderr: str = ""
    duration_ms: int = 0
    data: Any = None
    columns: list[str] | None = None
    truncated: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "action_id": self.action_id,
            "ok": self.ok,
            "exit_code": self.exit_code,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "duration_ms": self.duration_ms,
            "data": self.data,
            "columns": self.columns,
            "truncated": self.truncated,
        }


@dataclass(frozen=True)
class SessionInfo:
    """Client-visible snapshot of the active maintenance session."""

    session_id: str
    username: str
    role: Role
    idle_remaining_seconds: float
    lifetime_remaining_seconds: float
    elevated_remaining_seconds: float

    @property
    def elevated(self) -> bool:
        return self.elevated_remaining_seconds > 0

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SessionInfo:
        """Rebuild a snapshot received over IPC."""

        return cls(
            session_id=str(data["session_id"]),
            username=str(data["username"]),
            role=Role.parse(data["role"]),
            idle_remaining_seconds=float(data["idle_remaining_seconds"]),
            lifetime_remaining_seconds=float(data["lifetime_remaining_seconds"]),
            elevated_remaining_seconds=float(data["elevated_remaining_seconds"]),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "username": self.username,
            "role": self.role.value,
            "idle_remaining_seconds": round(self.idle_remaining_seconds, 1),
            "lifetime_remaining_seconds": round(self.lifetime_remaining_seconds, 1),
            "elevated_remaining_seconds": round(self.elevated_remaining_seconds, 1),
            "elevated": self.elevated,
        }


class AuthStatus(str, Enum):
    """Result of an authentication attempt."""

    SUCCESS = "success"
    INVALID_CREDENTIALS = "invalid_credentials"
    LOCKED_OUT = "locked_out"
    DISABLED = "disabled"
    CHALLENGE_INVALID = "challenge_invalid"


@dataclass(frozen=True)
class AuthOutcome:
    status: AuthStatus
    username: str = ""
    role: Role | None = None
    retry_after_seconds: float = 0.0
    reason: str = ""

    @property
    def succeeded(self) -> bool:
        return self.status is AuthStatus.SUCCESS


@dataclass(frozen=True)
class PeerInfo:
    """Identity of the process on the other end of the IPC channel."""

    pid: int = 0
    sid: str = ""
    account: str = ""
    session_id: int = -1

    def to_dict(self) -> dict[str, Any]:
        return {
            "pid": self.pid,
            "sid": self.sid,
            "account": self.account,
            "session_id": self.session_id,
        }


@dataclass
class Catalog:
    """The full set of actions the service is willing to execute."""

    actions: dict[str, ActionSpec] = field(default_factory=dict)

    def add(self, spec: ActionSpec) -> None:
        if spec.id in self.actions:
            raise ValueError(f"duplicate action id: {spec.id!r}")
        self.actions[spec.id] = spec

    def get(self, action_id: str) -> ActionSpec | None:
        return self.actions.get(action_id)

    def by_category(self, category: str) -> list[ActionSpec]:
        return [s for s in self.actions.values() if s.category == category]

    def to_list(self) -> list[dict[str, Any]]:
        return [spec.to_dict() for spec in sorted(self.actions.values(), key=lambda s: s.id)]
