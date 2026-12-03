"""Credential store: Argon2id password hashing and on-disk persistence.

Design rules enforced here:

* Only Argon2id PHC strings are stored. The plaintext password is never
  written anywhere, and the configuration file never holds credentials.
* Every hash has its own random salt (the PHC string embeds it).
* The file must be readable and writable only by SYSTEM and Administrators.
  A file with a weaker DACL is refused instead of being trusted, which stops a
  kiosk user from pre-creating or replacing the store.
* The store is re-read when it changes on disk, so the command-line tool can
  add or disable an operator without restarting the service.
"""

from __future__ import annotations

import base64
import binascii
import re
import secrets
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from argon2 import low_level
from argon2.exceptions import Argon2Error

from core.config import AuthConfig
from core.exceptions import CredentialStoreError
from core.fileio import write_bytes_atomic
from core.models import Role
from core.win32_utils import PRIVILEGED_SIDS, audit_path_permissions, harden_path

STORE_VERSION = 1
USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{3,32}$")
MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 256
MIN_SALT_LENGTH = 8  # the Argon2 library's own minimum; the product uses 16
_PHC_RE = re.compile(r"^\$argon2id\$v=(\d+)\$m=(\d+),t=(\d+),p=(\d+)\$([A-Za-z0-9+/]+)\$([A-Za-z0-9+/]+)$")
_RECORD_KEYS = frozenset({"role", "hash", "created_at", "updated_at", "disabled"})
_STORE_KEYS = frozenset({"version", "users"})


# --------------------------------------------------------------------------- #
# Argon2id helpers
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Argon2Params:
    """Argon2id cost parameters (memory is expressed in KiB)."""

    time_cost: int = 3
    memory_cost: int = 65536
    parallelism: int = 4
    hash_len: int = 32
    salt_len: int = 16

    @classmethod
    def from_config(cls, config: AuthConfig) -> Argon2Params:
        return cls(
            time_cost=config.argon2_time_cost,
            memory_cost=config.argon2_memory_cost,
            parallelism=config.argon2_parallelism,
            hash_len=config.argon2_hash_len,
            salt_len=config.argon2_salt_len,
        )

    def to_client_dict(self) -> dict[str, Any]:
        return {
            "algorithm": "argon2id",
            "version": low_level.ARGON2_VERSION,
            "time_cost": self.time_cost,
            "memory_cost": self.memory_cost,
            "parallelism": self.parallelism,
            "hash_len": self.hash_len,
        }


@dataclass(frozen=True)
class ParsedHash:
    params: Argon2Params
    salt: bytes
    digest: bytes
    version: int


def _b64decode(text: str) -> bytes:
    return base64.b64decode(text + "=" * (-len(text) % 4))


def derive_key(
    password: bytes,
    salt: bytes,
    params: Argon2Params,
    version: int = low_level.ARGON2_VERSION,
) -> bytes:
    """Return the raw Argon2id digest of ``password`` (used for the proof key)."""

    if not isinstance(password, (bytes, bytearray)):
        raise TypeError("password must be bytes")
    if len(salt) < MIN_SALT_LENGTH:
        raise ValueError("salt is too short")
    try:
        return low_level.hash_secret_raw(
            bytes(password),
            salt,
            params.time_cost,
            params.memory_cost,
            params.parallelism,
            params.hash_len,
            low_level.Type.ID,
            version,
        )
    except Argon2Error as exc:  # pragma: no cover - invalid parameters only
        raise CredentialStoreError(f"Argon2id derivation failed: {exc}") from exc


def hash_password(password: bytes, params: Argon2Params, salt: bytes | None = None) -> str:
    """Hash ``password`` and return an Argon2id PHC string with a fresh salt."""

    salt = salt if salt is not None else secrets.token_bytes(params.salt_len)
    if len(salt) < MIN_SALT_LENGTH:
        raise ValueError("salt is too short")
    try:
        encoded = low_level.hash_secret(
            password,
            salt,
            params.time_cost,
            params.memory_cost,
            params.parallelism,
            params.hash_len,
            low_level.Type.ID,
        )
    except Argon2Error as exc:  # pragma: no cover - invalid parameters only
        raise CredentialStoreError(f"Argon2id hashing failed: {exc}") from exc
    return encoded.decode("ascii")


def parse_hash(encoded: str) -> ParsedHash:
    """Parse and validate an Argon2id PHC string."""

    if not isinstance(encoded, str):
        raise CredentialStoreError("password hash must be a string")
    match = _PHC_RE.match(encoded)
    if not match:
        raise CredentialStoreError("password hash is not a valid Argon2id PHC string")
    version = int(match.group(1))
    if version != low_level.ARGON2_VERSION:
        raise CredentialStoreError(f"unsupported Argon2 version: {version}")
    try:
        salt = _b64decode(match.group(5))
        digest = _b64decode(match.group(6))
    except (binascii.Error, ValueError) as exc:
        raise CredentialStoreError("password hash contains invalid base64") from exc
    if len(salt) < MIN_SALT_LENGTH or len(digest) < 16:
        raise CredentialStoreError("password hash has an implausible salt or digest length")
    params = Argon2Params(
        time_cost=int(match.group(3)),
        memory_cost=int(match.group(2)),
        parallelism=int(match.group(4)),
        hash_len=len(digest),
        salt_len=len(salt),
    )
    return ParsedHash(params=params, salt=salt, digest=digest, version=version)


def verify_password(encoded: str, password: bytes) -> bool:
    """Constant-time verification of ``password`` against a stored PHC string."""

    try:
        parsed = parse_hash(encoded)
    except CredentialStoreError:
        return False
    try:
        candidate = derive_key(password, parsed.salt, parsed.params, parsed.version)
    except (CredentialStoreError, ValueError):
        return False
    return secrets.compare_digest(candidate, parsed.digest)


def needs_rehash(encoded: str, params: Argon2Params) -> bool:
    """True when the stored hash uses weaker parameters than the current policy."""

    try:
        parsed = parse_hash(encoded)
    except CredentialStoreError:
        return True
    return (
        parsed.params.time_cost < params.time_cost
        or parsed.params.memory_cost < params.memory_cost
        or parsed.params.parallelism < params.parallelism
        or parsed.params.hash_len < params.hash_len
    )


def validate_username(username: str) -> str:
    if not isinstance(username, str):
        raise CredentialStoreError("username must be a string")
    name = username.strip().lower()
    if not USERNAME_RE.match(name):
        raise CredentialStoreError("username must be 3-32 characters (letters, digits, '.', '_' or '-')")
    return name


def validate_password(password: bytes | str) -> bytes:
    """Apply the password policy and return the password as bytes."""

    raw = password.encode("utf-8") if isinstance(password, str) else bytes(password)
    if len(raw) < MIN_PASSWORD_LENGTH:
        raise CredentialStoreError(f"password must be at least {MIN_PASSWORD_LENGTH} characters")
    if len(raw) > MAX_PASSWORD_LENGTH:
        raise CredentialStoreError(f"password must be at most {MAX_PASSWORD_LENGTH} characters")
    if any(byte < 0x20 or byte == 0x7F for byte in raw):
        raise CredentialStoreError("password must not contain control characters")
    return raw


# --------------------------------------------------------------------------- #
# Store
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class CredentialRecord:
    username: str
    role: Role
    hash: str
    created_at: str
    updated_at: str
    disabled: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "role": self.role.value,
            "hash": self.hash,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "disabled": self.disabled,
        }


def _now() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat()


class CredentialStore:
    """Thread-safe, reloadable view of the credential file."""

    def __init__(
        self,
        path: str | Path,
        params: Argon2Params | None = None,
        *,
        require_secure_permissions: bool = True,
        extra_full_sids: tuple[str, ...] = (),
    ) -> None:
        self.path = Path(path)
        self.params = params or Argon2Params()
        self.require_secure_permissions = require_secure_permissions
        self.missing = False
        self._extra_full_sids = tuple(sid for sid in extra_full_sids if sid)
        self._users: dict[str, CredentialRecord] = {}
        self._loaded = False
        self._stamp: tuple[int, int] | None = None
        self._lock = threading.RLock()
        self._dummy_hash: str | None = None

    # -- loading / saving ------------------------------------------------- #
    def _stat_stamp(self) -> tuple[int, int] | None:
        try:
            stat = self.path.stat()
        except FileNotFoundError:
            return None
        return (stat.st_mtime_ns, stat.st_size)

    def load(self) -> None:
        """Read and validate the store. A missing file yields an empty store."""

        with self._lock:
            self._load_locked()

    def reload_if_changed(self) -> bool:
        """Reload when the file changed; return ``True`` if a reload happened."""

        with self._lock:
            if self._loaded and self._stat_stamp() == self._stamp:
                return False
            self._load_locked()
            return True

    def _load_locked(self) -> None:
        stamp = self._stat_stamp()
        self._loaded = True
        self._stamp = stamp
        if stamp is None:
            self.missing = True
            self._users = {}
            return
        self.missing = False
        if self.require_secure_permissions:
            problems = audit_path_permissions(self.path, PRIVILEGED_SIDS | set(self._extra_full_sids))
            if problems:
                raise CredentialStoreError(
                    "the credential store is not protected: " + "; ".join(problems),
                    details={"problems": problems},
                )
        try:
            raw = self.path.read_bytes()
        except OSError as exc:
            raise CredentialStoreError(f"cannot read the credential store: {exc.strerror or exc}") from exc
        self._users = self._parse(raw)

    @staticmethod
    def _parse(raw: bytes) -> dict[str, CredentialRecord]:
        import json

        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CredentialStoreError("the credential store is not valid UTF-8 JSON") from exc
        if not isinstance(data, dict):
            raise CredentialStoreError("the credential store must be a JSON object")
        unknown = sorted(set(data) - _STORE_KEYS)
        if unknown:
            raise CredentialStoreError(f"unknown key(s) in the credential store: {', '.join(unknown)}")
        if data.get("version") != STORE_VERSION:
            raise CredentialStoreError(f"unsupported credential store version: {data.get('version')!r}")
        users = data.get("users")
        if not isinstance(users, dict):
            raise CredentialStoreError("'users' must be an object")
        records: dict[str, CredentialRecord] = {}
        for name, entry in users.items():
            if not isinstance(entry, dict):
                raise CredentialStoreError(f"user {name!r}: expected an object")
            extra = sorted(set(entry) - _RECORD_KEYS)
            if extra:
                raise CredentialStoreError(f"user {name!r}: unknown key(s): {', '.join(extra)}")
            try:
                username = validate_username(name)
                role = Role.parse(entry["role"])
                created = str(entry["created_at"])
                updated = str(entry["updated_at"])
            except (KeyError, ValueError, CredentialStoreError) as exc:
                raise CredentialStoreError(f"user {name!r}: {exc}") from exc
            disabled = entry.get("disabled", False)
            if not isinstance(disabled, bool):
                raise CredentialStoreError(f"user {name!r}: 'disabled' must be true or false")
            parse_hash(entry.get("hash", ""))  # rejects anything that is not Argon2id
            records[username] = CredentialRecord(
                username=username,
                role=role,
                hash=entry["hash"],
                created_at=created,
                updated_at=updated,
                disabled=disabled,
            )
        return records

    def save(self) -> None:
        """Persist the store atomically with restrictive permissions."""

        import json

        with self._lock:
            payload = {
                "version": STORE_VERSION,
                "users": {name: record.to_dict() for name, record in sorted(self._users.items())},
            }
            data = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
            write_bytes_atomic(self.path, data)
            harden_path(self.path, extra_full_sids=self._extra_full_sids)
            self._stamp = self._stat_stamp()
            self._loaded = True
            self.missing = False

    # -- queries ---------------------------------------------------------- #
    def _ensure_loaded(self) -> None:
        if not self._loaded:
            self.load()

    def get(self, username: str) -> CredentialRecord | None:
        with self._lock:
            self._ensure_loaded()
            return self._users.get(validate_username(username))

    def list_users(self) -> list[CredentialRecord]:
        with self._lock:
            self._ensure_loaded()
            return [self._users[name] for name in sorted(self._users)]

    def verify(self, username: str, password: bytes) -> bool:
        """Verify a password (used by the command-line tool and by tests).

        The service itself never calls this: it uses the challenge-response
        flow in :mod:`authentication.auth_manager`.
        """

        with self._lock:
            self._ensure_loaded()
            record = self._users.get(validate_username(username))
            if record is None or record.disabled:
                self._dummy_verify(password)
                return False
            return verify_password(record.hash, password)

    def _dummy_verify(self, password: bytes) -> None:
        if self._dummy_hash is None:
            self._dummy_hash = hash_password(secrets.token_bytes(32), self.params)
        verify_password(self._dummy_hash, password)

    # -- mutations -------------------------------------------------------- #
    def add_user(self, username: str, password: bytes | str, role: Role) -> CredentialRecord:
        with self._lock:
            self._ensure_loaded()
            name = validate_username(username)
            if name in self._users:
                raise CredentialStoreError(f"user {name!r} already exists")
            raw = validate_password(password)
            now = _now()
            record = CredentialRecord(
                username=name,
                role=role,
                hash=hash_password(raw, self.params),
                created_at=now,
                updated_at=now,
            )
            self._users[name] = record
            self.save()
            return record

    def set_password(self, username: str, password: bytes | str) -> CredentialRecord:
        with self._lock:
            self._ensure_loaded()
            name = validate_username(username)
            record = self._users.get(name)
            if record is None:
                raise CredentialStoreError(f"user {name!r} does not exist")
            raw = validate_password(password)
            updated = CredentialRecord(
                username=name,
                role=record.role,
                hash=hash_password(raw, self.params),
                created_at=record.created_at,
                updated_at=_now(),
                disabled=record.disabled,
            )
            self._users[name] = updated
            self.save()
            return updated

    def set_role(self, username: str, role: Role) -> CredentialRecord:
        with self._lock:
            self._ensure_loaded()
            name = validate_username(username)
            record = self._users.get(name)
            if record is None:
                raise CredentialStoreError(f"user {name!r} does not exist")
            updated = CredentialRecord(
                username=name,
                role=role,
                hash=record.hash,
                created_at=record.created_at,
                updated_at=_now(),
                disabled=record.disabled,
            )
            self._users[name] = updated
            self.save()
            return updated

    def set_disabled(self, username: str, disabled: bool) -> CredentialRecord:
        with self._lock:
            self._ensure_loaded()
            name = validate_username(username)
            record = self._users.get(name)
            if record is None:
                raise CredentialStoreError(f"user {name!r} does not exist")
            updated = CredentialRecord(
                username=name,
                role=record.role,
                hash=record.hash,
                created_at=record.created_at,
                updated_at=_now(),
                disabled=bool(disabled),
            )
            self._users[name] = updated
            self.save()
            return updated

    def remove_user(self, username: str) -> None:
        with self._lock:
            self._ensure_loaded()
            name = validate_username(username)
            if name not in self._users:
                raise CredentialStoreError(f"user {name!r} does not exist")
            del self._users[name]
            self.save()

    def clear(self) -> None:
        """Remove every user (break-glass reset)."""

        with self._lock:
            self._ensure_loaded()
            self._users = {}
            self.save()
