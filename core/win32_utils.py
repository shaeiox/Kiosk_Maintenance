"""Windows security and process helpers.

Everything in this module imports ``pywin32`` lazily. On other platforms the
process-identity helpers raise :class:`UnsupportedPlatformError` while the
permission checks fall back to POSIX mode bits, which keeps the development and
test workflow usable on Linux without pretending that POSIX permissions are
equivalent to a Windows DACL.
"""

from __future__ import annotations

import contextlib
import os
import stat
import sys
from dataclasses import dataclass
from pathlib import Path

from core.exceptions import MaintenanceError, UnsupportedPlatformError
from core.models import PeerInfo

# -- Win32 constants (kept local so the module imports without pywin32) ----- #
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
TOKEN_QUERY = 0x0008
SE_FILE_OBJECT = 1
SDDL_REVISION_1 = 1
DACL_SECURITY_INFORMATION = 0x00000004
OWNER_SECURITY_INFORMATION = 0x00000001
PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000

ACCESS_ALLOWED_ACE_TYPE = 0x0

FILE_READ_DATA = 0x0001
FILE_WRITE_DATA = 0x0002
FILE_APPEND_DATA = 0x0004
FILE_READ_EA = 0x0008
FILE_WRITE_EA = 0x0010
FILE_READ_ATTRIBUTES = 0x0080
FILE_WRITE_ATTRIBUTES = 0x0100
FILE_DELETE_CHILD = 0x0040
DELETE = 0x00010000
READ_CONTROL = 0x00020000
WRITE_DAC = 0x00040000
WRITE_OWNER = 0x00080000
FILE_ALL_ACCESS = 0x001F01FF
GENERIC_ALL = 0x10000000
GENERIC_WRITE = 0x40000000
GENERIC_READ = 0x80000000

READ_MASK = GENERIC_READ | FILE_READ_DATA | FILE_READ_EA | FILE_READ_ATTRIBUTES | READ_CONTROL
WRITE_MASK = (
    GENERIC_WRITE
    | GENERIC_ALL
    | FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_WRITE_EA
    | FILE_WRITE_ATTRIBUTES
    | FILE_DELETE_CHILD
    | DELETE
    | WRITE_DAC
    | WRITE_OWNER
)

_WELL_KNOWN_SIDS = {
    "SYSTEM": ("S-1-5-18", "WinSystemSid", 22),
    "LOCAL_SERVICE": ("S-1-5-19", "WinLocalServiceSid", 23),
    "NETWORK_SERVICE": ("S-1-5-20", "WinNetworkServiceSid", 24),
    "ADMINISTRATORS": ("S-1-5-32-544", "WinBuiltinAdministratorsSid", 26),
    "USERS": ("S-1-5-32-545", "WinBuiltinUsersSid", 27),
    "EVERYONE": ("S-1-1-0", "WinWorldSid", 1),
    "AUTHENTICATED_USERS": ("S-1-5-11", "WinAuthenticatedUserSid", 17),
}

#: SIDs that are always allowed to read and write the protected data files.
PRIVILEGED_SIDS = frozenset({"S-1-5-18", "S-1-5-32-544"})


def _as_c_long(value: int) -> int:
    """Convert an unsigned 32-bit Win32 mask into a signed 32-bit C ``long``.

    ``win32security.SetNamedSecurityInfo`` and ``GetNamedSecurityInfo`` parse
    ``SecurityInfo`` with ``PyArg_ParseTuple("l")``, which on 64-bit Windows
    (LLP64) rejects unsigned values >= ``0x80000000`` such as
    ``PROTECTED_DACL_SECURITY_INFORMATION``.
    """

    masked = int(value) & 0xFFFFFFFF
    return masked - 0x100000000 if masked & 0x80000000 else masked


def is_windows() -> bool:
    return sys.platform == "win32"


def _require_windows(feature: str) -> None:
    if not is_windows():
        raise UnsupportedPlatformError(f"{feature} requires Windows")


def _pywin32() -> tuple:
    try:
        import pywintypes
        import win32api
        import win32event
        import win32file
        import win32security
    except ImportError as exc:  # pragma: no cover - Windows only
        raise UnsupportedPlatformError("this operation requires pywin32 on Windows") from exc
    return pywintypes, win32api, win32event, win32file, win32security


# --------------------------------------------------------------------------- #
# SIDs and security descriptors
# --------------------------------------------------------------------------- #
def well_known_sid(name: str) -> str:
    """Return the string SID of a well-known account such as ``SYSTEM``."""

    try:
        return _WELL_KNOWN_SIDS[name.upper()][0]
    except KeyError:
        raise ValueError(f"unknown well-known SID: {name!r}") from None


def lookup_account_sid(account: str) -> str:
    """Resolve ``DOMAIN\\user`` or ``user`` to a string SID."""

    _require_windows("account lookup")
    _, _, _, _, win32security = _pywin32()
    sid, _domain, _type = win32security.LookupAccountName(None, account)
    return win32security.ConvertSidToStringSid(sid)


def lookup_sid_account(sid_string: str) -> str:
    """Resolve a string SID to ``DOMAIN\\account`` (empty when unresolvable)."""

    if not is_windows():
        return ""
    _, _, _, _, win32security = _pywin32()
    try:
        sid = win32security.ConvertStringSidToSid(sid_string)
        name, domain, _type = win32security.LookupAccountSid(None, sid)
    except Exception:  # noqa: BLE001 - an unresolvable SID is not an error here
        return ""
    return f"{domain}\\{name}" if domain else name


def build_dacl_sddl(entries: list[tuple[str, str] | tuple[str, str, str]]) -> str:
    """Build a protected DACL from ``(rights, sid)`` or ``(ace_flags, rights, sid)`` tuples.

    In SDDL each ACE is ``(ace_type;ace_flags;rights;obj_guid;inherit_guid;sid)``:
    inheritance flags such as ``OICI`` belong in ``ace_flags`` (slot 2), whereas
    access masks such as ``FA``, ``GA`` or ``GRGW`` belong in ``rights`` (slot 3).
    """

    if not entries:
        raise ValueError("a DACL needs at least one entry")
    parts: list[str] = []
    for item in entries:
        if len(item) == 2:
            ace_flags, rights, sid = "", item[0], item[1]
        else:
            ace_flags, rights, sid = item[0], item[1], item[2]
        parts.append(f"(A;{ace_flags};{rights};;;{sid})")
    return "D:P" + "".join(parts)


def pipe_sddl(allowed_sids: list[str]) -> str:
    """DACL for the IPC pipe: SYSTEM and Administrators plus the kiosk account."""

    entries = [("GA", well_known_sid("SYSTEM")), ("GA", well_known_sid("ADMINISTRATORS"))]
    for sid in allowed_sids:
        if sid in PRIVILEGED_SIDS:
            continue
        entries.append(("GRGW", sid))
    return build_dacl_sddl(entries)


def security_attributes_from_sddl(sddl: str) -> object:
    """Create a non-inheritable :class:`SECURITY_ATTRIBUTES` from an SDDL string."""

    _require_windows("security attributes")
    _, _, _, _, win32security = _pywin32()
    descriptor = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(sddl, SDDL_REVISION_1)
    attributes = win32security.SECURITY_ATTRIBUTES()
    attributes.SECURITY_DESCRIPTOR = descriptor
    attributes.bInheritHandle = 0
    return attributes


# --------------------------------------------------------------------------- #
# Path permissions
# --------------------------------------------------------------------------- #
def audit_path_permissions(
    path: str | Path,
    trusted_sids: frozenset[str] | set[str],
    *,
    check_read: bool = True,
    required_sids: frozenset[str] | set[str] = PRIVILEGED_SIDS,
) -> list[str]:
    """Return a list of problems with the permissions of ``path``.

    A problem is reported when

    * the DACL is absent or NULL (everyone has full control), or
    * an account outside ``trusted_sids`` is granted read (``check_read``) or
      write access, or
    * one of ``required_sids`` does not hold full control.

    An empty list means the path is acceptably protected.
    """

    target = Path(path)
    if not is_windows():
        return _audit_posix_permissions(target)
    _, _, _, _, win32security = _pywin32()
    problems: list[str] = []
    try:
        descriptor = win32security.GetNamedSecurityInfo(
            str(target),
            SE_FILE_OBJECT,
            _as_c_long(DACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION),
        )
    except Exception as exc:  # noqa: BLE001 - any failure means "cannot verify"
        return [f"cannot read the security descriptor ({exc})"]
    if descriptor is None:
        return ["the security descriptor is missing"]
    dacl = descriptor.GetSecurityDescriptorDacl()
    if dacl is None:
        return ["the DACL is missing or NULL (unrestricted access)"]
    try:
        owner = descriptor.GetSecurityDescriptorOwner()
        owner_sid = win32security.ConvertSidToStringSid(owner) if owner is not None else ""
    except Exception:  # noqa: BLE001 - an unreadable owner is treated as unknown
        owner_sid = ""
    trusted = set(trusted_sids)
    if owner_sid in PRIVILEGED_SIDS:
        trusted.add(owner_sid)
    full_control_holders: set[str] = set()
    for index in range(dacl.GetAceCount()):
        ace = dacl.GetAce(index)
        (ace_type, _ace_flags), raw_mask, sid = ace[0], ace[1], ace[-1]
        if ace_type != ACCESS_ALLOWED_ACE_TYPE:
            continue
        mask = int(raw_mask) & 0xFFFFFFFF
        sid_string = win32security.ConvertSidToStringSid(sid)
        if (mask & GENERIC_ALL) == GENERIC_ALL or (mask & FILE_ALL_ACCESS) == FILE_ALL_ACCESS:
            full_control_holders.add(sid_string)
        if sid_string in trusted:
            continue
        account = lookup_sid_account(sid_string) or sid_string
        if mask & WRITE_MASK:
            problems.append(f"{account} has write access (mask 0x{mask:08X})")
        elif check_read and mask & READ_MASK:
            problems.append(f"{account} has read access (mask 0x{mask:08X})")
    for required in sorted(set(required_sids) - full_control_holders):
        if required not in PRIVILEGED_SIDS:
            continue
        problems.append(f"{lookup_sid_account(required) or required} does not have full control")
    return problems


def _audit_posix_permissions(target: Path) -> list[str]:
    problems: list[str] = []
    try:
        mode = target.stat().st_mode
    except OSError as exc:
        return [f"cannot stat the path ({exc})"]
    if mode & 0o077:
        problems.append(f"mode {stat.S_IMODE(mode):04o} grants access to group or others")
    if target.is_dir():
        parent_stat = target.parent.stat()
        parent_mode = parent_stat.st_mode
        root_sticky = bool(parent_mode & stat.S_ISVTX) and parent_stat.st_uid == 0
        if (parent_mode & 0o022) and not root_sticky:
            problems.append(f"parent directory mode {stat.S_IMODE(parent_mode):04o} is group/world writable")
    return problems


def harden_path(
    path: str | Path,
    *,
    directory: bool = False,
    readable_sids: list[str] | None = None,
    extra_full_sids: list[str] | tuple[str, ...] | None = None,
    inheritable: bool = False,
) -> None:
    """Restrict ``path`` to SYSTEM/Administrators (plus optional extra SIDs).

    The DACL is *protected*: it does not inherit anything from the parent
    directory, which prevents a kiosk user from pre-creating a permissive
    parent directory and inheriting access to the files created inside it.
    """

    target = Path(path)
    readable_sids = readable_sids or []
    extra_full = [sid for sid in (extra_full_sids or ()) if sid and sid not in PRIVILEGED_SIDS]
    if not is_windows():
        os.chmod(target, 0o700 if directory else 0o600)
        return
    _, _, _, _, win32security = _pywin32()
    inherit = "OICI" if (directory and inheritable) else ""
    entries: list[tuple[str, str] | tuple[str, str, str]] = [
        (inherit, "FA", well_known_sid("SYSTEM")),
        (inherit, "FA", well_known_sid("ADMINISTRATORS")),
    ]
    for sid in extra_full:
        entries.append((inherit, "FA", sid))
    for sid in readable_sids:
        if sid not in PRIVILEGED_SIDS and sid not in extra_full:
            entries.append((inherit, "GRGX", sid))
    descriptor = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
        build_dacl_sddl(entries), SDDL_REVISION_1
    )
    dacl = descriptor.GetSecurityDescriptorDacl()
    win32security.SetNamedSecurityInfo(
        str(target),
        SE_FILE_OBJECT,
        _as_c_long(DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION),
        None,
        None,
        dacl,
        None,
    )


def secure_data_directory(
    path: str | Path,
    readable_sids: list[str] | None = None,
    *,
    extra_full_sids: list[str] | tuple[str, ...] | None = None,
) -> list[str]:
    """Create (if needed) and lock down the machine-wide data directory.

    Returns the list of permission problems that remain; an empty list means the
    directory is ready for use.
    """

    target = Path(path)
    if not target.exists():
        target.mkdir(parents=True, exist_ok=True)
    harden_path(
        target,
        directory=True,
        readable_sids=readable_sids,
        extra_full_sids=extra_full_sids,
        inheritable=True,
    )
    trusted = set(PRIVILEGED_SIDS) | set(readable_sids or []) | set(extra_full_sids or ())
    return audit_path_permissions(target, trusted, check_read=False)


# --------------------------------------------------------------------------- #
# Process identity
# --------------------------------------------------------------------------- #
def process_sid(pid: int) -> str:
    """Return the string SID of the user a process runs as."""

    _require_windows("process identity lookup")
    _, win32api, _, _, win32security = _pywin32()
    process = win32api.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    try:
        token = win32security.OpenProcessToken(process, TOKEN_QUERY)
        try:
            sid, _attributes = win32security.GetTokenInformation(token, win32security.TokenUser)
            return win32security.ConvertSidToStringSid(sid)
        finally:
            win32api.CloseHandle(token)
    finally:
        win32api.CloseHandle(process)


def current_process_sid() -> str:
    """Return the current process's user SID on Windows, or ``""`` elsewhere."""

    if not is_windows():
        return ""
    try:
        return process_sid(os.getpid())
    except Exception:  # noqa: BLE001
        return ""


def process_session_id(pid: int) -> int:
    """Return the Terminal Services session id of a process (``-1`` if unknown)."""

    if not is_windows():
        return -1
    try:
        import win32ts

        return int(win32ts.ProcessIdToSessionId(int(pid)))
    except Exception:  # noqa: BLE001 - unknown session id is reported as -1
        return -1


def current_session_id() -> int:
    return process_session_id(os.getpid())


def peer_info_from_pid(pid: int) -> PeerInfo:
    sid = process_sid(pid)
    return PeerInfo(
        pid=int(pid),
        sid=sid,
        account=lookup_sid_account(sid),
        session_id=process_session_id(pid),
    )


def is_local_system(sid: str) -> bool:
    return sid.upper() == well_known_sid("SYSTEM")


# --------------------------------------------------------------------------- #
# Single instance guard
# --------------------------------------------------------------------------- #
@dataclass
class MutexHandle:
    """Owns a named Win32 mutex; the name stays taken while it is alive."""

    handle: object
    name: str
    _released: bool = False

    def release(self) -> None:
        if self._released:
            return
        self._released = True
        _, win32api, win32event, _, _ = _pywin32()
        with contextlib.suppress(Exception):
            win32event.ReleaseMutex(self.handle)
        with contextlib.suppress(Exception):
            win32api.CloseHandle(self.handle)


def create_single_instance_mutex(name: str) -> MutexHandle | None:
    """Take a named mutex; return ``None`` when another process already holds it.

    The mutex must live in the ``Local\\`` namespace so that each interactive
    session gets its own instance.
    """

    _require_windows("single instance guard")
    _, win32api, win32event, _, _ = _pywin32()
    handle = win32event.CreateMutex(None, False, name)
    result = win32event.WaitForSingleObject(handle, 0)
    if result in (win32event.WAIT_OBJECT_0, win32event.WAIT_ABANDONED):
        return MutexHandle(handle=handle, name=name)
    win32api.CloseHandle(handle)
    return None


def verify_server_is_local_system(pipe_handle: object) -> None:
    """Raise unless the pipe server process runs as LocalSystem.

    A process running as the kiosk user could create the pipe first and
    impersonate the service (a "pipe squatting" attack). The client therefore
    checks the identity of the server process before sending anything.
    """

    _require_windows("pipe server verification")
    import win32pipe

    pid = win32pipe.GetNamedPipeServerProcessId(pipe_handle)
    try:
        sid = process_sid(pid)
    except MaintenanceError:
        raise
    except Exception as exc:
        raise MaintenanceError(f"cannot verify the identity of the pipe server (pid {pid})") from exc
    if not is_local_system(sid):
        raise MaintenanceError(f"the pipe server (pid {pid}) is not running as LocalSystem")
