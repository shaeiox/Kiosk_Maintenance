"""Regression tests for Windows pywin32 API contracts using realistic object doubles."""

from __future__ import annotations

import re
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from core import win32_utils
from core.config import AppConfig
from service.operations import disks, event_logs, services
from service.operations.base import OperationContext

# Real Windows SDDL DACL grammar: ace_flags (slot 2) is separate from rights (slot 3).
_VALID_DACL_SDDL_RE = re.compile(r"^D:P(\(A;(?:OICI)?;(?:FA|GA|GRGW|GRGX);;;S-1-[0-9-]+\))+$")
_ACE_RE = re.compile(r"\(A;(OICI)?;(FA|GA|GRGW|GRGX);;;(S-1-[0-9-]+)\)")

_RIGHTS_MAP = {
    "FA": win32_utils.FILE_ALL_ACCESS,
    "GA": win32_utils.GENERIC_ALL,
    "GRGW": win32_utils.GENERIC_READ | win32_utils.GENERIC_WRITE,
    "GRGX": win32_utils.GENERIC_READ | 0x20000000,
}


def _to_signed_32(value: int) -> int:
    """Mimic pywin32 Py_BuildValue('(ll)lN', ...) signed 32-bit C long on Win64."""

    value &= 0xFFFFFFFF
    return value - 0x100000000 if value & 0x80000000 else value


class FakePyACL:
    """Matches pywin32 PyACL.GetAce(i) -> ((ace_type, ace_flags), signed_mask, sid)."""

    def __init__(self, aces: list[tuple[tuple[int, int], int, str]]) -> None:
        self._aces = aces

    def GetAceCount(self) -> int:
        return len(self._aces)

    def GetAce(self, index: int) -> tuple[tuple[int, int], int, str]:
        return self._aces[index]


class FakeSecurityDescriptor:
    """Matches pywin32 PySECURITY_DESCRIPTOR: methods live on the descriptor object."""

    def __init__(self, dacl: FakePyACL | None, owner: str | None = "S-1-5-18") -> None:
        self._dacl = dacl
        self._owner = owner

    def GetSecurityDescriptorDacl(self) -> FakePyACL | None:
        return self._dacl

    def GetSecurityDescriptorOwner(self) -> str | None:
        return self._owner


def _check_c_long(value: int, param_name: str) -> None:
    """Match PyArg_ParseTuple('l') on 64-bit Windows (LLP64 signed 32-bit long)."""

    if not isinstance(value, int) or not (-0x80000000 <= value <= 0x7FFFFFFF):
        raise OverflowError(f"{param_name}: Python int too large to convert to C long")


def _fake_win32security(current_sd: dict[str, FakeSecurityDescriptor]) -> Any:
    recorded: dict[str, Any] = {}

    def get_named_security_info(path: str, obj_type: int, info: int) -> FakeSecurityDescriptor:
        _check_c_long(obj_type, "ObjectType")
        _check_c_long(info, "SecurityInfo")
        return current_sd["sd"]

    def convert_sddl(sddl: str, revision: int) -> FakeSecurityDescriptor:
        _check_c_long(revision, "StringSDRevision")
        assert revision == win32_utils.SDDL_REVISION_1
        if not _VALID_DACL_SDDL_RE.match(sddl):
            raise ValueError(f"WinError 1336 invalid SDDL ACL syntax: {sddl!r}")
        recorded["sddl"] = sddl
        aces: list[tuple[tuple[int, int], int, str]] = []
        for flags_str, rights_str, sid in _ACE_RE.findall(sddl):
            ace_flags = 0x3 if flags_str == "OICI" else 0
            mask = _to_signed_32(_RIGHTS_MAP[rights_str])
            aces.append(((0, ace_flags), mask, sid))
        return FakeSecurityDescriptor(FakePyACL(aces))

    def set_named_security_info(
        path: str, obj_type: int, info: int, owner: Any, group: Any, dacl: FakePyACL, sacl: Any
    ) -> None:
        _check_c_long(obj_type, "ObjectType")
        _check_c_long(info, "SecurityInfo")
        current_sd["sd"] = FakeSecurityDescriptor(dacl)

    return SimpleNamespace(
        GetNamedSecurityInfo=get_named_security_info,
        SetNamedSecurityInfo=set_named_security_info,
        ConvertStringSecurityDescriptorToSecurityDescriptor=convert_sddl,
        ConvertSidToStringSid=lambda sid: str(sid),
        ConvertStringSidToSid=lambda sid: str(sid),
        LookupAccountSid=lambda _sys, sid: ("User", "DOM", 1),
        SECURITY_ATTRIBUTES=lambda: SimpleNamespace(SECURITY_DESCRIPTOR=None, bInheritHandle=0),
        recorded=recorded,
    )


def test_win32_sddl_directory_inheritance_getace_3tuple_and_signed_masks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data_dir = tmp_path / "dev_data"
    target = tmp_path / "credentials.json"
    target.write_text("{}", encoding="utf-8")

    state = {"sd": FakeSecurityDescriptor(FakePyACL([]))}
    fake_sec = _fake_win32security(state)
    monkeypatch.setattr(win32_utils, "is_windows", lambda: True)
    monkeypatch.setattr(win32_utils, "_pywin32", lambda: (None, None, None, None, fake_sec))

    dev_sid = "S-1-5-21-99-1001"
    # Directory hardening uses (A;OICI;FA;;;SID) — regression test for WinError 1336
    dir_problems = win32_utils.secure_data_directory(data_dir, extra_full_sids=(dev_sid,))
    assert dir_problems == []
    assert "(A;OICI;FA;;;S-1-5-18)" in fake_sec.recorded["sddl"]
    assert "(A;OICI;FA;;;S-1-5-21-99-1001)" in fake_sec.recorded["sddl"]

    # File hardening uses (A;;FA;;;SID) and readable SIDs with signed 32-bit GENERIC_READ (0x80000000)
    kiosk_sid = "S-1-5-21-99-2002"
    win32_utils.harden_path(target, readable_sids=[kiosk_sid], extra_full_sids=(dev_sid,))
    assert "(A;;FA;;;S-1-5-18)" in fake_sec.recorded["sddl"]
    assert "(A;;GRGX;;;S-1-5-21-99-2002)" in fake_sec.recorded["sddl"]

    # Untrusted reader with GENERIC_READ (negative signed 32-bit long) is caught when check_read=True
    read_problems = win32_utils.audit_path_permissions(
        target, win32_utils.PRIVILEGED_SIDS | {dev_sid}, check_read=True
    )
    assert len(read_problems) == 1
    assert "read access" in read_problems[0]

    # Named pipe SDDL uses (A;;GA;;;...) and (A;;GRGW;;;...)
    pipe_str = win32_utils.pipe_sddl([kiosk_sid])
    sa = win32_utils.security_attributes_from_sddl(pipe_str)
    assert sa.bInheritHandle == 0  # type: ignore[attr-defined]


def test_win32_volume_service_and_eventlog_tuple_and_object_contracts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_win32api = SimpleNamespace(GetVolumeInformation=lambda _m: ("OSDisk", 12345, 255, 0x1, "NTFS"))
    fake_pywintypes = SimpleNamespace(error=OSError)
    monkeypatch.setattr(disks, "os", SimpleNamespace(name="nt"))
    monkeypatch.setitem(__import__("sys").modules, "win32api", fake_win32api)
    monkeypatch.setitem(__import__("sys").modules, "pywintypes", fake_pywintypes)
    assert disks._volume_label("C:\\") == ("OSDisk", "NTFS")

    fake_svc = SimpleNamespace(QueryServiceStatusEx=lambda _h: {"CurrentState": 4})
    assert services._query_state(fake_svc, object()) == 4

    rec = SimpleNamespace(
        TimeGenerated=1_900_000_000.0,
        EventType=1,
        SourceName="Service Control Manager",
        EventID=0x80001B58,
        StringInserts=("SampleService", "terminated unexpectedly"),
    )
    handles = {"calls": 0}

    def read_evt(_h: Any, _flags: int, _off: int) -> list[Any]:
        handles["calls"] += 1
        return [rec] if handles["calls"] == 1 else []

    fake_evtlog = SimpleNamespace(
        EVENTLOG_BACKWARDS_READ=8,
        EVENTLOG_SEQUENTIAL_READ=1,
        OpenEventLog=lambda _s, _l: object(),
        ReadEventLog=read_evt,
        CloseEventLog=lambda _h: None,
    )
    monkeypatch.setitem(__import__("sys").modules, "win32evtlog", fake_evtlog)
    monkeypatch.setattr(event_logs.time, "time", lambda: 1_900_000_100.0)
    res = event_logs.query(
        {"log": "System", "level": "all", "max_events": 10, "hours": 24},
        OperationContext(config=AppConfig(), is_windows=True),
    )
    assert len(res.data) == 1
    assert res.data[0]["Source"] == "Service Control Manager"
    assert res.data[0]["Event ID"] == 0x1B58


def test_simulated_windows_dev_service_create_admin_and_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Exercise the exact Windows path of `python -m tools.dev_service --create-admin admin`."""

    from core.config import AuthConfig
    from service.host import ServiceHost
    from tools import dev_service

    state = {"sd": FakeSecurityDescriptor(FakePyACL([]))}
    fake_sec = _fake_win32security(state)
    monkeypatch.setattr(win32_utils, "is_windows", lambda: True)
    monkeypatch.setattr(win32_utils, "_pywin32", lambda: (None, None, None, None, fake_sec))
    monkeypatch.setattr(dev_service, "is_windows", lambda: True)
    monkeypatch.setattr(dev_service, "current_process_sid", lambda: "S-1-5-21-99-1001")

    data_dir = tmp_path / "AppData" / "Local" / "KioskMaintenance" / "dev"
    dev_sid = dev_service.current_process_sid()
    extra_sids = (dev_sid,)
    assert win32_utils.secure_data_directory(data_dir, extra_full_sids=extra_sids) == []

    cfg = AppConfig(auth=AuthConfig(argon2_memory_cost=8192, argon2_time_cost=1, argon2_parallelism=1))
    host = ServiceHost(cfg, data_dir=data_dir, extra_full_sids=extra_sids)
    dev_service.create_admin(host, "admin", "correct horse battery staple")
    # Running create_admin a second time updates cleanly without error
    dev_service.create_admin(host, "admin", "correct horse battery staple")

    server = dev_service.DevIpcServer(host, ("127.0.0.1", 0))
    host.start(ipc_server=server)
    server.stop()
    host.stop()
