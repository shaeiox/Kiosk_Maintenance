"""Regression tests for Windows pywin32 API contracts using realistic object doubles."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from core import win32_utils
from core.config import AppConfig
from service.operations import disks, event_logs, services
from service.operations.base import OperationContext


class FakePyACL:
    def __init__(self, aces: list[tuple[int, int, int, str]]) -> None:
        self._aces = aces

    def GetAceCount(self) -> int:
        return len(self._aces)

    def GetAce(self, index: int) -> tuple[int, int, int, str]:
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


def _fake_win32security(current_sd: dict[str, FakeSecurityDescriptor]) -> Any:
    recorded: dict[str, Any] = {}

    def get_named_security_info(path: str, obj_type: int, info: int) -> FakeSecurityDescriptor:
        return current_sd["sd"]

    def convert_sddl(sddl: str, revision: int) -> FakeSecurityDescriptor:
        assert revision == win32_utils.SDDL_REVISION_1
        recorded["sddl"] = sddl
        aces: list[tuple[int, int, int, str]] = []
        if "S-1-5-18" in sddl:
            aces.append((0, 0, win32_utils.FILE_ALL_ACCESS, "S-1-5-18"))
        if "S-1-5-32-544" in sddl:
            aces.append((0, 0, win32_utils.FILE_ALL_ACCESS, "S-1-5-32-544"))
        if "S-1-5-21-99-1001" in sddl:
            aces.append((0, 0, win32_utils.FILE_ALL_ACCESS, "S-1-5-21-99-1001"))
        return FakeSecurityDescriptor(FakePyACL(aces))

    def set_named_security_info(
        path: str, obj_type: int, info: int, owner: Any, group: Any, dacl: FakePyACL, sacl: Any
    ) -> None:
        current_sd["sd"] = FakeSecurityDescriptor(dacl)

    ns = SimpleNamespace(
        GetNamedSecurityInfo=get_named_security_info,
        SetNamedSecurityInfo=set_named_security_info,
        ConvertStringSecurityDescriptorToSecurityDescriptor=convert_sddl,
        ConvertSidToStringSid=lambda sid: str(sid),
        ConvertStringSidToSid=lambda sid: str(sid),
        LookupAccountSid=lambda _sys, sid: ("User", "DOM", 1),
        SECURITY_ATTRIBUTES=lambda: SimpleNamespace(SECURITY_DESCRIPTOR=None, bInheritHandle=0),
        recorded=recorded,
    )
    return ns


def test_win32_dacl_methods_sddl_revision_and_file_all_access(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "credentials.json"
    target.write_text("{}", encoding="utf-8")

    state = {"sd": FakeSecurityDescriptor(FakePyACL([]))}
    fake_sec = _fake_win32security(state)
    monkeypatch.setattr(win32_utils, "is_windows", lambda: True)
    monkeypatch.setattr(win32_utils, "_pywin32", lambda: (None, None, None, None, fake_sec))

    # Harden with dev user extra SID -> FA (FILE_ALL_ACCESS) satisfies full-control check
    dev_sid = "S-1-5-21-99-1001"
    win32_utils.harden_path(target, extra_full_sids=(dev_sid,))
    assert "S-1-5-21-99-1001" in fake_sec.recorded["sddl"]

    problems = win32_utils.audit_path_permissions(target, win32_utils.PRIVILEGED_SIDS | {dev_sid})
    assert problems == []

    # Without dev_sid in trusted set, audit_path_permissions flags the extra account
    untrusted_problems = win32_utils.audit_path_permissions(target, win32_utils.PRIVILEGED_SIDS)
    assert len(untrusted_problems) == 1

    # security_attributes_from_sddl passes SDDL_REVISION_1 (2 args)
    sa = win32_utils.security_attributes_from_sddl("D:P(A;;GA;;;S-1-5-18)")
    assert sa.bInheritHandle == 0  # type: ignore[attr-defined]


def test_win32_volume_service_and_eventlog_tuple_and_object_contracts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. GetVolumeInformation returns a 5-tuple (label, serial, max_comp, flags, fs)
    fake_win32api = SimpleNamespace(GetVolumeInformation=lambda _m: ("OSDisk", 12345, 255, 0x1, "NTFS"))
    fake_pywintypes = SimpleNamespace(error=OSError)
    monkeypatch.setattr(disks, "os", SimpleNamespace(name="nt"))
    monkeypatch.setitem(__import__("sys").modules, "win32api", fake_win32api)
    monkeypatch.setitem(__import__("sys").modules, "pywintypes", fake_pywintypes)
    assert disks._volume_label("C:\\") == ("OSDisk", "NTFS")

    # 2. _query_state reads CurrentState from QueryServiceStatusEx dict
    fake_svc = SimpleNamespace(QueryServiceStatusEx=lambda _h: {"CurrentState": 4})
    assert services._query_state(fake_svc, object()) == 4

    # 3. Event logs read attributes from PyEVENTLOGRECORD objects (not dicts)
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
