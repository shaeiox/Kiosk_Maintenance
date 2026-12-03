"""Unit tests for SessionManager, strict AppConfig parsing and ServiceHost lifecycle."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from audit.audit_logger import MemoryAuditLogger
from core.codes import ErrorCode
from core.config import AppConfig, SessionConfig, load_config, parse_config_text, save_config
from core.exceptions import ConfigError, SessionError
from core.models import Role
from service.host import ServiceHost
from service.session_manager import SessionManager
from tools.dev_service import DevIpcServer


def test_session_idle_lifetime_elevation_and_busy_shield() -> None:
    now = [100.0]
    audit = MemoryAuditLogger()
    cfg = SessionConfig(
        idle_timeout_seconds=60,
        max_lifetime_seconds=300,
        elevation_window_seconds=45,
        max_sessions=1,
    )
    mgr = SessionManager(cfg, audit, clock=lambda: now[0])
    session, token = mgr.create("admin", Role.ADMIN, "conn-1")

    # Raw token is never stored in the session object
    assert token.encode("utf-8") != session.token_hash
    assert not mgr.is_elevated(session)

    # Elevation opens the privileged window and expires cleanly
    mgr.elevate(session)
    assert mgr.is_elevated(session)
    now[0] += 46.0
    assert not mgr.is_elevated(session)

    # Busy sessions are shielded from the idle timeout while a long command runs
    mgr.begin_activity(session)
    now[0] += 70.0
    assert mgr.reap_expired() == 0
    mgr.end_activity(session)

    # Idle timeout expires once activity finishes and idle window elapses
    now[0] += 61.0
    with pytest.raises(SessionError) as exc_info:
        mgr.resolve(token, "conn-1")
    assert exc_info.value.code is ErrorCode.SESSION_IDLE_TIMEOUT

    # Max lifetime cap enforced even when kept active
    s2, t2 = mgr.create("admin", Role.ADMIN, "conn-2")
    for _ in range(6):
        now[0] += 50.0
        if now[0] < s2.expires_at:
            mgr.resolve(t2, "conn-2")
    with pytest.raises(SessionError) as exc_info2:
        mgr.resolve(t2, "conn-2")
    assert exc_info2.value.code is ErrorCode.SESSION_EXPIRED


def test_config_strict_parsing_roundtrip_and_example_template(tmp_path: Path) -> None:
    example = Path("packaging/config.example.json")
    loaded_example = load_config(example)
    assert loaded_example.launcher.hotkey == "Ctrl+Alt+M"
    assert loaded_example.service.allowed_accounts == (r".\KioskUser",)

    # Unknown sections or keys are rejected (fail closed against typos)
    with pytest.raises(ConfigError):
        parse_config_text('{"unknown_section": {}}')
    with pytest.raises(ConfigError):
        parse_config_text('{"auth": {"plaintext_password": "secret"}}')
    with pytest.raises(ConfigError):
        parse_config_text('{"session": {"idle_timeout_seconds": 5}}')

    # Save + load round-trip
    out = tmp_path / "config.json"
    save_config(loaded_example, out)
    assert load_config(out) == loaded_example


def test_service_host_prepare_start_stop_and_insecure_config_rejection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data_dir = tmp_path / "data"
    cfg_path = data_dir / "config.json"
    monkeypatch.setenv("KIOSK_MAINTENANCE_HOME", str(data_dir))
    monkeypatch.setenv("KIOSK_MAINTENANCE_CONFIG", str(cfg_path))

    host = ServiceHost(AppConfig(), audit=MemoryAuditLogger(), data_dir=data_dir)
    server = DevIpcServer(host, ("127.0.0.1", 0))
    host.start(ipc_server=server)
    assert (data_dir.stat().st_mode & 0o077) == 0
    assert ((data_dir / "logs").stat().st_mode & 0o077) == 0
    host.stop()

    # World-writable config.json must prevent ServiceHost.prepare() from starting
    save_config(AppConfig(), cfg_path)
    os.chmod(cfg_path, 0o666)  # noqa: S103 - intentional insecure mode under test
    bad_host = ServiceHost(AppConfig(), audit=MemoryAuditLogger(), data_dir=data_dir)
    with pytest.raises(ConfigError):
        bad_host.prepare()


def test_busy_session_lifetime_still_cancels_its_shell() -> None:
    now = [0.0]
    manager = SessionManager(
        SessionConfig(idle_timeout_seconds=30, max_lifetime_seconds=60),
        MemoryAuditLogger(),
        clock=lambda: now[0],
    )
    session, _token = manager.create("admin", Role.ADMIN, "console-connection")
    manager.begin_activity(session)
    now[0] = 31.0
    assert manager.reap_expired() == 0
    assert not session.cancelled.is_set()
    now[0] = 61.0
    assert manager.reap_expired() == 1
    assert session.cancelled.is_set()
    assert manager.active_count() == 0
