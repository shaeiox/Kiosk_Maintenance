"""End-to-end protocol tests: real client, real dispatcher, socket transport."""

from __future__ import annotations

import pytest

from client.ipc_client import IpcClient
from core.codes import ErrorCode
from core.exceptions import MaintenanceError
from core.protocol import Method, build_request, encode_frame
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER, OPERATOR_PASSWORD, OPERATOR_USER, Harness


def test_ping_requires_no_authentication(harness: Harness) -> None:
    result = harness.client.ping()
    assert result["service"] == "KioskMaintenance"
    assert result["version"]


def test_login_flow_and_session_status(harness: Harness) -> None:
    session = harness.client.login(ADMIN_USER, ADMIN_PASSWORD)
    assert session.username == ADMIN_USER
    assert session.role.value == "admin"
    assert session.idle_remaining_seconds > 0
    assert not session.elevated

    status = harness.client.status()
    assert status.session_id == session.session_id
    # session.status is passive: it must not extend the idle timer
    assert status.idle_remaining_seconds <= session.idle_remaining_seconds


def test_wrong_password_is_rejected_and_audited(harness: Harness) -> None:
    with pytest.raises(MaintenanceError) as info:
        harness.client.login(ADMIN_USER, "this is not the password")
    assert info.value.code is ErrorCode.AUTH_FAILED
    assert "invalid" in info.value.message.lower()

    failures = harness.host.audit.events("auth_failure")
    assert len(failures) == 1
    assert failures[0]["fields"]["username"] == ADMIN_USER
    # No secret material may appear anywhere in the audit record.
    text = repr(failures[0])
    assert "password" not in text.lower() or "[REDACTED]" in text
    assert "$argon2" not in text


def test_unknown_user_gets_the_same_generic_error(harness: Harness) -> None:
    with pytest.raises(MaintenanceError) as info:
        harness.client.login("nobody", ADMIN_PASSWORD)
    assert info.value.code is ErrorCode.AUTH_FAILED
    assert info.value.message == "invalid username or password"


def test_lockout_after_repeated_failures(harness: Harness) -> None:
    for _ in range(4):
        with pytest.raises(MaintenanceError) as info:
            harness.client.login(ADMIN_USER, "wrong password value")
        assert info.value.code is ErrorCode.AUTH_FAILED
    with pytest.raises(MaintenanceError) as info:
        harness.client.login(ADMIN_USER, "wrong password value")
    assert info.value.code is ErrorCode.AUTH_LOCKED_OUT
    assert info.value.details["retry_after_seconds"] > 0

    # Even the correct password is refused while the account is locked.
    with pytest.raises(MaintenanceError) as info:
        harness.client.login(ADMIN_USER, ADMIN_PASSWORD)
    assert info.value.code is ErrorCode.AUTH_LOCKED_OUT


def test_authenticated_methods_require_a_token(harness: Harness) -> None:
    with pytest.raises(MaintenanceError) as info:
        harness.client.catalog()
    assert info.value.code is ErrorCode.SESSION_INVALID


def test_read_only_action_without_elevation(admin_client: IpcClient) -> None:
    result = admin_client.execute("system.info")
    assert result["ok"] is True
    assert result["action_id"] == "system.info"
    assert "Computer name" in result["data"]


def test_catalog_lists_every_action(admin_client: IpcClient) -> None:
    catalog = admin_client.catalog()
    ids = {entry["id"] for entry in catalog}
    assert {"system.info", "network.ping", "services.list", "power.restart"} <= ids
    for entry in catalog:
        assert entry["privilege"] in ("read", "standard", "privileged")


def test_privileged_action_requires_elevation_then_confirmation(admin_client: IpcClient) -> None:
    with pytest.raises(MaintenanceError) as info:
        admin_client.execute("power.restart", confirm=True)
    assert info.value.code is ErrorCode.ELEVATION_REQUIRED

    session = admin_client.elevate(ADMIN_PASSWORD)
    assert session.elevated

    with pytest.raises(MaintenanceError) as info:
        admin_client.execute("power.restart")
    assert info.value.code is ErrorCode.CONFIRMATION_REQUIRED


def test_operator_cannot_run_privileged_actions(harness: Harness, operator_client: IpcClient) -> None:
    with pytest.raises(MaintenanceError) as info:
        operator_client.execute("power.restart", confirm=True)
    assert info.value.code is ErrorCode.NOT_AUTHORIZED
    denied = harness.host.audit.events("access_denied")
    assert denied and denied[-1]["fields"]["reason"] == "role_not_permitted"


def test_unknown_action_is_rejected(admin_client: IpcClient) -> None:
    with pytest.raises(MaintenanceError) as info:
        admin_client.execute("console.cmd.rm", {"target": "C:\\"})
    assert info.value.code is ErrorCode.ACTION_NOT_FOUND


def test_invalid_parameters_are_rejected(admin_client: IpcClient) -> None:
    with pytest.raises(MaintenanceError) as info:
        admin_client.execute("network.ping", {"host": "example.com & del C:\\"})
    assert info.value.code is ErrorCode.INVALID_PARAMS

    with pytest.raises(MaintenanceError) as info:
        admin_client.execute("network.ping", {"host": "example.com", "extra": "x"})
    assert info.value.code is ErrorCode.INVALID_PARAMS


def test_allow_listed_command_is_built_safely(admin_client: IpcClient, runner) -> None:
    result = admin_client.execute("network.ping", {"host": "10.0.0.1"})
    assert result["exit_code"] == 0
    assert result["stdout"] == "fake output\n"
    call = runner.calls[-1]
    assert call["argv"][-1] == "10.0.0.1"
    assert "10.0.0.1" not in call["argv"][0]
    assert all("&" not in token for token in call["argv"])


def test_powershell_parameters_travel_in_the_environment(admin_client: IpcClient, runner) -> None:
    admin_client.execute("network.test_connection", {"host": "example.com", "port": 8443})
    call = runner.calls[-1]
    assert call["env"]["MM_PARAM_HOST"] == "example.com"
    assert call["env"]["MM_PARAM_PORT"] == "8443"
    assert "-Command" in call["argv"]
    assert "$env:MM_PARAM_HOST" in call["argv"][-1]


def test_logout_invalidates_the_session(harness: Harness, admin_client: IpcClient) -> None:
    admin_client.logout()
    with pytest.raises(MaintenanceError) as info:
        admin_client.catalog()
    assert info.value.code is ErrorCode.SESSION_INVALID
    assert harness.host.sessions.active_count() == 0
    assert harness.host.audit.events("session_terminated")


def test_disconnect_revokes_the_session(harness: Harness) -> None:
    harness.client.login(ADMIN_USER, ADMIN_PASSWORD)
    assert harness.host.sessions.active_count() == 1
    harness.close()
    assert harness.host.sessions.active_count() == 0
    reasons = [record["fields"]["reason"] for record in harness.host.audit.events("session_terminated")]
    assert "ipc_disconnected" in reasons


def test_second_login_supersedes_the_first(harness: Harness) -> None:
    harness.client.login(ADMIN_USER, ADMIN_PASSWORD)
    first_session = harness.client.session
    harness.client.login(OPERATOR_USER, OPERATOR_PASSWORD)
    assert harness.host.sessions.active_count() == 1
    assert harness.client.session is not None
    assert harness.client.session.session_id != first_session.session_id


def _send_raw(client: IpcClient, payload: dict) -> dict:
    """Send a hand-crafted frame and return the decoded response."""

    transport = client._transport
    reader = client._reader
    assert transport is not None and reader is not None
    transport.send(encode_frame(payload))
    return reader.read_message()


def test_replayed_request_is_rejected(harness: Harness) -> None:
    """A captured authenticated frame cannot be replayed on the same connection."""

    client = harness.client
    client.login(ADMIN_USER, ADMIN_PASSWORD)
    token = client._token.decode("ascii")
    captured = build_request("deadbeefdeadbeef", client._seq + 1, Method.SESSION_STATUS, {}, token)

    first = _send_raw(client, captured)
    assert first["ok"] is True
    second = _send_raw(client, captured)  # exact same frame again
    assert second["ok"] is False
    assert second["error"]["code"] == ErrorCode.REPLAY_DETECTED.value

    # The connection is still usable for the next sequence number.
    client._seq = captured["seq"]
    assert client.status().username == ADMIN_USER


def test_out_of_order_sequence_number_is_rejected(harness: Harness) -> None:
    client = harness.client
    client.login(ADMIN_USER, ADMIN_PASSWORD)
    token = client._token.decode("ascii")
    stale = build_request("feedfacefeedface", 1, Method.SESSION_STATUS, {}, token)
    response = _send_raw(client, stale)
    assert response["ok"] is False
    assert response["error"]["code"] == ErrorCode.REPLAY_DETECTED.value


def test_token_from_another_connection_is_refused(harness: Harness, host) -> None:
    """A token is bound to the connection it was issued on."""

    from tests.conftest import Harness as LiveHarness

    client = harness.client
    client.login(ADMIN_USER, ADMIN_PASSWORD)
    stolen = client._token.decode("ascii")

    other = LiveHarness(host)
    try:
        other.client._token = bytearray(stolen.encode("ascii"))
        with pytest.raises(MaintenanceError) as info:
            other.client.status()
        assert info.value.code is ErrorCode.SESSION_REVOKED
    finally:
        other.close()


def test_malformed_frame_is_rejected_without_closing(harness: Harness) -> None:
    malformed = {"v": 1, "id": "abcdabcdabcd", "seq": 1, "method": "system.ping", "params": {}, "extra": 1}
    response = _send_raw(harness.client, malformed)
    assert response["ok"] is False
    assert response["error"]["code"] == ErrorCode.PROTOCOL_ERROR.value
    # A well-formed request still works afterwards.
    harness.client._seq = 1
    assert harness.client.ping()["service"] == "KioskMaintenance"


def test_unknown_method_is_rejected(harness: Harness) -> None:
    # Without a session every non-public method looks the same.
    payload = build_request("abcdabcdabcd", 1, "system.exec", {"command": "whoami"}, None)
    response = _send_raw(harness.client, payload)
    assert response["ok"] is False
    assert response["error"]["code"] == ErrorCode.SESSION_INVALID.value

    # With a session the unknown method is reported as a protocol error.
    harness.client._seq = payload["seq"]
    harness.client.login(ADMIN_USER, ADMIN_PASSWORD)
    token = harness.client._token.decode("ascii")
    payload = build_request("abcdabcdabcdee", harness.client._seq + 1, "system.exec", {}, token)
    response = _send_raw(harness.client, payload)
    assert response["ok"] is False
    assert response["error"]["code"] == ErrorCode.PROTOCOL_ERROR.value
