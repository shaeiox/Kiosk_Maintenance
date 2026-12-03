"""Unit tests for the tamper-evident hash-chained audit logger (FR-09)."""

from __future__ import annotations

import json
from pathlib import Path

from audit.audit_logger import AuditEvent, AuditLogger, verify_chain


def test_audit_chain_rotation_resume_and_tamper_detection(tmp_path: Path) -> None:
    log_file = tmp_path / "logs" / "audit.log"
    logger = AuditLogger(log_file, max_bytes=900, backup_count=3, windows_event_log=False)
    for idx in range(12):
        logger.log(AuditEvent.COMMAND_EXECUTED, index=idx, action=f"network.ping.{idx}")
    logger.close()

    # Reopen and append more events to verify chain resumption across restarts.
    reopened = AuditLogger(log_file, max_bytes=900, backup_count=3, windows_event_log=False)
    reopened.open()
    reopened.log(AuditEvent.SERVICE_STOPPED, reason="clean_shutdown")
    reopened.close()

    ordered = [
        p
        for p in [
            Path(f"{log_file}.3"),
            Path(f"{log_file}.2"),
            Path(f"{log_file}.1"),
            log_file,
        ]
        if p.exists()
    ]
    assert len(ordered) >= 2
    verified = verify_chain(ordered)
    assert verified.ok
    assert verified.records > 0

    # When require_genesis=True, missing genesis record at the head is caught.
    assert not verify_chain([log_file], require_genesis=True).ok

    # Tamper with one record in the active log -> chain verification must fail.
    lines = log_file.read_text(encoding="utf-8").splitlines()
    tampered = json.loads(lines[-1])
    tampered["fields"]["reason"] = "forged"
    lines[-1] = json.dumps(tampered, separators=(",", ":"))
    log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    broken = verify_chain(ordered)
    assert not broken.ok
    assert "hash mismatch" in broken.reason


def test_audit_redacts_passwords_tokens_and_argon2_hashes(tmp_path: Path) -> None:
    log_file = tmp_path / "audit.log"
    logger = AuditLogger(log_file, windows_event_log=False)
    logger.log(
        AuditEvent.AUTH_FAILURE,
        username="admin",
        password="my-plaintext-password",
        session_token="secret-session-token-value",
        proof="deadbeef",
        leaked_hash="$argon2id$v=19$m=65536,t=3,p=4$aaaa$bbbb",
    )
    logger.close()

    raw = log_file.read_text(encoding="utf-8")
    assert "my-plaintext-password" not in raw
    assert "secret-session-token-value" not in raw
    assert "deadbeef" not in raw
    assert "$argon2id$" not in raw

    parsed = json.loads(raw.strip())
    assert parsed["fields"]["username"] == "admin"
    assert parsed["fields"]["password"] == "[REDACTED]"
    assert parsed["fields"]["session_token"] == "[REDACTED]"
    assert parsed["fields"]["proof"] == "[REDACTED]"
    assert parsed["fields"]["leaked_hash"] == "[REDACTED]"
