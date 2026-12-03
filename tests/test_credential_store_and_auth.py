"""Unit and security tests for Argon2id credential storage and challenge-response auth."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from authentication.auth_manager import AuthManager, AuthPolicy
from authentication.credential_store import (
    Argon2Params,
    CredentialStore,
    derive_key,
    hash_password,
    needs_rehash,
    parse_hash,
    validate_password,
    validate_username,
    verify_password,
)
from authentication.proof import compute_proof, new_nonce
from core.exceptions import CredentialStoreError
from core.models import AuthStatus, Role

FAST_PARAMS = Argon2Params(time_cost=1, memory_cost=8192, parallelism=1)


def _prove(auth: AuthManager, username: str, password: str) -> tuple[str, str, str]:
    challenge = auth.create_challenge(username)
    client_nonce = new_nonce()
    key = derive_key(password.encode("utf-8"), challenge.salt, challenge.params)
    proof = compute_proof(key, challenge.username, challenge.server_nonce, client_nonce)
    return challenge.challenge_id, client_nonce.hex(), proof.hex()


def test_argon2id_unique_salts_and_verification() -> None:
    h1 = hash_password(b"correct horse battery staple", FAST_PARAMS)
    h2 = hash_password(b"correct horse battery staple", FAST_PARAMS)
    assert h1 != h2
    assert h1.startswith("$argon2id$v=19$")
    assert verify_password(h1, b"correct horse battery staple")
    assert not verify_password(h1, b"wrong password here")

    parsed = parse_hash(h1)
    assert len(parsed.salt) == FAST_PARAMS.salt_len
    assert len(parsed.digest) == FAST_PARAMS.hash_len


def test_needs_rehash_detects_weaker_parameters() -> None:
    encoded = hash_password(b"correct horse battery staple", FAST_PARAMS)
    assert not needs_rehash(encoded, FAST_PARAMS)
    stronger = Argon2Params(time_cost=2, memory_cost=16384, parallelism=1)
    assert needs_rehash(encoded, stronger)


def test_username_and_password_policy() -> None:
    assert validate_username("  Admin.User-1 ") == "admin.user-1"
    with pytest.raises(CredentialStoreError):
        validate_username("ab")
    with pytest.raises(CredentialStoreError):
        validate_username("bad/name")
    with pytest.raises(CredentialStoreError):
        validate_password("short")
    with pytest.raises(CredentialStoreError):
        validate_password("has\x00nullbyte_inside")


def test_credential_store_crud_and_permissions(tmp_path: Path) -> None:
    store_dir = tmp_path / "data"
    store_dir.mkdir(mode=0o700)
    store_path = store_dir / "credentials.json"
    store = CredentialStore(store_path, FAST_PARAMS)

    store.add_user("Admin", "super secret passphrase", Role.ADMIN)
    store.add_user("tech01", "another secret passphrase", Role.OPERATOR)
    assert [u.username for u in store.list_users()] == ["admin", "tech01"]
    assert "super secret passphrase" not in store_path.read_text(encoding="utf-8")

    assert store.verify("admin", b"super secret passphrase")
    assert not store.verify("admin", b"wrong secret passphrase")
    assert not store.verify("nonexistent", b"super secret passphrase")

    store.set_role("tech01", Role.ADMIN)
    assert store.get("tech01").role is Role.ADMIN  # type: ignore[union-attr]

    store.set_disabled("tech01", True)
    assert not store.verify("tech01", b"another secret passphrase")
    store.set_disabled("tech01", False)
    assert store.verify("tech01", b"another secret passphrase")

    store.set_password("tech01", "rotated secret passphrase")
    assert store.verify("tech01", b"rotated secret passphrase")

    store.remove_user("tech01")
    assert store.get("tech01") is None

    # World-readable credential store must be refused on reload.
    os.chmod(store_path, 0o644)
    fresh = CredentialStore(store_path, FAST_PARAMS)
    with pytest.raises(CredentialStoreError):
        fresh.load()


def test_auth_manager_challenge_single_use_ttl_and_exponential_lockout(tmp_path: Path) -> None:
    store_dir = tmp_path / "data"
    store_dir.mkdir(mode=0o700)
    store = CredentialStore(store_dir / "credentials.json", FAST_PARAMS)
    store.add_user("admin", "correct horse battery staple", Role.ADMIN)

    now = [1000.0]
    policy = AuthPolicy(
        max_failed_attempts=3,
        lockout_seconds=60,
        max_lockout_seconds=240,
        challenge_ttl_seconds=30,
    )
    auth = AuthManager(store, policy, clock=lambda: now[0])

    # Unknown user returns deterministic salt (anti-enumeration)
    c1 = auth.create_challenge("ghost_user")
    c2 = auth.create_challenge("ghost_user")
    assert c1.salt == c2.salt
    assert c1.server_nonce != c2.server_nonce

    # Valid proof succeeds, replaying the same challenge_id fails
    cid, cnonce, proof = _prove(auth, "admin", "correct horse battery staple")
    outcome = auth.authenticate("admin", cid, cnonce, proof)
    assert outcome.status is AuthStatus.SUCCESS
    replay = auth.authenticate("admin", cid, cnonce, proof)
    assert replay.status is AuthStatus.CHALLENGE_INVALID

    # Expired challenge is rejected
    cid, cnonce, proof = _prove(auth, "admin", "correct horse battery staple")
    now[0] += 31.0
    expired = auth.authenticate("admin", cid, cnonce, proof)
    assert expired.status is AuthStatus.CHALLENGE_INVALID

    # Three bad attempts trigger 60s lockout; next 3 trigger 120s lockout
    for _ in range(2):
        cid, cnonce, proof = _prove(auth, "admin", "wrong password value")
        res = auth.authenticate("admin", cid, cnonce, proof)
        assert res.status is AuthStatus.INVALID_CREDENTIALS
    cid, cnonce, proof = _prove(auth, "admin", "wrong password value")
    locked = auth.authenticate("admin", cid, cnonce, proof)
    assert locked.status is AuthStatus.LOCKED_OUT
    assert locked.retry_after_seconds == pytest.approx(60.0)

    # Even with the right password during lockout, login is denied
    cid, cnonce, proof = _prove(auth, "admin", "correct horse battery staple")
    still_locked = auth.authenticate("admin", cid, cnonce, proof)
    assert still_locked.status is AuthStatus.LOCKED_OUT

    # Advance past first lockout; fail 3 more times -> doubles to 120s
    now[0] += 61.0
    for _ in range(2):
        cid, cnonce, proof = _prove(auth, "admin", "wrong password value")
        assert auth.authenticate("admin", cid, cnonce, proof).status is AuthStatus.INVALID_CREDENTIALS
    cid, cnonce, proof = _prove(auth, "admin", "wrong password value")
    locked2 = auth.authenticate("admin", cid, cnonce, proof)
    assert locked2.status is AuthStatus.LOCKED_OUT
    assert locked2.retry_after_seconds == pytest.approx(120.0)

    # Disabled user cannot authenticate even with right proof
    now[0] += 125.0
    store.set_disabled("admin", True)
    cid, cnonce, proof = _prove(auth, "admin", "correct horse battery staple")
    disabled_out = auth.authenticate("admin", cid, cnonce, proof)
    assert disabled_out.status is AuthStatus.DISABLED
