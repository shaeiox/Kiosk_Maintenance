"""Client/server proof helpers for the challenge-response authentication.

The password never travels over the IPC channel. Instead:

1. the client asks the service for a challenge (a single-use server nonce, the
   user's salt and the Argon2id parameters);
2. the client derives ``K = Argon2id(password, salt, params)`` and answers with
   ``proof = HMAC-SHA256(K, context | username | server_nonce | client_nonce)``;
3. the service recomputes the expected proof with the digest it already stores
   in the Argon2 PHC string and compares it in constant time.

The stored digest is exactly the value a normal Argon2id verification would
use, so nothing password-equivalent beyond the usual hash is kept on disk, and
a captured proof is useless because the server nonce is consumed on first use.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets

PROOF_CONTEXT = b"KioskMaintenance-auth-v1"
NONCE_BYTES = 32
PROOF_BYTES = 32


def new_nonce(size: int = NONCE_BYTES) -> bytes:
    return secrets.token_bytes(size)


def compute_proof(key: bytes, username: str, server_nonce: bytes, client_nonce: bytes) -> bytes:
    """Return the authentication proof for ``key`` (the raw Argon2id digest)."""

    message = b"|".join(
        (
            PROOF_CONTEXT,
            username.strip().lower().encode("utf-8"),
            server_nonce,
            client_nonce,
        )
    )
    return hmac.new(key, message, hashlib.sha256).digest()


def constant_time_equal(left: bytes, right: bytes) -> bool:
    return hmac.compare_digest(left, right)


def decode_hex(value: object, *, expected_lengths: tuple[int, ...] | None = None) -> bytes | None:
    """Decode a hex string; return ``None`` when the value is not valid hex."""

    if not isinstance(value, str):
        return None
    text = value.strip()
    if len(text) % 2 or not text or len(text) > 512:
        return None
    try:
        raw = bytes.fromhex(text)
    except ValueError:
        return None
    if expected_lengths is not None and len(raw) not in expected_lengths:
        return None
    return raw
