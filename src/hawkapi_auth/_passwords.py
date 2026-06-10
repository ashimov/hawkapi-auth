"""Password hashing helpers — argon2id by default."""

from __future__ import annotations

import logging

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHash, VerifyMismatchError

logger = logging.getLogger("hawkapi_auth")

# Explicit OWASP-aligned parameters (argon2id, 64MiB memory, 3 iterations,
# parallelism 4). Hash output 32 bytes, salt 16 bytes.
_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)


def hash_password(password: str) -> str:
    """Return an argon2id hash of *password* (PHC string format)."""
    return _hasher.hash(password)


def verify_password(password: str, stored_hash: str) -> bool:
    """Constant-time check of *password* against a stored argon2 hash.

    Returns False on mismatch or invalid hash format. Safe to use directly in
    handler logic — operational errors are logged rather than silently masked
    as a wrong password.
    """
    try:
        return _hasher.verify(stored_hash, password)
    except (VerifyMismatchError, InvalidHash):
        return False
    except Exception:
        # Unexpected error (e.g. OOM, corrupt hash backend) — do not mask as a
        # wrong password silently; surface it in logs before returning False.
        logger.error("unexpected error verifying password", exc_info=True)
        return False


def needs_rehash(stored_hash: str) -> bool:
    """True when *stored_hash* should be re-hashed with current parameters.

    Call this after a successful login and re-hash the password if it returns
    True — protects against algorithm / parameter upgrades over time.
    """
    try:
        return _hasher.check_needs_rehash(stored_hash)
    except Exception:
        return False


__all__ = ["hash_password", "verify_password", "needs_rehash"]
