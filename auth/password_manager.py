"""
auth/password_manager.py - Secure password hashing and verification.

Uses bcrypt, an adaptive, slow, salted password hashing algorithm designed
specifically for storing passwords safely. Never use MD5, SHA-1, or plain SHA-256
for password storage because they are too fast and vulnerable to brute-force attacks.

IMPORTANT TERMINOLOGY:
Password *hashing* is a one-way cryptographic transformation (cannot be reversed
to recover the original password). It is NOT encryption (which is two-way).
"""

import bcrypt
from flask import current_app


def _get_bcrypt_rounds() -> int:
    """Return configured bcrypt cost factor, falling back safely to 12."""
    try:
        rounds = int(current_app.config.get("BCRYPT_ROUNDS", 12))
    except RuntimeError:
        rounds = 12
    # Enforce sane bounds (4 is allowed only for fast automated tests)
    return max(4, min(rounds, 16))


def hash_password(plain_password: str, rounds: int | None = None) -> str:
    """
    Hash a plain-text password using bcrypt with a unique random salt.

    Args:
        plain_password: The raw password string supplied by the user.
        rounds: Optional bcrypt work factor override.

    Returns:
        UTF-8 encoded bcrypt hash string (includes algorithm, cost, salt, and hash).

    Raises:
        ValueError: If password is not a non-empty string.
    """
    if not isinstance(plain_password, str) or not plain_password:
        raise ValueError("Password must be a non-empty string.")

    cost = rounds if rounds is not None else _get_bcrypt_rounds()
    password_bytes = plain_password.encode("utf-8")

    # bcrypt silently truncates inputs beyond 72 bytes; reject oversized inputs
    if len(password_bytes) > 72:
        raise ValueError("Password cannot exceed 72 UTF-8 bytes.")

    salt = bcrypt.gensalt(rounds=cost)
    hashed = bcrypt.hashpw(password_bytes, salt)
    return hashed.decode("utf-8")


def verify_password(plain_password: str, stored_hash: str) -> bool:
    """
    Securely verify a plain-text password against a stored bcrypt hash.

    Uses bcrypt.checkpw, which performs a constant-time comparison to resist
    timing attacks. Handles malformed inputs gracefully without crashing.
    """
    if not isinstance(plain_password, str) or not isinstance(stored_hash, str):
        return False
    if not plain_password or not stored_hash:
        return False

    try:
        password_bytes = plain_password.encode("utf-8")
        if len(password_bytes) > 72:
            return False
        hash_bytes = stored_hash.encode("utf-8")
        return bcrypt.checkpw(password_bytes, hash_bytes)
    except (ValueError, TypeError):
        return False
