"""Unit tests for password hashing and verification (bcrypt)."""

import pytest
from auth.password_manager import hash_password, verify_password
from auth.validators import validate_password_strength


def test_hash_password_produces_bcrypt_hash_not_plaintext(app):
    with app.app_context():
        raw = "CyberSafe@2026"
        hashed = hash_password(raw)
        assert hashed != raw
        assert hashed.startswith(("$2b$", "$2a$", "$2y$"))


def test_hash_password_uses_unique_salt_each_time(app):
    with app.app_context():
        raw = "SamePassword@123"
        h1 = hash_password(raw)
        h2 = hash_password(raw)
        assert h1 != h2
        assert verify_password(raw, h1) is True
        assert verify_password(raw, h2) is True


def test_verify_password_rejects_wrong_or_malformed_inputs(app):
    with app.app_context():
        hashed = hash_password("CorrectHorse@99")
        assert verify_password("WrongHorse@99", hashed) is False
        assert verify_password("", hashed) is False
        assert verify_password("CorrectHorse@99", "not-a-valid-hash") is False
        assert verify_password(None, hashed) is False  # type: ignore[arg-type]


def test_hash_password_rejects_empty_or_oversized(app):
    with app.app_context():
        with pytest.raises(ValueError):
            hash_password("")
        with pytest.raises(ValueError):
            hash_password("A" * 80)


def test_password_strength_validator():
    ok, _ = validate_password_strength("StrongPass!123")
    assert ok is True

    for weak in ("short!1A", "alllowercase!123", "ALLUPPERCASE!123", "NoNumbersHere!A", "NoSpecialChar123A"):
        ok, errs = validate_password_strength(weak)
        assert ok is False
        assert len(errs) >= 1
