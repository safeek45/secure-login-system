"""
auth/two_factor.py - Optional Time-Based One-Time Password (TOTP) 2FA.

Uses:
- PyOTP for RFC 6238 TOTP secret generation and verification
- QRCode (with Pillow) to render scannable Base64 PNG QR codes in memory
- Cryptography Fernet symmetric encryption to protect TOTP secrets at rest
- bcrypt hashing for one-time recovery codes (never stored in plain text)
"""

import base64
import hashlib
import io
import secrets
import time
import pyotp
import qrcode
from cryptography.fernet import Fernet, InvalidToken
from flask import current_app
from auth.password_manager import hash_password, verify_password

ISSUER_NAME = "Secure Login System"


def _get_fernet() -> Fernet:
    """
    Build a Fernet instance using TOTP_ENCRYPTION_KEY from config.
    If unset in development/testing, deterministically derive a valid 32-byte
    Fernet key from SECRET_KEY via SHA-256 so encryption still protects secrets at rest.
    """
    configured_key = current_app.config.get("TOTP_ENCRYPTION_KEY")
    if configured_key and configured_key != "replace-with-a-valid-fernet-key":
        try:
            return Fernet(configured_key.encode("utf-8"))
        except (ValueError, TypeError):
            pass

    secret_key = current_app.config.get("SECRET_KEY", "").encode("utf-8")
    derived = base64.urlsafe_b64encode(hashlib.sha256(secret_key).digest())
    return Fernet(derived)


def encrypt_totp_secret(secret: str) -> str:
    """Encrypt a TOTP Base32 secret before storing it in SQLite."""
    return _get_fernet().encrypt(secret.encode("utf-8")).decode("utf-8")


def decrypt_totp_secret(encrypted_secret: str) -> str | None:
    """Decrypt a stored TOTP secret. Returns None if corrupted or key mismatches."""
    if not encrypted_secret:
        return None
    try:
        return _get_fernet().decrypt(encrypted_secret.encode("utf-8")).decode("utf-8")
    except (InvalidToken, ValueError, TypeError):
        return None


def generate_totp_secret() -> str:
    """Generate a cryptographically random Base32 TOTP secret."""
    return pyotp.random_base32()


def get_provisioning_uri(secret: str, account_identifier: str) -> str:
    """Generate an otpauth:// URI compatible with Google/Microsoft Authenticator."""
    totp = pyotp.TOTP(secret)
    return totp.provisioning_uri(name=account_identifier, issuer_name=ISSUER_NAME)


def generate_qr_code_base64(provisioning_uri: str) -> str:
    """Generate a QR code PNG in memory and return it as a Base64 string."""
    qr = qrcode.QRCode(
        version=1,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=8,
        border=3,
    )
    qr.add_data(provisioning_uri)
    qr.make(fit=True)
    img = qr.make_image(fill_color="#0f172a", back_color="#ffffff")

    buffer = io.BytesIO()
    img.save(buffer, format="PNG")
    return base64.b64encode(buffer.getvalue()).decode("ascii")


def verify_totp_code(
    secret: str,
    code: str,
    last_timestep: int | None = None,
) -> tuple[bool, int | None]:
    """
    Verify a 6-digit TOTP code with a +/-1 step clock drift tolerance (90s total)
    and replay protection using the last accepted time step.

    Returns (is_valid, matched_timestep).
    """
    if not secret or not code:
        return False, None

    cleaned = code.strip().replace(" ", "")
    if not cleaned.isdigit() or len(cleaned) != 6:
        return False, None

    totp = pyotp.TOTP(secret)
    current_step = int(time.time() // totp.interval)

    # Check current step and adjacent +/-1 steps for slight clock skew
    for offset in (0, -1, 1):
        step = current_step + offset
        expected = totp.at(step * totp.interval)
        if secrets.compare_digest(cleaned, expected):
            # Reject if this OTP time step was already consumed (prevents replay)
            if last_timestep is not None and step <= last_timestep:
                return False, None
            return True, step

    return False, None


def generate_recovery_codes(count: int = 8) -> list[str]:
    """
    Generate human-readable one-time recovery codes (e.g., 'A7B2-K9P4').
    Plain-text codes are shown once to the user; only hashes are saved to DB.
    """
    codes: list[str] = []
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # Avoid ambiguous 0/O/1/I
    for _ in range(count):
        part1 = "".join(secrets.choice(alphabet) for _ in range(4))
        part2 = "".join(secrets.choice(alphabet) for _ in range(4))
        codes.append(f"{part1}-{part2}")
    return codes


def hash_recovery_code(code: str) -> str:
    """Normalize and bcrypt-hash a recovery code before database storage."""
    normalized = code.strip().upper().replace(" ", "")
    return hash_password(normalized)


def verify_recovery_code(code: str, stored_hash: str) -> bool:
    """Verify a user-supplied recovery code against its stored bcrypt hash."""
    if not isinstance(code, str) or not code.strip():
        return False
    normalized = code.strip().upper().replace(" ", "")
    return verify_password(normalized, stored_hash)
