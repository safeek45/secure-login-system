"""
auth/validators.py - Backend input validation rules.

Never rely solely on client-side JavaScript validation because attackers
can bypass the browser and send crafted HTTP requests directly.
All critical validation rules are enforced here on the server.
"""

import re
from email_validator import validate_email as lib_validate_email, EmailNotValidError

# Username: 3-30 chars, starts with a letter, only letters, numbers, underscores, hyphens
USERNAME_PATTERN = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{2,29}$")

# Full name: letters, spaces, dots, hyphens, apostrophes (2-100 chars)
FULL_NAME_PATTERN = re.compile(r"^[A-Za-z][A-Za-z\s.'-]{1,99}$")

# Special character check for password strength
SPECIAL_CHAR_PATTERN = re.compile(r"[!@#$%^&*()_+\-=\[\]{};':\"\\|,.<>/?`~]")


def sanitize_text(value, max_length: int = 200) -> str:
    """Safely normalize an input value to a stripped string capped at max_length."""
    if not isinstance(value, str):
        return ""
    return value.strip()[:max_length]


def validate_full_name(full_name: str) -> tuple[bool, str | None]:
    """Validate user full name."""
    if not isinstance(full_name, str) or not full_name.strip():
        return False, "Full name is required."
    cleaned = full_name.strip()
    if len(cleaned) < 2:
        return False, "Full name must be at least 2 characters long."
    if len(cleaned) > 100:
        return False, "Full name cannot exceed 100 characters."
    if not FULL_NAME_PATTERN.match(cleaned):
        return (
            False,
            "Full name may only contain letters, spaces, apostrophes, periods, and hyphens.",
        )
    return True, None


def validate_username(username: str) -> tuple[bool, str | None]:
    """Validate username format and length."""
    if not isinstance(username, str) or not username.strip():
        return False, "Username is required."
    cleaned = username.strip()
    if len(cleaned) < 3 or len(cleaned) > 30:
        return False, "Username must be between 3 and 30 characters."
    if not USERNAME_PATTERN.match(cleaned):
        return (
            False,
            "Username must start with a letter and contain only letters, numbers, "
            "underscores, or hyphens.",
        )
    return True, None


def validate_email_address(email: str) -> tuple[bool, str | None, str]:
    """
    Validate email address format using email-validator.
    Returns (is_valid, error_message, normalized_email).
    """
    if not isinstance(email, str) or not email.strip():
        return False, "Email address is required.", ""
    cleaned = email.strip()
    if len(cleaned) > 150:
        return False, "Email address cannot exceed 150 characters.", ""
    try:
        result = lib_validate_email(cleaned, check_deliverability=False)
        return True, None, result.normalized.lower()
    except EmailNotValidError:
        return False, "Please enter a valid email address.", ""


def validate_password_strength(password: str) -> tuple[bool, list[str]]:
    """
    Enforce strong password requirements:
    - Minimum 10 characters (and max 72 UTF-8 bytes for bcrypt)
    - At least one uppercase letter
    - At least one lowercase letter
    - At least one digit
    - At least one special character
    """
    errors: list[str] = []

    if not isinstance(password, str) or not password:
        return False, ["Password is required."]

    if len(password) < 10:
        errors.append("Password must be at least 10 characters long.")
    if len(password.encode("utf-8")) > 72:
        errors.append("Password cannot exceed 72 characters (UTF-8 bytes).")
    if not re.search(r"[A-Z]", password):
        errors.append("Password must contain at least one uppercase letter (A-Z).")
    if not re.search(r"[a-z]", password):
        errors.append("Password must contain at least one lowercase letter (a-z).")
    if not re.search(r"[0-9]", password):
        errors.append("Password must contain at least one number (0-9).")
    if not SPECIAL_CHAR_PATTERN.search(password):
        errors.append("Password must contain at least one special character (!@#$%^&*, etc.).")

    return len(errors) == 0, errors


def validate_otp_code(code: str) -> tuple[bool, str | None]:
    """Validate a 6-digit TOTP verification code."""
    if not isinstance(code, str) or not code.strip():
        return False, "Verification code is required."
    cleaned = code.strip().replace(" ", "")
    if not re.fullmatch(r"\d{6}", cleaned):
        return False, "Verification code must be exactly 6 digits."
    return True, None
