"""
config.py - Centralized configuration for Secure Login System.

Uses environment variables loaded via python-dotenv so sensitive values
(like SECRET_KEY and TOTP_ENCRYPTION_KEY) are never hardcoded for production.
"""

import os
import secrets
from datetime import timedelta
from dotenv import load_dotenv

# Load variables from .env if present
BASE_DIR = os.path.abspath(os.path.dirname(__file__))
load_dotenv(os.path.join(BASE_DIR, ".env"))


def _get_or_generate_dev_secret() -> str:
    """Return SECRET_KEY from environment, or a safe ephemeral key in development."""
    env_key = os.environ.get("SECRET_KEY")
    if env_key and env_key != "replace-with-a-secure-random-64-char-hex-string":
        return env_key
    # For local development only: generate a cryptographically strong random key.
    # Note: sessions reset on server restart unless SECRET_KEY is set in .env.
    return secrets.token_hex(32)


def _str_to_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in ("true", "1", "yes", "on")


class Config:
    """Base configuration shared across environments."""

    SECRET_KEY = _get_or_generate_dev_secret()

    # Optional Fernet key for encrypting 2FA TOTP secrets at rest.
    # When unset, a key is derived deterministically from SECRET_KEY in dev.
    TOTP_ENCRYPTION_KEY = os.environ.get("TOTP_ENCRYPTION_KEY")

    # SQLite database stored inside Flask's instance directory by default
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL",
        f"sqlite:///{os.path.join(BASE_DIR, 'instance', 'secure_login.db')}",
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Session & Cookie Security
    SESSION_TIMEOUT_MINUTES = int(os.environ.get("SESSION_TIMEOUT_MINUTES", "30"))
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=SESSION_TIMEOUT_MINUTES)
    SESSION_COOKIE_HTTPONLY = True          # Mitigates XSS cookie theft
    SESSION_COOKIE_SAMESITE = "Lax"         # Mitigates CSRF across sites
    SESSION_COOKIE_SECURE = _str_to_bool(os.environ.get("SESSION_COOKIE_SECURE"), False)
    SESSION_COOKIE_NAME = "sls_session"
    SESSION_REFRESH_EACH_REQUEST = False    # Managed explicitly by session_manager

    # Remember Me Cookie Security
    REMEMBER_COOKIE_DURATION = timedelta(days=int(os.environ.get("REMEMBER_COOKIE_DAYS", "7")))
    REMEMBER_COOKIE_HTTPONLY = True
    REMEMBER_COOKIE_SAMESITE = "Lax"
    REMEMBER_COOKIE_SECURE = SESSION_COOKIE_SECURE
    REMEMBER_COOKIE_NAME = "sls_remember"

    # Password Hashing (bcrypt cost factor)
    BCRYPT_ROUNDS = int(os.environ.get("BCRYPT_ROUNDS", "12"))

    # Login Attempt Protection / Rate Limiting
    MAX_FAILED_ATTEMPTS = int(os.environ.get("MAX_FAILED_ATTEMPTS", "5"))
    LOCKOUT_MINUTES = int(os.environ.get("LOCKOUT_MINUTES", "15"))
    RATELIMIT_STORAGE_URI = os.environ.get("RATELIMIT_STORAGE_URI", "memory://")
    RATELIMIT_HEADERS_ENABLED = True

    # CSRF Protection (Flask-WTF)
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600  # 1 hour

    # Request payload cap (1 MB) to avoid oversized input abuse
    MAX_CONTENT_LENGTH = 1 * 1024 * 1024


class DevelopmentConfig(Config):
    """Local development configuration."""

    DEBUG = _str_to_bool(os.environ.get("FLASK_DEBUG"), True)
    SESSION_COOKIE_SECURE = False
    REMEMBER_COOKIE_SECURE = False


class ProductionConfig(Config):
    """Production configuration with strict HTTPS cookie flags."""

    DEBUG = False
    SESSION_COOKIE_SECURE = True
    REMEMBER_COOKIE_SECURE = True
    SESSION_COOKIE_SAMESITE = "Strict"


class TestingConfig(Config):
    """Isolated configuration for automated Pytest suites."""

    TESTING = True
    DEBUG = False
    SECRET_KEY = "testing-secret-key-not-for-production-use-only"
    WTF_CSRF_ENABLED = True
    BCRYPT_ROUNDS = 4  # Fast hashing in unit tests only (never in production!)
    SESSION_COOKIE_SECURE = False
    REMEMBER_COOKIE_SECURE = False
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    RATELIMIT_ENABLED = True
    RATELIMIT_STORAGE_URI = "memory://"
    MAX_FAILED_ATTEMPTS = 5
    LOCKOUT_MINUTES = 15
