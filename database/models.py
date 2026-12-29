"""
database/models.py - SQLAlchemy ORM models for Secure Login System.

All database interactions go through SQLAlchemy ORM with parameterized queries,
eliminating SQL injection risks from string concatenation.
"""

from datetime import datetime, timezone
from flask_login import UserMixin
from . import db


def utcnow() -> datetime:
    """Return the current UTC timestamp (naive UTC for consistent SQLite storage)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


class User(UserMixin, db.Model):
    """Registered user account model."""

    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    full_name = db.Column(db.String(100), nullable=False)
    username = db.Column(db.String(50), unique=True, nullable=False, index=True)
    email = db.Column(db.String(150), unique=True, nullable=False, index=True)

    # Stores only a salted bcrypt hash — NEVER a plain-text password.
    password_hash = db.Column(db.String(255), nullable=False)

    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)
    is_active = db.Column(db.Boolean, default=True, nullable=False)
    last_login = db.Column(db.DateTime, nullable=True)

    # Login attempt tracking for temporary brute-force lockout protection
    failed_login_attempts = db.Column(db.Integer, default=0, nullable=False)
    locked_until = db.Column(db.DateTime, nullable=True)

    # Session invalidation token: changing this invalidates all existing sessions
    # (e.g., after a password change or forced logout everywhere).
    session_version = db.Column(db.Integer, default=1, nullable=False)

    # Optional Two-Factor Authentication (TOTP) fields
    two_factor_enabled = db.Column(db.Boolean, default=False, nullable=False)
    # Encrypted at rest using Fernet symmetric encryption (never plain-text secret)
    two_factor_secret = db.Column(db.Text, nullable=True)
    # Tracks last accepted TOTP time step to prevent OTP replay within the window
    last_totp_timestep = db.Column(db.Integer, nullable=True)

    # Relationships
    activities = db.relationship(
        "LoginActivity",
        backref="user",
        lazy="dynamic",
        cascade="all, delete-orphan",
    )
    recovery_codes = db.relationship(
        "RecoveryCode",
        backref="user",
        lazy="dynamic",
        cascade="all, delete-orphan",
    )

    def get_id(self) -> str:
        """
        Include session_version in the Flask-Login user ID so changing a password
        automatically invalidates previously issued cookies across all devices.
        """
        return f"{self.id}:{self.session_version}"

    @property
    def is_locked(self) -> bool:
        """Return True if the account is currently under a temporary lockout."""
        if self.locked_until is None:
            return False
        return utcnow() < self.locked_until

    def __repr__(self) -> str:
        return f"<User id={self.id} username={self.username!r}>"


class LoginActivity(db.Model):
    """Audit log of authentication and security events (never stores passwords)."""

    __tablename__ = "login_activity"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    event_type = db.Column(db.String(64), nullable=False)
    timestamp = db.Column(db.DateTime, default=utcnow, nullable=False, index=True)
    source_ip = db.Column(db.String(45), nullable=True)  # Supports IPv4 and IPv6
    success_status = db.Column(db.Boolean, default=False, nullable=False)
    details = db.Column(db.String(200), nullable=True)

    def __repr__(self) -> str:
        return f"<LoginActivity id={self.id} event={self.event_type!r} ok={self.success_status}>"


class RecoveryCode(db.Model):
    """
    One-time 2FA recovery codes stored strictly as salted bcrypt hashes.
    Plain-text recovery codes are shown to the user only once during 2FA setup.
    """

    __tablename__ = "recovery_codes"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    code_hash = db.Column(db.String(255), nullable=False)
    used = db.Column(db.Boolean, default=False, nullable=False)
    used_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)

    def __repr__(self) -> str:
        return f"<RecoveryCode id={self.id} user_id={self.user_id} used={self.used}>"
