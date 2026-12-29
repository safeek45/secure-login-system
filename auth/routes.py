"""
auth/routes.py - All authentication, security, dashboard, and 2FA routes.

Uses SQLAlchemy ORM for every database query (zero raw SQL string building),
Flask-WTF CSRF protection on all state-changing forms, Flask-Limiter for
IP-level rate limiting, and per-account temporary lockout after repeated failures.
"""

from datetime import timedelta
from flask import (
    Blueprint,
    current_app,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_login import current_user, login_required
from sqlalchemy import or_
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from database import db
from database.models import LoginActivity, RecoveryCode, User, utcnow
from security.rate_limiter import limiter
from auth.password_manager import hash_password, verify_password
from auth.session_manager import (
    clear_authenticated_session,
    establish_authenticated_session,
    get_safe_next_url,
    is_safe_redirect_url,
)
from auth.two_factor import (
    decrypt_totp_secret,
    encrypt_totp_secret,
    generate_qr_code_base64,
    generate_recovery_codes,
    generate_totp_secret,
    get_provisioning_uri,
    hash_recovery_code,
    verify_recovery_code,
    verify_totp_code,
)
from auth.validators import (
    sanitize_text,
    validate_email_address,
    validate_full_name,
    validate_otp_code,
    validate_password_strength,
    validate_username,
)

auth_bp = Blueprint("auth", __name__)


def _client_ip() -> str:
    """Return the client's IP address for audit logs (capped to 45 chars)."""
    addr = request.remote_addr or "unknown"
    return str(addr)[:45]


def _log_activity(
    event_type: str,
    success: bool,
    user_id: int | None = None,
    details: str | None = None,
) -> None:
    """Record a security event in login_activity. NEVER pass passwords here."""
    try:
        entry = LoginActivity(
            user_id=user_id,
            event_type=event_type[:64],
            source_ip=_client_ip(),
            success_status=bool(success),
            details=details[:200] if details else None,
        )
        db.session.add(entry)
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()


def _record_failed_login(user: User | None, identifier_note: str = "") -> None:
    """Increment failure counter and apply temporary lockout after max attempts."""
    if user is None:
        _log_activity(
            "LOGIN_FAILED",
            success=False,
            user_id=None,
            details="Unknown account identifier",
        )
        return

    max_attempts = int(current_app.config.get("MAX_FAILED_ATTEMPTS", 5))
    lockout_minutes = int(current_app.config.get("LOCKOUT_MINUTES", 15))

    user.failed_login_attempts += 1
    if user.failed_login_attempts >= max_attempts:
        user.locked_until = utcnow() + timedelta(minutes=lockout_minutes)
        user.failed_login_attempts = 0
        db.session.commit()
        _log_activity(
            "ACCOUNT_LOCKED",
            success=False,
            user_id=user.id,
            details=f"Temporary lockout ({lockout_minutes} min) after repeated failures",
        )
    else:
        db.session.commit()
        _log_activity(
            "LOGIN_FAILED",
            success=False,
            user_id=user.id,
            details=f"Invalid password attempt ({user.failed_login_attempts}/{max_attempts})",
        )


# ---------------------------------------------------------------------------
# Public pages
# ---------------------------------------------------------------------------


@auth_bp.route("/")
def index():
    """Landing page showcasing security features and authentication portal."""
    return render_template("index.html")


@auth_bp.route("/about")
def about():
    """About Project page explaining architecture and security mechanisms for viva."""
    return render_template("about.html")


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------


@auth_bp.route("/register", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])
def register():
    """Register a new user account with full backend validation and bcrypt hashing."""
    if current_user.is_authenticated:
        return redirect(url_for("auth.dashboard"))

    form_data = {"full_name": "", "username": "", "email": ""}

    if request.method == "POST":
        full_name = sanitize_text(request.form.get("full_name"), 100)
        username = sanitize_text(request.form.get("username"), 50)
        email = sanitize_text(request.form.get("email"), 150)
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        form_data = {"full_name": full_name, "username": username, "email": email}
        errors: list[str] = []

        # Validate every field on the server
        ok, err = validate_full_name(full_name)
        if not ok and err:
            errors.append(err)

        ok, err = validate_username(username)
        if not ok and err:
            errors.append(err)

        ok, err, normalized_email = validate_email_address(email)
        if not ok and err:
            errors.append(err)

        ok, pw_errors = validate_password_strength(password)
        if not ok:
            errors.extend(pw_errors)

        if password != confirm_password:
            errors.append("Password and Confirm Password do not match.")

        # Check uniqueness via parameterized ORM queries (case-insensitive)
        if not errors:
            existing_user = User.query.filter(
                db.func.lower(User.username) == username.lower()
            ).first()
            if existing_user:
                errors.append("That username is already taken. Please choose another.")

            existing_email = User.query.filter(
                db.func.lower(User.email) == normalized_email
            ).first()
            if existing_email:
                errors.append("An account with that email address already exists.")

        if errors:
            for msg in errors:
                flash(msg, "danger")
            return render_template("register.html", form_data=form_data), 400

        try:
            # Hash password with bcrypt and a unique per-user salt
            password_hash = hash_password(password)
            new_user = User(
                full_name=full_name,
                username=username,
                email=normalized_email,
                password_hash=password_hash,
                is_active=True,
            )
            db.session.add(new_user)
            db.session.commit()

            _log_activity(
                "ACCOUNT_REGISTERED",
                success=True,
                user_id=new_user.id,
                details="New user account created",
            )
            flash("Account created successfully! Please log in.", "success")
            return redirect(url_for("auth.login"))
        except IntegrityError:
            db.session.rollback()
            flash("Username or email is already registered.", "danger")
            return render_template("register.html", form_data=form_data), 409
        except (ValueError, SQLAlchemyError):
            db.session.rollback()
            flash("Unable to complete registration right now. Please try again.", "danger")
            return render_template("register.html", form_data=form_data), 500

    return render_template("register.html", form_data=form_data)


# ---------------------------------------------------------------------------
# Login & Two-Factor Verification
# ---------------------------------------------------------------------------


@auth_bp.route("/login", methods=["GET", "POST"])
@limiter.limit("15 per minute", methods=["POST"])
def login():
    """Authenticate user by username or email with generic error messages."""
    if current_user.is_authenticated:
        return redirect(url_for("auth.dashboard"))

    generic_error = "Invalid username or password."
    next_url = request.args.get("next", "")
    if next_url and not is_safe_redirect_url(next_url):
        next_url = ""

    if request.method == "POST":
        identifier = sanitize_text(request.form.get("identifier"), 150)
        password = request.form.get("password", "")
        remember = request.form.get("remember") == "on"

        if not identifier or not password:
            flash("Please enter both your username/email and password.", "danger")
            return render_template("login.html", identifier=identifier, next_url=next_url), 400

        # Parameterized SQLAlchemy ORM lookup (immune to SQL injection)
        user = User.query.filter(
            or_(
                db.func.lower(User.username) == identifier.lower(),
                db.func.lower(User.email) == identifier.lower(),
            )
        ).first()

        # Check temporary lockout before revealing anything
        if user and user.is_locked:
            remaining_sec = int((user.locked_until - utcnow()).total_seconds())
            remaining_min = max(1, (remaining_sec + 59) // 60)
            _log_activity(
                "LOGIN_BLOCKED_LOCKOUT",
                success=False,
                user_id=user.id,
                details="Attempt made while account temporarily locked",
            )
            flash(
                f"Account temporarily locked due to too many failed attempts. "
                f"Please try again in {remaining_min} minute(s).",
                "danger",
            )
            return render_template("login.html", identifier=identifier, next_url=next_url), 429

        # Always verify password safely; return generic message on failure
        if user is None or not user.is_active or not verify_password(password, user.password_hash):
            _record_failed_login(user)
            flash(generic_error, "danger")
            return render_template("login.html", identifier=identifier, next_url=next_url), 401

        # Password matched — reset failure counters
        user.failed_login_attempts = 0
        user.locked_until = None
        db.session.commit()

        # If optional 2FA is enabled, require OTP verification before full login
        if user.two_factor_enabled and user.two_factor_secret:
            # Regenerate session before storing pending 2FA state
            session.clear()
            g.pop("csrf_token", None)
            session["pending_2fa_user_id"] = user.id
            session["pending_2fa_remember"] = remember
            if next_url and is_safe_redirect_url(next_url):
                session["pending_2fa_next"] = next_url
            session["pending_2fa_started"] = int(utcnow().timestamp())
            _log_activity(
                "LOGIN_2FA_CHALLENGE",
                success=True,
                user_id=user.id,
                details="Password verified; awaiting 2FA code",
            )
            return redirect(url_for("auth.verify_2fa"))

        # Complete login and regenerate session (prevents session fixation)
        user.last_login = utcnow()
        db.session.commit()
        establish_authenticated_session(user, remember=remember)
        _log_activity(
            "LOGIN_SUCCESS",
            success=True,
            user_id=user.id,
            details="Authenticated with password",
        )
        flash(f"Welcome back, {user.full_name}!", "success")
        return redirect(get_safe_next_url())

    return render_template("login.html", identifier="", next_url=next_url)


@auth_bp.route("/verify-2fa", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])
def verify_2fa():
    """Second authentication step: verify 6-digit TOTP code or one-time recovery code."""
    pending_user_id = session.get("pending_2fa_user_id")
    if not pending_user_id:
        flash("Please log in with your username and password first.", "warning")
        return redirect(url_for("auth.login"))

    # Expire pending 2FA challenges after 5 minutes
    started = session.get("pending_2fa_started", 0)
    if (int(utcnow().timestamp()) - started) > 300:
        session.clear()
        flash("Your 2FA verification window expired. Please log in again.", "warning")
        return redirect(url_for("auth.login"))

    user = db.session.get(User, pending_user_id)
    if not user or not user.two_factor_enabled:
        session.clear()
        return redirect(url_for("auth.login"))

    if request.method == "POST":
        otp_code = sanitize_text(request.form.get("otp_code"), 20)
        recovery_code = sanitize_text(request.form.get("recovery_code"), 30)
        remember = bool(session.get("pending_2fa_remember", False))
        next_target = session.get("pending_2fa_next")

        verified = False
        method_used = "TOTP"

        if recovery_code:
            method_used = "RECOVERY_CODE"
            unused_codes = RecoveryCode.query.filter_by(user_id=user.id, used=False).all()
            for rec in unused_codes:
                if verify_recovery_code(recovery_code, rec.code_hash):
                    rec.used = True
                    rec.used_at = utcnow()
                    verified = True
                    break
        else:
            ok, err = validate_otp_code(otp_code)
            if not ok:
                flash(err or "Invalid verification code.", "danger")
                return render_template("verify_2fa.html"), 400

            secret = decrypt_totp_secret(user.two_factor_secret)
            if secret:
                is_valid, matched_step = verify_totp_code(
                    secret, otp_code, last_timestep=user.last_totp_timestep
                )
                if is_valid and matched_step is not None:
                    user.last_totp_timestep = matched_step
                    verified = True

        if not verified:
            _log_activity(
                "2FA_FAILED",
                success=False,
                user_id=user.id,
                details=f"Invalid {method_used} code supplied",
            )
            flash("Invalid verification code or code already used. Please try again.", "danger")
            return render_template("verify_2fa.html"), 401

        user.last_login = utcnow()
        db.session.commit()
        establish_authenticated_session(user, remember=remember)
        _log_activity(
            "LOGIN_SUCCESS_2FA",
            success=True,
            user_id=user.id,
            details=f"Authenticated with password + {method_used}",
        )
        if method_used == "RECOVERY_CODE":
            flash(
                "Logged in using a one-time recovery code. That code is now consumed.",
                "warning",
            )
        else:
            flash(f"Two-factor verification successful. Welcome back, {user.full_name}!", "success")

        if next_target and is_safe_redirect_url(next_target):
            return redirect(next_target)
        return redirect(url_for("auth.dashboard"))

    return render_template("verify_2fa.html")


# ---------------------------------------------------------------------------
# Logout (POST + CSRF protected)
# ---------------------------------------------------------------------------


@auth_bp.route("/logout", methods=["POST"])
@login_required
def logout():
    """Securely invalidate session on POST with CSRF protection."""
    user_id = current_user.id
    _log_activity("LOGOUT", success=True, user_id=user_id, details="User logged out")
    clear_authenticated_session()
    flash("You have successfully logged out.", "success")
    return redirect(url_for("auth.login"))


# ---------------------------------------------------------------------------
# Authenticated Dashboard & Security Pages
# ---------------------------------------------------------------------------


@auth_bp.route("/dashboard")
@login_required
def dashboard():
    """Protected user profile dashboard showing security overview cards."""
    recent_events = (
        LoginActivity.query.filter_by(user_id=current_user.id)
        .order_by(LoginActivity.timestamp.desc())
        .limit(5)
        .all()
    )
    unused_recovery_count = RecoveryCode.query.filter_by(
        user_id=current_user.id, used=False
    ).count()

    security_score = 70
    if current_user.two_factor_enabled:
        security_score = 100

    return render_template(
        "dashboard.html",
        recent_events=recent_events,
        unused_recovery_count=unused_recovery_count,
        security_score=security_score,
        session_timeout=current_app.config.get("SESSION_TIMEOUT_MINUTES", 30),
    )


@auth_bp.route("/security-settings")
@login_required
def security_settings():
    """Dedicated Security Settings hub with recommendations and 2FA controls."""
    recent_events = (
        LoginActivity.query.filter_by(user_id=current_user.id)
        .order_by(LoginActivity.timestamp.desc())
        .limit(6)
        .all()
    )
    unused_recovery_count = RecoveryCode.query.filter_by(
        user_id=current_user.id, used=False
    ).count()

    return render_template(
        "security_settings.html",
        recent_events=recent_events,
        unused_recovery_count=unused_recovery_count,
        max_attempts=current_app.config.get("MAX_FAILED_ATTEMPTS", 5),
        lockout_minutes=current_app.config.get("LOCKOUT_MINUTES", 15),
    )


@auth_bp.route("/login-activity")
@login_required
def login_activity():
    """Full login and security event history for the current authenticated user."""
    events = (
        LoginActivity.query.filter_by(user_id=current_user.id)
        .order_by(LoginActivity.timestamp.desc())
        .limit(50)
        .all()
    )
    return render_template("login_activity.html", events=events)


# ---------------------------------------------------------------------------
# Change Password
# ---------------------------------------------------------------------------


@auth_bp.route("/change-password", methods=["GET", "POST"])
@login_required
@limiter.limit("10 per minute", methods=["POST"])
def change_password():
    """Allow authenticated user to securely update their password."""
    if request.method == "POST":
        current_password = request.form.get("current_password", "")
        new_password = request.form.get("new_password", "")
        confirm_new_password = request.form.get("confirm_new_password", "")

        errors: list[str] = []

        if not current_password:
            errors.append("Current password is required.")
        elif not verify_password(current_password, current_user.password_hash):
            errors.append("Current password is incorrect.")
            _log_activity(
                "PASSWORD_CHANGE_FAILED",
                success=False,
                user_id=current_user.id,
                details="Incorrect current password provided",
            )

        ok, pw_errors = validate_password_strength(new_password)
        if not ok:
            errors.extend(pw_errors)

        if new_password != confirm_new_password:
            errors.append("New password and confirmation do not match.")

        if (
            current_password
            and new_password
            and not errors
            and verify_password(new_password, current_user.password_hash)
        ):
            errors.append("New password must be different from your current password.")

        if errors:
            for msg in errors:
                flash(msg, "danger")
            return render_template("change_password.html"), 400

        try:
            user = db.session.get(User, current_user.id)
            user.password_hash = hash_password(new_password)
            # Increment session_version to invalidate other active sessions
            user.session_version += 1
            db.session.commit()

            # Refresh the current user's session with the real User model (not LocalProxy)
            establish_authenticated_session(user, remember=False)
            _log_activity(
                "PASSWORD_CHANGED",
                success=True,
                user_id=user.id,
                details="Password updated; other sessions invalidated",
            )
            flash(
                "Password updated successfully! Any other active sessions have been signed out.",
                "success",
            )
            return redirect(url_for("auth.security_settings"))
        except (ValueError, SQLAlchemyError):
            db.session.rollback()
            flash("Unable to update password right now. Please try again.", "danger")
            return render_template("change_password.html"), 500

    return render_template("change_password.html")


# ---------------------------------------------------------------------------
# Optional Two-Factor Authentication Setup & Disable
# ---------------------------------------------------------------------------


@auth_bp.route("/2fa/setup", methods=["GET", "POST"])
@login_required
def setup_2fa():
    """Enable optional TOTP Two-Factor Authentication with QR code and recovery codes."""
    if current_user.two_factor_enabled:
        flash("Two-Factor Authentication is already enabled on your account.", "info")
        return redirect(url_for("auth.security_settings"))

    # Keep pending setup secret inside the signed session until verified
    pending_secret = session.get("pending_2fa_setup_secret")
    if not pending_secret:
        pending_secret = generate_totp_secret()
        session["pending_2fa_setup_secret"] = pending_secret

    provisioning_uri = get_provisioning_uri(pending_secret, current_user.email)
    qr_code_b64 = generate_qr_code_base64(provisioning_uri)

    if request.method == "POST":
        otp_code = sanitize_text(request.form.get("otp_code"), 20)
        ok, err = validate_otp_code(otp_code)
        if not ok:
            flash(err or "Please enter a valid 6-digit code.", "danger")
            return (
                render_template(
                    "two_factor_setup.html",
                    qr_code_b64=qr_code_b64,
                    manual_secret=pending_secret,
                ),
                400,
            )

        is_valid, matched_step = verify_totp_code(pending_secret, otp_code)
        if not is_valid:
            flash("That 6-digit code did not match. Please check your authenticator app.", "danger")
            return (
                render_template(
                    "two_factor_setup.html",
                    qr_code_b64=qr_code_b64,
                    manual_secret=pending_secret,
                ),
                400,
            )

        # Encrypt TOTP secret before saving to SQLite
        current_user.two_factor_secret = encrypt_totp_secret(pending_secret)
        current_user.two_factor_enabled = True
        current_user.last_totp_timestep = matched_step

        # Replace any old recovery codes and store only bcrypt hashes
        RecoveryCode.query.filter_by(user_id=current_user.id).delete()
        plain_recovery_codes = generate_recovery_codes(count=8)
        for code in plain_recovery_codes:
            db.session.add(
                RecoveryCode(user_id=current_user.id, code_hash=hash_recovery_code(code))
            )

        db.session.commit()
        session.pop("pending_2fa_setup_secret", None)

        _log_activity(
            "2FA_ENABLED",
            success=True,
            user_id=current_user.id,
            details="TOTP 2FA enabled and recovery codes generated",
        )
        flash("Two-Factor Authentication is now enabled! Save your recovery codes below.", "success")
        return render_template(
            "two_factor_setup.html",
            setup_complete=True,
            recovery_codes=plain_recovery_codes,
        )

    return render_template(
        "two_factor_setup.html",
        qr_code_b64=qr_code_b64,
        manual_secret=pending_secret,
    )


@auth_bp.route("/2fa/disable", methods=["POST"])
@login_required
def disable_2fa():
    """Disable 2FA only after reauthenticating with the user's current password."""
    current_password = request.form.get("current_password", "")

    if not current_user.two_factor_enabled:
        flash("Two-Factor Authentication is not currently enabled.", "info")
        return redirect(url_for("auth.security_settings"))

    if not current_password or not verify_password(current_password, current_user.password_hash):
        _log_activity(
            "2FA_DISABLE_FAILED",
            success=False,
            user_id=current_user.id,
            details="Incorrect password when attempting to disable 2FA",
        )
        flash("Incorrect password. Two-Factor Authentication remains enabled.", "danger")
        return redirect(url_for("auth.security_settings"))

    current_user.two_factor_enabled = False
    current_user.two_factor_secret = None
    current_user.last_totp_timestep = None
    RecoveryCode.query.filter_by(user_id=current_user.id).delete()
    db.session.commit()

    _log_activity(
        "2FA_DISABLED",
        success=True,
        user_id=current_user.id,
        details="TOTP 2FA disabled after password reauthentication",
    )
    flash("Two-Factor Authentication has been disabled.", "warning")
    return redirect(url_for("auth.security_settings"))
