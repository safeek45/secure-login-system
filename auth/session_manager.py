"""
auth/session_manager.py - Secure session management & safe redirect helpers.

Handles:
- Session regeneration (defense against session fixation attacks)
- Idle / absolute session timeout enforcement
- Safe redirect URL validation (defense against open redirect attacks)
- Complete session clearing on logout
"""

from datetime import datetime, timezone
from urllib.parse import urlparse, urljoin
from flask import current_app, flash, g, redirect, request, session, url_for
from flask_login import current_user, login_user, logout_user


def _now_ts() -> int:
    return int(datetime.now(timezone.utc).timestamp())


def establish_authenticated_session(user, remember: bool = False) -> None:
    """
    Create a fresh authenticated session after credential (+ optional 2FA) verification.

    Clears any pre-existing session keys first to prevent session fixation attacks,
    then logs the user in and stamps session creation & activity timestamps.
    """
    session.clear()
    g.pop("csrf_token", None)
    session.permanent = True
    login_user(user, remember=remember, fresh=True)
    now = _now_ts()
    session["_auth_created_at"] = now
    session["_last_activity_at"] = now
    session["_session_version"] = user.session_version


def clear_authenticated_session() -> None:
    """Log out the user and completely wipe server/cookie session state."""
    logout_user()
    session.clear()
    g.pop("csrf_token", None)


def check_session_timeout():
    """
    Verify that an authenticated session has not exceeded the configured timeout.
    Called automatically before each request.
    """
    if not current_user.is_authenticated:
        return None

    # Enforce session_version match (invalidates sessions after password change)
    sess_ver = session.get("_session_version")
    if sess_ver is not None and sess_ver != current_user.session_version:
        clear_authenticated_session()
        flash("Your session has been invalidated for security. Please log in again.", "warning")
        return redirect(url_for("auth.login"))

    timeout_minutes = int(current_app.config.get("SESSION_TIMEOUT_MINUTES", 30))
    timeout_seconds = timeout_minutes * 60
    last_activity = session.get("_last_activity_at")
    now = _now_ts()

    if last_activity is None or (now - last_activity) > timeout_seconds:
        clear_authenticated_session()
        flash(
            f"Your session expired after {timeout_minutes} minutes of inactivity. "
            "Please log in again.",
            "warning",
        )
        return redirect(url_for("auth.login"))

    # Slide the inactivity window forward
    session["_last_activity_at"] = now
    return None


def is_safe_redirect_url(target: str | None) -> bool:
    """
    Ensure a redirect target stays strictly on the same host and uses HTTP(S).
    Prevents open-redirect phishing attacks such as ?next=https://evil.example.
    """
    if not target or not isinstance(target, str):
        return False
    ref_url = urlparse(request.host_url)
    test_url = urlparse(urljoin(request.host_url, target))
    return (
        test_url.scheme in ("http", "https")
        and ref_url.netloc == test_url.netloc
        and not target.startswith("//")
    )


def get_safe_next_url(default_endpoint: str = "auth.dashboard") -> str:
    """Return a validated next URL or fall back to the default dashboard endpoint."""
    next_url = request.args.get("next") or request.form.get("next")
    if next_url and is_safe_redirect_url(next_url):
        return next_url
    return url_for(default_endpoint)
