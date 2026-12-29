"""Tests for optional TOTP Two-Factor Authentication setup, verify, replay block, and disable."""

import re
import pyotp
from database.models import RecoveryCode, User
from tests.conftest import extract_csrf_token, login_user_helper, register_user


def _extract_manual_secret(html_bytes: bytes) -> str:
    text = html_bytes.decode("utf-8", errors="ignore")
    match = re.search(r"sls-secret-box[^>]*>\s*([A-Z2-7]+)\s*<", text)
    assert match, "TOTP secret not found on 2FA setup page"
    return match.group(1)


def test_two_factor_setup_login_replay_protection_and_disable(app, client):
    register_user(client, username="totpuser", email="totp@example.com")
    login_user_helper(client, identifier="totpuser", password="StrongPassword@123")

    # Open 2FA setup page and extract secret
    setup_page = client.get("/2fa/setup")
    assert setup_page.status_code == 200
    secret = _extract_manual_secret(setup_page.data)
    csrf = extract_csrf_token(setup_page.data)

    # Verify with valid TOTP code
    totp = pyotp.TOTP(secret)
    code = totp.now()
    enable_resp = client.post(
        "/2fa/setup",
        data={"csrf_token": csrf, "otp_code": code},
        follow_redirects=True,
    )
    assert enable_resp.status_code == 200
    assert b"2FA Enabled Successfully!" in enable_resp.data

    # Confirm secret is encrypted at rest and recovery codes are hashed
    with app.app_context():
        user = User.query.filter_by(username="totpuser").first()
        assert user.two_factor_enabled is True
        assert user.two_factor_secret != secret
        codes = RecoveryCode.query.filter_by(user_id=user.id).all()
        assert len(codes) == 8
        assert all(c.code_hash.startswith(("$2b$", "$2a$")) for c in codes)

    # Logout and log in again -> should redirect to /verify-2fa
    logout_csrf = extract_csrf_token(enable_resp.data)
    client.post("/logout", data={"csrf_token": logout_csrf}, follow_redirects=True)

    step1 = login_user_helper(
        client, identifier="totpuser", password="StrongPassword@123", follow_redirects=False
    )
    assert step1.status_code == 302
    assert "/verify-2fa" in step1.headers["Location"]

    # Replaying the exact same OTP from setup must be rejected
    verify_page = client.get("/verify-2fa")
    v_csrf = extract_csrf_token(verify_page.data)
    replay_resp = client.post(
        "/verify-2fa",
        data={"csrf_token": v_csrf, "otp_code": code},
        follow_redirects=True,
    )
    assert replay_resp.status_code == 401
    assert b"already used" in replay_resp.data

    # Using a fresh future-step OTP succeeds? Test by resetting last_totp_timestep
    with app.app_context():
        user = User.query.filter_by(username="totpuser").first()
        user.last_totp_timestep = None
        from database import db
        db.session.commit()

    ok_resp = client.post(
        "/verify-2fa",
        data={"csrf_token": v_csrf, "otp_code": totp.now()},
        follow_redirects=True,
    )
    assert ok_resp.status_code == 200
    assert b"Welcome, Test Student!" in ok_resp.data

    # Disable 2FA requires password reauthentication
    settings_page = client.get("/security-settings")
    s_csrf = extract_csrf_token(settings_page.data)
    bad_disable = client.post(
        "/2fa/disable",
        data={"csrf_token": s_csrf, "current_password": "WrongPassword@999"},
        follow_redirects=True,
    )
    assert bad_disable.status_code == 200
    assert b"remains enabled" in bad_disable.data

    good_disable = client.post(
        "/2fa/disable",
        data={"csrf_token": s_csrf, "current_password": "StrongPassword@123"},
        follow_redirects=True,
    )
    assert good_disable.status_code == 200
    assert b"has been disabled" in good_disable.data
