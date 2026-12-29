"""Tests for session creation, cookies, protected routes, logout, and open redirects."""

from tests.conftest import extract_csrf_token, login_user_helper, register_user


def test_protected_dashboard_redirects_when_unauthenticated(client):
    resp = client.get("/dashboard", follow_redirects=False)
    assert resp.status_code == 302
    assert "/login" in resp.headers["Location"]


def test_session_cookie_flags_and_logout_invalidation(client):
    register_user(client, username="eve", email="eve@example.com")
    resp = login_user_helper(client, identifier="eve", password="StrongPassword@123", follow_redirects=False)
    assert resp.status_code == 302

    set_cookie = " ".join(resp.headers.getlist("Set-Cookie"))
    assert "HttpOnly" in set_cookie
    assert "SameSite=Lax" in set_cookie

    dash = client.get("/dashboard")
    assert dash.status_code == 200
    assert "no-store" in dash.headers.get("Cache-Control", "")

    # Logout via CSRF-protected POST
    csrf = extract_csrf_token(dash.data)
    logout_resp = client.post("/logout", data={"csrf_token": csrf}, follow_redirects=True)
    assert logout_resp.status_code == 200
    assert b"You have successfully logged out." in logout_resp.data

    # Protected page must be inaccessible after logout
    after = client.get("/dashboard", follow_redirects=False)
    assert after.status_code == 302
    assert "/login" in after.headers["Location"]


def test_open_redirect_prevented(client):
    register_user(client, username="frank", email="frank@example.com")
    login_page = client.get("/login?next=https://evil.example.com")
    csrf = extract_csrf_token(login_page.data)
    resp = client.post(
        "/login",
        data={
            "csrf_token": csrf,
            "identifier": "frank",
            "password": "StrongPassword@123",
            "next": "https://evil.example.com",
        },
        follow_redirects=False,
    )
    assert resp.status_code == 302
    assert "evil.example.com" not in resp.headers.get("Location", "")
    assert "/dashboard" in resp.headers.get("Location", "")
