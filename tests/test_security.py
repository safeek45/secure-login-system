"""Security tests: SQL injection, CSRF protection, security headers, and rate limiting."""

from tests.conftest import extract_csrf_token, login_user_helper, register_user


def test_sql_injection_payloads_blocked(client):
    register_user(client, username="adminuser", email="admin@example.com")

    sqli_payloads = [
        "' OR '1'='1",
        "admin' --",
        "' OR 1=1 --",
        "adminuser' OR 'a'='a",
    ]
    for payload in sqli_payloads:
        resp = login_user_helper(client, identifier=payload, password="' OR '1'='1")
        assert resp.status_code == 401
        assert b"Invalid username or password." in resp.data
        assert b"Welcome," not in resp.data


def test_csrf_protection_blocks_forged_posts(client):
    # POST to /register without CSRF token must fail
    resp_reg = client.post(
        "/register",
        data={"full_name": "Evil", "username": "eviluser", "email": "evil@example.com"},
    )
    assert resp_reg.status_code == 400

    # POST to /login without CSRF token must fail
    resp_login = client.post("/login", data={"identifier": "eviluser", "password": "Password@123"})
    assert resp_login.status_code == 400


def test_security_headers_present(client):
    resp = client.get("/")
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert "Content-Security-Policy" in resp.headers
    assert resp.headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"


def test_account_lockout_after_repeated_failures(client):
    register_user(client, username="victim", email="victim@example.com")

    # 5 failed attempts should trigger temporary lockout (MAX_FAILED_ATTEMPTS=5)
    for _ in range(5):
        resp = login_user_helper(client, identifier="victim", password="WrongPassword@999")
        assert resp.status_code == 401

    locked_resp = login_user_helper(client, identifier="victim", password="StrongPassword@123")
    assert locked_resp.status_code == 429
    assert b"temporarily locked" in locked_resp.data


def test_rate_limiter_blocks_login_flood(client):
    get_resp = client.get("/login")
    csrf = extract_csrf_token(get_resp.data)

    statuses = []
    for _ in range(18):
        r = client.post(
            "/login",
            data={"csrf_token": csrf, "identifier": "nobody", "password": "WrongPassword@123"},
        )
        statuses.append(r.status_code)

    assert 429 in statuses
