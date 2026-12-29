"""Shared pytest fixtures for Secure Login System tests."""

import re
import pytest
from app import create_app
from config import TestingConfig
from database import db
from security.rate_limiter import limiter


@pytest.fixture
def app():
    """Create a fresh Flask app backed by an isolated in-memory SQLite database."""
    application = create_app(TestingConfig)
    with application.app_context():
        db.create_all()
        # Reset in-memory rate-limit counters between tests
        try:
            limiter.reset()
        except Exception:
            pass
        yield application
        db.session.remove()
        db.drop_all()


@pytest.fixture
def client(app):
    """Return a Flask test client."""
    return app.test_client()


def extract_csrf_token(html_bytes: bytes) -> str:
    """Extract the hidden csrf_token value from a rendered HTML form."""
    text = html_bytes.decode("utf-8", errors="ignore")
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', text)
    assert match, "CSRF token not found in form HTML"
    return match.group(1)


def register_user(
    client,
    full_name="Test Student",
    username="testuser",
    email="testuser@example.com",
    password="StrongPassword@123",
    confirm_password=None,
):
    """Helper to register a user through the real /register form with CSRF token."""
    get_resp = client.get("/register")
    csrf = extract_csrf_token(get_resp.data)
    return client.post(
        "/register",
        data={
            "csrf_token": csrf,
            "full_name": full_name,
            "username": username,
            "email": email,
            "password": password,
            "confirm_password": confirm_password if confirm_password is not None else password,
        },
        follow_redirects=True,
    )


def login_user_helper(client, identifier="testuser", password="StrongPassword@123", follow_redirects=True):
    """Helper to log in through the real /login form with CSRF token."""
    get_resp = client.get("/login")
    csrf = extract_csrf_token(get_resp.data)
    return client.post(
        "/login",
        data={
            "csrf_token": csrf,
            "identifier": identifier,
            "password": password,
        },
        follow_redirects=follow_redirects,
    )
