"""Tests for registration, login, duplicate checks, validation, and password change."""

from database.models import User
from tests.conftest import extract_csrf_token, login_user_helper, register_user


def test_successful_registration_and_hashed_storage(app, client):
    resp = register_user(client)
    assert resp.status_code == 200
    assert b"Account created successfully" in resp.data

    with app.app_context():
        user = User.query.filter_by(username="testuser").first()
        assert user is not None
        assert user.password_hash != "StrongPassword@123"
        assert user.password_hash.startswith(("$2b$", "$2a$"))


def test_duplicate_username_rejected(client):
    register_user(client, username="alice", email="alice1@example.com")
    resp = register_user(client, username="alice", email="alice2@example.com")
    assert resp.status_code == 400
    assert b"username is already taken" in resp.data


def test_duplicate_email_rejected(client):
    register_user(client, username="alice1", email="shared@example.com")
    resp = register_user(client, username="alice2", email="shared@example.com")
    assert resp.status_code == 400
    assert b"email address already exists" in resp.data


def test_invalid_email_and_weak_password_rejected(client):
    resp_email = register_user(client, email="not-an-email")
    assert resp_email.status_code == 400
    assert b"valid email address" in resp_email.data

    resp_weak = register_user(client, username="weakuser", email="weak@example.com", password="weak")
    assert resp_weak.status_code == 400
    assert b"at least 10 characters" in resp_weak.data


def test_login_success_by_username_and_email(client):
    register_user(client, username="bobuser", email="bob@example.com")

    resp1 = login_user_helper(client, identifier="bobuser", password="StrongPassword@123")
    assert resp1.status_code == 200
    assert b"Welcome, Test Student!" in resp1.data

    # Log out cleanly via POST + CSRF
    csrf = extract_csrf_token(resp1.data)
    client.post("/logout", data={"csrf_token": csrf}, follow_redirects=True)

    # Log in using email address
    resp2 = login_user_helper(client, identifier="bob@example.com", password="StrongPassword@123")
    assert resp2.status_code == 200
    assert b"Welcome, Test Student!" in resp2.data


def test_incorrect_password_returns_generic_error(client):
    register_user(client, username="charlie", email="charlie@example.com")
    resp_wrong_pw = login_user_helper(client, identifier="charlie", password="WrongPassword@999")
    resp_unknown = login_user_helper(client, identifier="doesnotexist", password="WrongPassword@999")

    assert resp_wrong_pw.status_code == 401
    assert resp_unknown.status_code == 401
    assert b"Invalid username or password." in resp_wrong_pw.data
    assert b"Invalid username or password." in resp_unknown.data


def test_change_password_workflow(client):
    register_user(client, username="dana", email="dana@example.com", password="OldPassword@123")
    login_user_helper(client, identifier="dana", password="OldPassword@123")

    cp_page = client.get("/change-password")
    csrf = extract_csrf_token(cp_page.data)
    resp = client.post(
        "/change-password",
        data={
            "csrf_token": csrf,
            "current_password": "OldPassword@123",
            "new_password": "NewPassword@456",
            "confirm_new_password": "NewPassword@456",
        },
        follow_redirects=True,
    )
    assert resp.status_code == 200
    assert b"Password updated successfully" in resp.data

    # Logout and verify old password fails while new password succeeds
    csrf = extract_csrf_token(resp.data)
    client.post("/logout", data={"csrf_token": csrf}, follow_redirects=True)

    assert login_user_helper(client, identifier="dana", password="OldPassword@123").status_code == 401
    assert b"Welcome, Test Student!" in login_user_helper(client, identifier="dana", password="NewPassword@456").data
