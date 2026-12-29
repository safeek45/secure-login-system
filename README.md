# Secure Login System

> **"Your security starts with secure authentication."**

A complete, fully functional, beginner-friendly authentication web application built with **Python, Flask, SQLAlchemy ORM, bcrypt, Flask-WTF, Flask-Limiter, and PyOTP**. Designed for college cybersecurity mini project submission, live demonstration, and viva examination.

---

## 1. Project Introduction & Problem Statement

Authentication is the first line of defense in every web application. Poorly implemented login systems frequently suffer from OWASP Top 10 vulnerabilities such as:

- Storing passwords in plain text or using fast, insecure hashes (MD5, SHA-1, plain SHA-256).
- SQL Injection through unsafe string concatenation.
- Session fixation, missing cookie flags, and unprotected logout links.
- Brute-force and credential-stuffing attacks without rate limiting.
- Cross-Site Request Forgery (CSRF) on sensitive state-changing forms.

This project demonstrates how to defend against these threats using clean, modular Python code and established security libraries rather than custom cryptography.

---

## 2. Features

- **User Registration** with strict server-side & client-side validation, duplicate prevention, password visibility toggle, and real-time password strength meter.
- **Secure Login** accepting username or email with generic error messages (`"Invalid username or password."`) to prevent user enumeration.
- **Salted bcrypt Password Hashing** (`hash_password()` / `verify_password()`), never storing plain-text passwords.
- **SQL Injection Protection** using SQLAlchemy ORM parameterized queries exclusively.
- **Secure Session Management** (`HttpOnly`, `SameSite=Lax`, session regeneration on login, inactivity timeout, `session_version` invalidation on password change).
- **CSRF-Protected POST Logout** with anti-caching HTTP headers (`Cache-Control: no-store`).
- **Brute-Force Protection** combining **Flask-Limiter** IP rate limiting and temporary per-account lockouts.
- **Optional Two-Factor Authentication (TOTP)** using **PyOTP** & **QRCode** with Fernet-encrypted secrets at rest, replay protection, and bcrypt-hashed one-time recovery codes.
- **Change Password** requiring current password verification and invalidating other active sessions.
- **Dashboard, Security Settings & Login Activity Audit Log** (passwords are never logged).
- **Security Response Headers** (`X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy`, `Referrer-Policy`, `Permissions-Policy`).
- **Automated Pytest Suite** using an isolated in-memory SQLite database.

---

## 3. Technology Stack

| Layer | Technologies |
| --- | --- |
| **Frontend** | HTML5, CSS3, JavaScript, Bootstrap 5, Bootstrap Icons, Jinja2 |
| **Backend** | Python 3, Flask |
| **Database** | SQLite, SQLAlchemy ORM (Flask-SQLAlchemy) |
| **Security** | bcrypt, Flask-WTF (CSRF), Flask-Login, Flask-Limiter, PyOTP, QRCode, Cryptography (Fernet), python-dotenv |
| **Testing** | Pytest, Flask Test Client |

---

## 4. Key Security Concepts (Viva-Ready Summary)

1. **Why bcrypt instead of Encryption, MD5, or SHA-256?**
   - **Hashing vs. Encryption:** Encryption is *two-way* (can be decrypted with a key). Password hashing is *one-way* (irreversible). Passwords must always be **hashed**.
   - `bcrypt` automatically generates a **unique random salt** per password (defeating rainbow tables) and uses an adaptive work factor (`BCRYPT_ROUNDS=12`) to make brute-force guessing intentionally slow.

2. **How is SQL Injection prevented?**
   - All queries use **SQLAlchemy ORM** with parameterized statements. Inputs like `' OR '1'='1` are safely bound as plain text data and never executed as SQL commands.

3. **How are Sessions protected?**
   - Session cookies set `HttpOnly=True` (protects against JavaScript/XSS theft) and `SameSite=Lax` (helps prevent CSRF).
   - `session.clear()` runs before `login_user()` to prevent **session fixation**.
   - Changing a password increments `session_version`, automatically invalidating older session cookies.

4. **How does Optional TOTP 2FA work?**
   - Compatible with Google Authenticator and Microsoft Authenticator (RFC 6238).
   - The Base32 secret is **encrypted at rest with Fernet** before being stored in SQLite.
   - `last_totp_timestep` prevents replaying the same 6-digit code within the same time window.
   - Eight one-time recovery codes are generated during setup and stored solely as **bcrypt hashes**.

---

## 5. Database Design

- **`users`**: `id`, `full_name`, `username`, `email`, `password_hash`, `created_at`, `is_active`, `last_login`, `failed_login_attempts`, `locked_until`, `session_version`, `two_factor_enabled`, `two_factor_secret` (Fernet encrypted), `last_totp_timestep`
- **`login_activity`**: `id`, `user_id` (nullable for unknown failed attempts), `event_type`, `timestamp`, `source_ip`, `success_status`, `details`
- **`recovery_codes`**: `id`, `user_id`, `code_hash` (bcrypt), `used`, `used_at`, `created_at`

Tables are created automatically when `app.py` starts.

---

## 6. Project Folder Structure

```text
secure-login-system/
├── app.py                     # Application factory & entry point
├── config.py                  # Environment-based configuration classes
├── requirements.txt           # Project dependencies
├── .env.example               # Placeholder environment variables
├── .gitignore
├── README.md
├── database/
│   ├── __init__.py            # SQLAlchemy db instance
│   └── models.py              # User, LoginActivity, RecoveryCode ORM models
├── auth/
│   ├── __init__.py
│   ├── routes.py              # All authentication, dashboard & 2FA routes
│   ├── validators.py          # Server-side input & password validation
│   ├── password_manager.py    # hash_password() & verify_password()
│   ├── session_manager.py     # Timeout, regeneration & safe redirects
│   └── two_factor.py          # TOTP, QR code, Fernet & recovery codes
├── security/
│   ├── __init__.py
│   ├── csrf.py                # Flask-WTF CSRF protection
│   ├── rate_limiter.py        # Flask-Limiter brute-force protection
│   └── security_headers.py    # CSP, X-Frame-Options, nosniff, no-store
├── templates/                 # Jinja2 templates (11 pages)
├── static/
│   ├── css/style.css          # Dark navy cybersecurity theme
│   ├── js/script.js           # Visibility toggle & strength meter
│   └── images/
└── tests/
    ├── conftest.py
    ├── test_auth.py
    ├── test_password.py
    ├── test_security.py
    ├── test_sessions.py
    └── test_two_factor.py
```

---

## 7. Installation & Running Locally

### Windows (PowerShell)

```powershell
cd secure-login-system
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
python app.py
```

### Linux / macOS

```bash
cd secure-login-system
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
python3 app.py
```

Open your browser at: **http://127.0.0.1:5000**

> **Note:** For local development, if `SECRET_KEY` in `.env` is left as the placeholder, `config.py` safely generates an ephemeral random key automatically. For production deployment, set strong random values for `SECRET_KEY` and `TOTP_ENCRYPTION_KEY`, set `FLASK_ENV=production`, and serve over HTTPS so `SESSION_COOKIE_SECURE=True` is enforced.

---

## 8. Running Automated Tests

```bash
python -m pytest -v
```

Tests run against an isolated in-memory SQLite database (`TestingConfig`) and verify registration, login, duplicate checks, bcrypt hashing/verification, SQL injection resistance, CSRF protection, security headers, account lockout, rate limiting, session flags, logout invalidation, open-redirect blocking, password change, and TOTP 2FA (setup, replay protection, and disable).

---

## 9. 2FA Setup Instructions

1. Register and log in to your account.
2. Open **Security** → **Enable 2FA**.
3. Scan the QR code using Google Authenticator or Microsoft Authenticator (or enter the manual key).
4. Enter the 6-digit code shown in the app and click **Verify & Enable 2FA**.
5. Save your 8 one-time recovery codes in a safe place.

---

## 10. Security Limitations & Future Enhancements

**Current Limitations (for college mini-project scope):**
- Uses SQLite and in-memory rate-limit storage (`memory://`), suited for single-process local demos.
- No email server integration for password reset links or email verification.

**Future Enhancements:**
- Migrate to PostgreSQL and Redis-backed Flask-Limiter for distributed production deployment.
- Add email verification and signed time-limited password reset tokens.
- Add WebAuthn / Passkey support alongside TOTP 2FA.
- Add an Admin security analytics view with role-based access control (RBAC).

---

## 11. Conclusion

The **Secure Login System** provides a clean, working, defense-in-depth implementation of modern web authentication suitable for academic demonstration, security learning, and extension into production systems.
