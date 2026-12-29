"""
security/csrf.py - Cross-Site Request Forgery (CSRF) protection.

Uses Flask-WTF CSRFProtect to attach and verify unpredictable tokens
on all state-changing requests (POST, PUT, PATCH, DELETE).
"""

from flask_wtf.csrf import CSRFProtect, CSRFError
from flask import flash, render_template

csrf = CSRFProtect()


def init_csrf(app) -> None:
    """Attach CSRF protection and a friendly error handler to the Flask app."""
    csrf.init_app(app)

    @app.errorhandler(CSRFError)
    def handle_csrf_error(error):
        flash(
            "Security verification failed (invalid or expired CSRF token). "
            "Please refresh the page and try again.",
            "danger",
        )
        return render_template("login.html"), 400
