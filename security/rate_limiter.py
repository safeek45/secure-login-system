"""
security/rate_limiter.py - Brute-force & rate limiting protection.

Uses Flask-Limiter to restrict repeated authentication requests from the
same IP address, complementing per-account temporary lockouts.
"""

from flask import flash, redirect, render_template, request, url_for
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

limiter = Limiter(
    key_func=get_remote_address,
    default_limits=["200 per day", "60 per hour"],
    storage_uri="memory://",
)


def init_rate_limiter(app) -> None:
    """Configure Flask-Limiter with application settings and 429 error handler."""
    limiter.init_app(app)

    @app.errorhandler(429)
    def handle_rate_limit(error):
        retry_msg = (
            "Too many requests detected. For your security, please wait a moment "
            "before trying again."
        )
        if request.endpoint in ("auth.login", "auth.verify_2fa", "auth.register"):
            flash(retry_msg, "danger")
            template_map = {
                "auth.login": "login.html",
                "auth.verify_2fa": "verify_2fa.html",
                "auth.register": "register.html",
            }
            return (
                render_template(
                    template_map[request.endpoint],
                    rate_limited=True,
                ),
                429,
            )
        return (
            render_template(
                "index.html",
                rate_limit_message=retry_msg,
            ),
            429,
        )
