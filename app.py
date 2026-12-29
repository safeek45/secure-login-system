"""
app.py - Application factory and entry point for Secure Login System.

Run locally with:
    python app.py
Then open:
    http://127.0.0.1:5000
"""

import os
from flask import Flask, flash, redirect, render_template, url_for
from flask_login import LoginManager

from config import DevelopmentConfig, ProductionConfig
from database import db
from database.models import User
from security.csrf import init_csrf
from security.rate_limiter import init_rate_limiter
from security.security_headers import init_security_headers
from auth.session_manager import check_session_timeout
from auth.routes import auth_bp


def create_app(config_class=None) -> Flask:
    """Create and configure the Flask application using the factory pattern."""
    app = Flask(__name__, instance_relative_config=True)

    # Ensure instance folder exists for the SQLite database file
    os.makedirs(app.instance_path, exist_ok=True)

    if config_class is None:
        env = os.environ.get("FLASK_ENV", "development").lower()
        config_class = ProductionConfig if env == "production" else DevelopmentConfig
    app.config.from_object(config_class)

    # Initialize core extensions
    db.init_app(app)
    init_csrf(app)
    init_rate_limiter(app)
    init_security_headers(app)

    # Configure Flask-Login
    login_manager = LoginManager()
    login_manager.init_app(app)
    login_manager.login_view = "auth.login"
    login_manager.login_message = "Please log in to access this protected page."
    login_manager.login_message_category = "warning"
    login_manager.session_protection = "strong"

    @login_manager.user_loader
    def load_user(user_id_token: str):
        """
        Load user and verify session_version matches so changing a password
        invalidates old session cookies automatically.
        """
        if not user_id_token or ":" not in user_id_token:
            return None
        try:
            uid_str, ver_str = user_id_token.split(":", 1)
            user_id = int(uid_str)
            session_version = int(ver_str)
        except (ValueError, TypeError):
            return None

        user = db.session.get(User, user_id)
        if user is None or not user.is_active:
            return None
        if user.session_version != session_version:
            return None
        return user

    # Enforce inactivity session timeout before every request
    @app.before_request
    def enforce_session_timeout():
        return check_session_timeout()

    # Register blueprints
    app.register_blueprint(auth_bp)

    # Friendly error handlers (avoid exposing stack traces or database errors)
    @app.errorhandler(404)
    def page_not_found(error):
        return render_template("index.html", error_notice="The requested page was not found (404)."), 404

    @app.errorhandler(500)
    def internal_error(error):
        db.session.rollback()
        flash("An unexpected error occurred. Please try again later.", "danger")
        return redirect(url_for("auth.index")), 500

    # Automatically create SQLite tables on startup
    with app.app_context():
        db.create_all()

    return app


app = create_app()


if __name__ == "__main__":
    # Debug mode is controlled via config/environment; never enable in production.
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=app.config.get("DEBUG", False),
    )
