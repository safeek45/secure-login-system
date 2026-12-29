"""
security/security_headers.py - Secure HTTP response headers.

Adds defense-in-depth headers against clickjacking, MIME-type sniffing,
XSS, referrer leaks, and browser back-button caching of protected pages.
"""

from flask import Response, request


def init_security_headers(app) -> None:
    """Register after_request hook to apply HTTP security headers."""

    @app.after_request
    def apply_security_headers(response: Response) -> Response:
        # Prevent clickjacking by disallowing framing of any page
        response.headers["X-Frame-Options"] = "DENY"

        # Prevent browsers from MIME-sniffing a response away from Content-Type
        response.headers["X-Content-Type-Options"] = "nosniff"

        # Reduce referrer information leaked to external origins
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"

        # Restrict powerful browser features not needed by this app
        response.headers["Permissions-Policy"] = (
            "geolocation=(), microphone=(), camera=(), payment=()"
        )

        # Content Security Policy (allows Bootstrap 5 CDN + Google Fonts + inline data URIs for QR codes)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' https://cdn.jsdelivr.net; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; "
            "font-src 'self' https://cdn.jsdelivr.net https://fonts.gstatic.com; "
            "img-src 'self' data:; "
            "connect-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "form-action 'self';"
        )

        # Enforce HTTPS when served over TLS (e.g., production deployment)
        if request.is_secure:
            response.headers["Strict-Transport-Security"] = (
                "max-age=31536000; includeSubDomains"
            )

        # Prevent browser back-button caching of authenticated/sensitive pages
        if request.endpoint in (
            "auth.dashboard",
            "auth.change_password",
            "auth.security_settings",
            "auth.setup_2fa",
            "auth.verify_2fa",
            "auth.login_activity",
        ):
            response.headers["Cache-Control"] = (
                "no-store, no-cache, must-revalidate, private, max-age=0"
            )
            response.headers["Pragma"] = "no-cache"
            response.headers["Expires"] = "0"

        return response
