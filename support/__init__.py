"""Application factory: builds and configures the Flask app."""
import os
import secrets
from datetime import timedelta

from flask import Flask, g, redirect, render_template, url_for
from werkzeug.middleware.proxy_fix import ProxyFix

from . import audit, auth, cases, crypto, db, security, views
from .constants import CATEGORIES, STATUSES


def _load_secret_key(instance_path):
    """Use SECRET_KEY from the environment, else create one once and keep it
    in instance/secret_key (never committed to GitHub; see .gitignore)."""
    env_key = os.environ.get("SECRET_KEY")
    if env_key:
        return env_key
    path = os.path.join(instance_path, "secret_key")
    if not os.path.exists(path):
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(secrets.token_hex(32))
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    with open(path, encoding="utf-8") as fh:
        return fh.read().strip()


def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True)
    os.makedirs(app.instance_path, exist_ok=True)

    secure_cookie = os.environ.get("COOKIE_SECURE", "0") == "1"
    app.config.update(
        DATABASE=os.path.join(app.instance_path, "support.db"),
        UPLOAD_FOLDER=os.path.join(app.instance_path, "uploads"),
        MAX_CONTENT_LENGTH=6 * 1024 * 1024,           # hard cap on any request body
        SESSION_COOKIE_HTTPONLY=True,                 # JavaScript cannot read the cookie
        SESSION_COOKIE_SAMESITE="Lax",                # extra CSRF protection
        SESSION_COOKIE_SECURE=secure_cookie,          # set COOKIE_SECURE=1 when using HTTPS
        COOKIE_SECURE_ENABLED=secure_cookie,
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),   # idle timeout
        ABSOLUTE_SESSION_SECONDS=8 * 60 * 60,         # maximum session age
        MAX_LOGIN_ATTEMPTS=5,
        LOCKOUT_MINUTES=15,
    )
    if test_config:
        app.config.update(test_config)
    # The audit trail is a separate database file, kept next to the main one
    # unless a different place is configured (for example write-once storage).
    app.config.setdefault("AUDIT_DATABASE", os.environ.get("AUDIT_DATABASE") or os.path.join(
        os.path.dirname(app.config["DATABASE"]) or ".", "audit.db"))
    app.config["SECRET_KEY"] = app.config.get("SECRET_KEY") or _load_secret_key(app.instance_path)

    # Behind a reverse proxy (Nginx, Caddy) set TRUST_PROXY=1 so the app sees the
    # real client IP (for the audit log) and that the request came over HTTPS.
    # Only ONE proxy hop is trusted. Leave it off when the app is reached
    # directly, otherwise a client could fake its IP with an X-Forwarded-For header.
    if os.environ.get("TRUST_PROXY", "0") == "1" or app.config.get("TRUST_PROXY"):
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

    crypto.init_app(app)  # loads the data encryption key (separate from SECRET_KEY)
    db.init_app(app)
    with app.app_context():
        db.init_db()  # creates tables if they do not exist yet
        # Upgrade older databases: encrypt any sensitive value still in plain text.
        crypto.encrypt_existing_data(db.get_db(), app.config["UPLOAD_FOLDER"])

    app.before_request(security.csrf_protect)
    app.after_request(security.add_security_headers)
    app.register_blueprint(auth.bp)
    app.register_blueprint(views.bp)
    app.register_blueprint(cases.bp)

    @app.context_processor
    def inject_helpers():
        return {"csrf_token": security.csrf_token, "CATEGORIES": CATEGORIES, "STATUSES": STATUSES}

    @app.template_filter("initials")
    def initials(name):
        parts = [w for w in str(name).replace("-", " ").split() if w]
        return ("".join(w[0] for w in (parts[:2] if len(parts) > 1 else parts[:1]))).upper() or "?"

    @app.template_filter("avatar_class")
    def avatar_class(name):
        return "av-%d" % (sum(ord(c) for c in str(name)) % 8)

    @app.template_filter("greeting_name")
    def greeting_name(name):
        return str(name).split()[0] if str(name).split() else str(name)

    @app.template_filter("slug")
    def slug(value):
        return str(value).lower().replace(" ", "-")

    @app.route("/")
    def index():
        if g.user is None:
            return redirect(url_for("auth.login"))
        role = g.user["role"]
        return redirect(url_for({"student": "views.student_dashboard",
                                 "officer": "views.officer_dashboard",
                                 "admin": "views.admin_dashboard"}[role]))

    # Friendly error pages. They never show stack traces or file paths.
    messages = {
        400: ("Request could not be verified", "Your form expired or was invalid. Go back, refresh the page and try again."),
        403: ("Access denied", "You do not have permission to open this page."),
        404: ("Page not found", "That page does not exist, or you do not have access to it."),
        413: ("File too large", "The upload was larger than the 5 MB limit."),
        500: ("Something went wrong", "An unexpected error occurred. It has not exposed any of your data."),
    }

    def make_handler(code):
        def handler(_err):
            title, text = messages[code]
            return render_template("error.html", code=code, title=title, text=text), code
        return handler

    for code in messages:
        app.register_error_handler(code, make_handler(code))

    return app
