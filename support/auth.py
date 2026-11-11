"""Login, logout, password change, session handling and access-control decorators."""
import functools
import time
from datetime import datetime, timedelta, timezone

from flask import (
    Blueprint, abort, current_app, flash, g, redirect, render_template,
    request, session, url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

from . import audit, security
from .db import get_db, utcnow

bp = Blueprint("auth", __name__)

# Used when the username does not exist, so the response takes about as long
# as for a real user (prevents "is this username real?" timing guesses).
_DUMMY_HASH = generate_password_hash("dummy-password-for-timing-only")

GENERIC_LOGIN_ERROR = "Invalid username or password, or the account is temporarily locked."


@bp.before_app_request
def load_user():
    """Runs before every request: who is this, and is their session still valid?"""
    g.user = None
    user_id = session.get("user_id")
    if user_id is None:
        return None

    # Absolute session limit (on top of the 30-minute idle limit).
    if time.time() - session.get("login_at", 0) > current_app.config["ABSOLUTE_SESSION_SECONDS"]:
        session.clear()
        return None

    user = get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    # Re-checked from the database on EVERY request, so disabling an account or
    # changing a password takes effect immediately (session_version changes).
    if user is None or not user["is_active"] or user["session_version"] != session.get("sv"):
        session.clear()
        return None

    g.user = user
    allowed = ("auth.change_password", "auth.logout", "static")
    if user["must_change_password"] and request.endpoint not in allowed:
        return redirect(url_for("auth.change_password"))
    return None


def login_required(view):
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            return redirect(url_for("auth.login"))
        return view(*args, **kwargs)
    return wrapped


def role_required(*roles):
    """Server-side role check. Hiding a button is NOT security; this is."""
    def decorator(view):
        @functools.wraps(view)
        def wrapped(*args, **kwargs):
            if g.user is None:
                return redirect(url_for("auth.login"))
            if g.user["role"] not in roles:
                audit.log("ACCESS_DENIED", "route", None, f"endpoint={request.endpoint}")
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator


@bp.route("/login", methods=["GET", "POST"])
def login():
    if g.user is not None:
        return redirect(url_for("index"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()[:64]
        password = request.form.get("password", "")[:256]  # cap length: slow hashing is costly
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        now = utcnow()

        if user is None:
            check_password_hash(_DUMMY_HASH, password)
            # The typed username is deliberately NOT logged: people sometimes
            # paste their password into the username box.
            audit.log("LOGIN_FAILED", details="unknown username")
            flash(GENERIC_LOGIN_ERROR, "error")
            return render_template("login.html"), 401

        if user["locked_until"] and user["locked_until"] > now:
            audit.log("LOGIN_BLOCKED", "user", user["id"], "account locked", actor=user)
            flash(GENERIC_LOGIN_ERROR, "error")
            return render_template("login.html"), 401

        if not user["is_active"] or not check_password_hash(user["password_hash"], password):
            attempts = user["failed_attempts"] + 1
            locked_until = None
            if attempts >= current_app.config["MAX_LOGIN_ATTEMPTS"]:
                until = datetime.now(timezone.utc) + timedelta(minutes=current_app.config["LOCKOUT_MINUTES"])
                locked_until = until.strftime("%Y-%m-%d %H:%M:%S")
                attempts = 0
            db.execute("UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
                       (attempts, locked_until, user["id"]))
            audit.log("LOGIN_FAILED" if not locked_until else "ACCOUNT_LOCKED",
                      "user", user["id"], "bad credentials or disabled", actor=user)
            flash(GENERIC_LOGIN_ERROR, "error")
            return render_template("login.html"), 401

        # Success. session.clear() throws away anything set before login
        # (including the old CSRF token) -> protects against session fixation.
        session.clear()
        session["user_id"] = user["id"]
        session["sv"] = user["session_version"]
        session["login_at"] = time.time()
        session.permanent = True
        db.execute("UPDATE users SET failed_attempts = 0, locked_until = NULL, last_login_at = ? WHERE id = ?",
                   (now, user["id"]))
        audit.log("LOGIN_SUCCESS", "user", user["id"], actor=user)
        return redirect(url_for("index"))

    return render_template("login.html")


@bp.route("/logout", methods=["POST"])
@login_required
def logout():
    audit.log("LOGOUT", "user", g.user["id"])
    session.clear()
    flash("You have been logged out.", "ok")
    return redirect(url_for("auth.login"))


@bp.route("/change-password", methods=["GET", "POST"])
@login_required
def change_password():
    if request.method == "POST":
        current = request.form.get("current_password", "")
        new = request.form.get("new_password", "")
        confirm = request.form.get("confirm_password", "")
        errors = []
        if not check_password_hash(g.user["password_hash"], current):
            errors.append("Your current password is not correct.")
        if new != confirm:
            errors.append("The new passwords do not match.")
        if new == current:
            errors.append("The new password must be different from the current one.")
        errors += security.validate_password(new, g.user["username"])
        if errors:
            for e in errors:
                flash(e, "error")
            return render_template("change_password.html"), 400

        db = get_db()
        new_version = g.user["session_version"] + 1
        db.execute(
            "UPDATE users SET password_hash = ?, must_change_password = 0, session_version = ? WHERE id = ?",
            (generate_password_hash(new), new_version, g.user["id"]),
        )
        audit.log("PASSWORD_CHANGED", "user", g.user["id"])
        session["sv"] = new_version  # keep THIS browser logged in; all others are logged out
        flash("Password updated. Any other signed-in devices have been logged out.", "ok")
        return redirect(url_for("index"))

    return render_template("change_password.html")
