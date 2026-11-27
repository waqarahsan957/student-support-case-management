"""Shared test setup. Each test gets a brand-new temporary database."""
import os
import sys

import pytest
from cryptography.fernet import Fernet
from werkzeug.security import generate_password_hash

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from support import create_app  # noqa: E402
from support import crypto  # noqa: E402
from support.db import get_db, utcnow  # noqa: E402

PASSWORD = "Correct-Horse-Battery-9"

# Pre-computed once: hashing is deliberately slow, so we reuse it in tests.
_HASH = generate_password_hash(PASSWORD)


@pytest.fixture()
def app(tmp_path):
    app = create_app({
        "TESTING": True,
        "SECRET_KEY": "test-secret-key",
        "DATA_ENCRYPTION_KEY": Fernet.generate_key(),   # throwaway key per test
        "DATABASE": str(tmp_path / "test.db"),
        "UPLOAD_FOLDER": str(tmp_path / "uploads"),
        "SESSION_COOKIE_SECURE": False,
    })
    with app.app_context():
        db = get_db()
        users = [
            ("admin1", "Ada Admin", "admin", None, None),
            ("officer1", "Olly Officer", "officer", None, None),
            ("officer2", "Opal Officer", "officer", None, None),
            ("student1", "Sara Student", "student", "S0000001", "BSc CS"),
            ("student2", "Sam Student", "student", "S0000002", "BA Law"),
        ]
        for username, name, role, sid, course in users:
            db.execute(
                "INSERT INTO users (username, full_name, email, password_hash, role, student_id, course, "
                "must_change_password, created_at) VALUES (?,?,?,?,?,?,?,0,?)",
                (username, name, f"{username}@uni.example", _HASH, role, sid, course, utcnow()))
        db.commit()
    return app


@pytest.fixture()
def make_client(app):
    def _make():
        return app.test_client()
    return _make


def uid(app, username):
    with app.app_context():
        return get_db().execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()["id"]


def token(client):
    """Fetch a page so the session has a CSRF token, then return it."""
    client.get("/login")
    with client.session_transaction() as s:
        return s["_csrf"]


def login(client, username, password=PASSWORD):
    t = token(client)
    return client.post("/login", data={"username": username, "password": password, "csrf_token": t})


def post(client, url, data=None, **kwargs):
    """POST with a valid CSRF token taken from the current session."""
    with client.session_transaction() as s:
        t = s.get("_csrf")
    if t is None:
        # Logged in but no page rendered yet: load one so a token is created.
        client.get("/", follow_redirects=True)
        with client.session_transaction() as s:
            t = s.get("_csrf")
    if t is None:
        t = token(client)
    payload = dict(data or {})
    payload["csrf_token"] = t
    return client.post(url, data=payload, **kwargs)


def make_case(app, student="student1", officer=None, status="New", subject="Test subject",
              description="A description that is long enough.", category="Academic"):
    with app.app_context():
        db = get_db()
        cur = db.execute(
            "INSERT INTO cases (student_user_id, category, subject, description, status, "
            "assigned_officer_id, submitted_at, updated_at) VALUES (?,?,?,?,?,?,?,?)",
            (uid(app, student), category, crypto.encrypt_text(subject), crypto.encrypt_text(description), status,
             uid(app, officer) if officer else None, utcnow(), utcnow()))
        db.commit()
        return cur.lastrowid


@pytest.fixture()
def helpers():
    class H:
        pass
    h = H()
    h.uid, h.token, h.login, h.post, h.make_case = uid, token, login, post, make_case
    h.PASSWORD = PASSWORD
    return h
