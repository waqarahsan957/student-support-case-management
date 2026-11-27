"""Deployment settings (STRIDE: Spoofing, Repudiation, Information disclosure)."""
import pytest
from cryptography.fernet import Fernet

from support import create_app
from support.db import get_db

pytestmark = pytest.mark.integration


def _app(tmp_path, **extra):
    cfg = {"TESTING": True, "SECRET_KEY": "k", "DATABASE": str(tmp_path / "s.db"),
           "UPLOAD_FOLDER": str(tmp_path / "up"), "DATA_ENCRYPTION_KEY": Fernet.generate_key()}
    cfg.update(extra)
    return create_app(cfg)


def _last_ip(app):
    with app.app_context():
        return get_db().execute(
            "SELECT ip_address FROM audit.audit_log ORDER BY id DESC LIMIT 1").fetchone()[0]


def _failed_login(app, headers):
    c = app.test_client()
    c.get("/login")
    with c.session_transaction() as s:
        tok = s["_csrf"]
    c.post("/login", data={"username": "nobody", "password": "x" * 12, "csrf_token": tok},
           headers=headers, environ_base={"REMOTE_ADDR": "10.0.0.5"})


def test_forwarded_ip_is_ignored_by_default(tmp_path):
    """Without a trusted proxy, a client must not be able to fake its IP."""
    app = _app(tmp_path)
    _failed_login(app, {"X-Forwarded-For": "1.2.3.4"})
    assert _last_ip(app) == "10.0.0.5"


def test_trusted_proxy_passes_on_the_real_client_ip(tmp_path):
    app = _app(tmp_path, TRUST_PROXY=True)
    _failed_login(app, {"X-Forwarded-For": "203.0.113.7"})
    assert _last_ip(app) == "203.0.113.7"


def test_trusted_proxy_reports_https(tmp_path):
    app = _app(tmp_path, TRUST_PROXY=True)
    seen = {}

    @app.route("/_scheme")
    def scheme():
        from flask import request
        seen["scheme"] = request.scheme
        return "ok"

    app.test_client().get("/_scheme", headers={"X-Forwarded-Proto": "https"})
    assert seen["scheme"] == "https"


def test_secure_cookie_and_hsts_when_https_is_switched_on(tmp_path, monkeypatch):
    monkeypatch.setenv("COOKIE_SECURE", "1")
    app = _app(tmp_path)
    assert app.config["SESSION_COOKIE_SECURE"] is True
    r = app.test_client().get("/login")
    assert "max-age=31536000" in r.headers["Strict-Transport-Security"]


def test_database_files_are_private_to_the_app_user(tmp_path):
    import os
    import stat
    app = _app(tmp_path)
    if os.name != "posix":
        pytest.skip("file permission bits are POSIX only")
    for path in (app.config["DATABASE"], app.config["AUDIT_DATABASE"]):
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
