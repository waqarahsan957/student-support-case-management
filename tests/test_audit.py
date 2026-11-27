"""Audit trail tests (STRIDE: Repudiation, Tampering)."""
import sqlite3

import pytest

from support import audit
from support.db import get_db

pytestmark = pytest.mark.integration


def _open_audit_file_as_attacker(app):
    """Simulate someone with direct access to audit.db (not through the app).
    They can remove the append-only triggers; the hash chain must still
    reveal what they changed."""
    conn = sqlite3.connect(app.config["AUDIT_DATABASE"])
    conn.execute("DROP TRIGGER audit_log_no_update")
    conn.execute("DROP TRIGGER audit_log_no_delete")
    return conn


def _actions(app):
    with app.app_context():
        return [r["action"] for r in get_db().execute("SELECT action FROM audit_log ORDER BY id")]


def test_key_actions_are_logged(app, make_client, helpers):
    case_id = helpers.make_case(app, student="student1", officer="officer1")
    stu, off = make_client(), make_client()
    helpers.login(stu, "student1")
    helpers.login(off, "officer1")
    helpers.post(off, f"/case/{case_id}/status", {"status": "In Progress"})
    helpers.post(off, f"/case/{case_id}/note", {"note": "Called the student."})
    helpers.post(stu, f"/case/{case_id}/message", {"body": "Thank you."})
    seen = _actions(app)
    for expected in ["LOGIN_SUCCESS", "STATUS_CHANGED", "NOTE_ADDED", "MESSAGE_SENT", "CASE_VIEWED"]:
        if expected == "CASE_VIEWED":
            off.get(f"/case/{case_id}")
            seen = _actions(app)
        assert expected in seen, expected


def test_failed_login_is_logged_without_the_typed_username(app, make_client, helpers):
    c = make_client()
    helpers.login(c, "my-secret-typed-text", "whatever")
    with app.app_context():
        rows = get_db().execute("SELECT * FROM audit_log WHERE action='LOGIN_FAILED'").fetchall()
        assert len(rows) == 1
        assert "my-secret-typed-text" not in str(dict(rows[0]))


def test_audit_never_contains_sensitive_content(app, make_client, helpers):
    case_id = helpers.make_case(app, student="student1", officer="officer1")
    off = make_client()
    helpers.login(off, "officer1")
    helpers.post(off, f"/case/{case_id}/note", {"note": "HIGHLY-SENSITIVE-NOTE-TEXT"})
    with app.app_context():
        dump = " ".join(str(dict(r)) for r in get_db().execute("SELECT * FROM audit_log"))
    assert "HIGHLY-SENSITIVE-NOTE-TEXT" not in dump


def test_chain_verifies_when_untouched(app, make_client, helpers):
    c = make_client()
    helpers.login(c, "student1")
    helpers.login(make_client(), "officer1")
    with app.app_context():
        ok, count, bad = audit.verify_chain()
    assert ok and count >= 2 and bad is None


def test_tampering_with_a_row_is_detected(app, make_client, helpers):
    c = make_client()
    helpers.login(c, "student1")
    helpers.login(make_client(), "officer1")
    helpers.login(make_client(), "admin1")
    conn = _open_audit_file_as_attacker(app)
    conn.execute("UPDATE audit_log SET actor_username = 'someone-else' WHERE id = 2")
    conn.commit()
    conn.close()
    with app.app_context():
        ok, _count, bad = audit.verify_chain()
    assert not ok and bad == 2


def test_deleting_a_row_is_detected(app, make_client, helpers):
    helpers.login(make_client(), "student1")
    helpers.login(make_client(), "officer1")
    helpers.login(make_client(), "admin1")
    conn = _open_audit_file_as_attacker(app)
    conn.execute("DELETE FROM audit_log WHERE id = 2")
    conn.commit()
    conn.close()
    with app.app_context():
        ok, _count, bad = audit.verify_chain()
    assert not ok and bad == 3


def test_admin_audit_page_shows_tamper_warning(app, make_client, helpers):
    admin = make_client()
    helpers.login(admin, "admin1")
    assert b"Integrity verified" in admin.get("/admin/audit").data
    conn = _open_audit_file_as_attacker(app)
    conn.execute("UPDATE audit_log SET action = 'NOTHING_TO_SEE' WHERE id = 1")
    conn.commit()
    conn.close()
    assert b"Tampering detected" in admin.get("/admin/audit").data


def test_no_route_exists_to_edit_or_delete_audit_rows(app):
    rules = [r.rule for r in app.url_map.iter_rules() if "audit" in r.rule]
    assert rules == ["/admin/audit"]
    methods = [r.methods for r in app.url_map.iter_rules() if r.rule == "/admin/audit"][0]
    assert "POST" not in methods and "DELETE" not in methods


def test_concurrent_audit_writes_keep_the_chain_intact(app):
    """Several requests logging at the same moment (as with a multi-worker or
    threaded server) must not read the same previous hash and fork the chain."""
    import threading

    errors = []

    def worker(n):
        try:
            with app.app_context():
                for i in range(10):
                    audit.log("CONCURRENT_TEST", "thread", n, f"i={i}")
        except Exception as exc:          # pragma: no cover - reported below
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    with app.app_context():
        ok, count, bad = audit.verify_chain()
    assert count == 80
    assert ok, f"chain forked at row {bad}"
