"""Secure DELETE operations (STRIDE: Tampering, Elevation of privilege, Repudiation).

Three deletes exist, each with its own rule:
  1. a student deletes a file they uploaded, while the case is open
  2. a student withdraws their own request while it is New and unassigned
  3. an admin permanently deletes an ARCHIVED case (end of retention)
Every test checks the rule from the server side, not just the hidden button.
"""
import io
import os

import pytest

from support import audit, crypto
from support.db import get_db, utcnow

pytestmark = pytest.mark.integration


PDF = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF"


def _upload(client, helpers, case_id, name="note.pdf"):
    helpers.post(client, f"/case/{case_id}/upload",
                 {"evidence": (io.BytesIO(PDF), name)}, content_type="multipart/form-data")


def _evidence(app):
    with app.app_context():
        return get_db().execute("SELECT * FROM evidence").fetchone()


def _file_path(app, item):
    return os.path.join(app.config["UPLOAD_FOLDER"], item["stored_name"])


def _case_exists(app, case_id):
    with app.app_context():
        return get_db().execute("SELECT 1 FROM cases WHERE id = ?", (case_id,)).fetchone() is not None


def _actions(app):
    with app.app_context():
        return [r[0] for r in get_db().execute("SELECT action FROM audit.audit_log ORDER BY id")]


def _add_message_and_note(app, case_id):
    with app.app_context():
        db = get_db()
        db.execute("INSERT INTO messages (case_id, sender_id, body, created_at) VALUES (?,?,?,?)",
                   (case_id, 4, crypto.encrypt_text("hello"), utcnow()))
        db.execute("INSERT INTO staff_notes (case_id, officer_id, note, created_at) VALUES (?,?,?,?)",
                   (case_id, 2, crypto.encrypt_text("private"), utcnow()))
        db.commit()


# ----------------------------------------------------- 1. delete evidence ---
def test_student_deletes_own_file_from_database_and_disk(app, make_client, helpers):
    case_id = helpers.make_case(app, officer="officer1")
    c = make_client()
    helpers.login(c, "student1")
    _upload(c, helpers, case_id)
    item = _evidence(app)
    assert os.path.exists(_file_path(app, item))
    r = helpers.post(c, f"/evidence/{item['id']}/delete")
    assert r.status_code == 302
    assert _evidence(app) is None
    assert not os.path.exists(_file_path(app, item))
    assert "EVIDENCE_DELETED" in _actions(app)


def test_other_student_cannot_delete_the_file(app, make_client, helpers):
    case_id = helpers.make_case(app, officer="officer1")
    owner, other = make_client(), make_client()
    helpers.login(owner, "student1")
    helpers.login(other, "student2")
    _upload(owner, helpers, case_id)
    item = _evidence(app)
    r = helpers.post(other, f"/evidence/{item['id']}/delete")
    assert r.status_code == 404                # does not even reveal the file exists
    assert _evidence(app) is not None
    assert os.path.exists(_file_path(app, item))


def test_officer_and_admin_cannot_delete_student_files(app, make_client, helpers):
    case_id = helpers.make_case(app, officer="officer1")
    stu = make_client()
    helpers.login(stu, "student1")
    _upload(stu, helpers, case_id)
    item = _evidence(app)
    for username in ("officer1", "admin1"):
        c = make_client()
        helpers.login(c, username)
        assert helpers.post(c, f"/evidence/{item['id']}/delete").status_code == 403
    assert _evidence(app) is not None


def test_files_on_a_closed_case_cannot_be_deleted(app, make_client, helpers):
    case_id = helpers.make_case(app, officer="officer1")
    c = make_client()
    helpers.login(c, "student1")
    _upload(c, helpers, case_id)
    with app.app_context():
        get_db().execute("UPDATE cases SET status = 'Closed' WHERE id = ?", (case_id,))
        get_db().commit()
    helpers.post(c, f"/evidence/{_evidence(app)['id']}/delete")
    assert _evidence(app) is not None


def test_delete_without_csrf_token_is_rejected(app, make_client, helpers):
    case_id = helpers.make_case(app, officer="officer1")
    c = make_client()
    helpers.login(c, "student1")
    _upload(c, helpers, case_id)
    r = c.post(f"/evidence/{_evidence(app)['id']}/delete")   # no token
    assert r.status_code == 400
    assert _evidence(app) is not None


# -------------------------------------------------- 2. withdraw a request ---
def test_student_withdraws_new_unassigned_request(app, make_client, helpers):
    case_id = helpers.make_case(app)           # New, nobody assigned
    c = make_client()
    helpers.login(c, "student1")
    _upload(c, helpers, case_id)
    item = _evidence(app)
    r = helpers.post(c, f"/case/{case_id}/withdraw", {"confirm": "yes"})
    assert r.status_code == 302 and r.headers["Location"].endswith("/student/")
    assert not _case_exists(app, case_id)
    assert _evidence(app) is None
    assert not os.path.exists(_file_path(app, item))
    assert "CASE_WITHDRAWN" in _actions(app)


def test_withdraw_needs_the_confirmation_tick(app, make_client, helpers):
    case_id = helpers.make_case(app)
    c = make_client()
    helpers.login(c, "student1")
    helpers.post(c, f"/case/{case_id}/withdraw")
    assert _case_exists(app, case_id)


def test_assigned_request_cannot_be_withdrawn(app, make_client, helpers):
    """Once an officer is involved, deleting would destroy their work."""
    case_id = helpers.make_case(app, officer="officer1")
    c = make_client()
    helpers.login(c, "student1")
    helpers.post(c, f"/case/{case_id}/withdraw", {"confirm": "yes"})
    assert _case_exists(app, case_id)


def test_in_progress_request_cannot_be_withdrawn(app, make_client, helpers):
    case_id = helpers.make_case(app, status="In Progress")
    c = make_client()
    helpers.login(c, "student1")
    helpers.post(c, f"/case/{case_id}/withdraw", {"confirm": "yes"})
    assert _case_exists(app, case_id)


def test_student_cannot_withdraw_someone_elses_request(app, make_client, helpers):
    case_id = helpers.make_case(app, student="student1")
    c = make_client()
    helpers.login(c, "student2")
    r = helpers.post(c, f"/case/{case_id}/withdraw", {"confirm": "yes"})
    assert r.status_code == 404
    assert _case_exists(app, case_id)


# ------------------------------------------- 3. admin deletes an archived case ---
def _archived_case(app, make_client, helpers):
    case_id = helpers.make_case(app, officer="officer1", status="Closed")
    _add_message_and_note(app, case_id)
    admin = make_client()
    helpers.login(admin, "admin1")
    helpers.post(admin, f"/case/{case_id}/archive")
    return case_id, admin


def test_admin_deletes_archived_case_with_all_its_data(app, make_client, helpers):
    case_id, admin = _archived_case(app, make_client, helpers)
    r = helpers.post(admin, f"/case/{case_id}/delete", {"confirm": "yes"})
    assert r.status_code == 302
    assert not _case_exists(app, case_id)
    with app.app_context():
        db = get_db()
        for table in ("messages", "staff_notes", "evidence"):
            assert db.execute(f"SELECT COUNT(*) FROM {table} WHERE case_id = ?", (case_id,)).fetchone()[0] == 0
        # the deletion itself is recorded, and the audit chain is still intact
        row = db.execute("SELECT * FROM audit.audit_log WHERE action = 'CASE_DELETED'").fetchone()
        assert row["target_id"] == case_id and row["actor_username"] == "admin1"
        ok, _count, _bad = audit.verify_chain()
    assert ok


def test_open_case_cannot_be_deleted_by_admin(app, make_client, helpers):
    case_id = helpers.make_case(app, officer="officer1", status="In Progress")
    admin = make_client()
    helpers.login(admin, "admin1")
    helpers.post(admin, f"/case/{case_id}/delete", {"confirm": "yes"})
    assert _case_exists(app, case_id)


def test_admin_delete_needs_the_confirmation_tick(app, make_client, helpers):
    case_id, admin = _archived_case(app, make_client, helpers)
    helpers.post(admin, f"/case/{case_id}/delete")
    assert _case_exists(app, case_id)


def test_students_and_officers_cannot_use_admin_delete(app, make_client, helpers):
    case_id, _admin = _archived_case(app, make_client, helpers)
    for username in ("student1", "officer1"):
        c = make_client()
        helpers.login(c, username)
        assert helpers.post(c, f"/case/{case_id}/delete", {"confirm": "yes"}).status_code == 403
    assert _case_exists(app, case_id)


def test_deletion_audit_rows_hold_no_case_content(app, make_client, helpers):
    case_id = helpers.make_case(app, subject="SECRET-SUBJECT", description="SECRET-DESCRIPTION-TEXT")
    c = make_client()
    helpers.login(c, "student1")
    helpers.post(c, f"/case/{case_id}/withdraw", {"confirm": "yes"})
    with app.app_context():
        dump = " ".join(str(dict(r)) for r in get_db().execute("SELECT * FROM audit.audit_log"))
    assert "SECRET" not in dump


def test_delete_buttons_only_show_when_allowed(app, make_client, helpers):
    new_id = helpers.make_case(app)
    taken_id = helpers.make_case(app, officer="officer1")
    stu = make_client()
    helpers.login(stu, "student1")
    assert b"Withdraw request" in stu.get(f"/case/{new_id}").data
    assert b"Withdraw request" not in stu.get(f"/case/{taken_id}").data
    off = make_client()
    helpers.login(off, "officer1")
    assert b"Delete file" not in off.get(f"/case/{taken_id}").data
