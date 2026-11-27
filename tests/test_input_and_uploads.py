"""Input validation, XSS, file upload safety (STRIDE: Tampering, Info disclosure, DoS)."""
import io
import os

import pytest

from support import crypto
from support.db import get_db

pytestmark = pytest.mark.integration


PDF = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF"


def _student_case(app, make_client, helpers):
    case_id = helpers.make_case(app, student="student1", officer="officer1")
    c = make_client()
    helpers.login(c, "student1")
    return c, case_id


def test_student_can_submit_request(app, make_client, helpers):
    c = make_client()
    helpers.login(c, "student1")
    r = helpers.post(c, "/student/new", {
        "category": "Wellbeing", "subject": "Need to talk", "description": "I would like some support please."})
    assert r.status_code == 302 and "/case/" in r.headers["Location"]
    with app.app_context():
        row = get_db().execute("SELECT status, student_user_id FROM cases").fetchone()
        assert row["status"] == "New" and row["student_user_id"] == helpers.uid(app, "student1")


def test_invalid_category_and_short_text_rejected(app, make_client, helpers):
    c = make_client()
    helpers.login(c, "student1")
    r = helpers.post(c, "/student/new", {"category": "Hacking", "subject": "a", "description": "short"})
    assert r.status_code == 400
    with app.app_context():
        assert get_db().execute("SELECT COUNT(*) FROM cases").fetchone()[0] == 0


def test_student_cannot_choose_status_or_owner_on_creation(app, make_client, helpers):
    c = make_client()
    helpers.login(c, "student1")
    helpers.post(c, "/student/new", {
        "category": "Academic", "subject": "Mass assignment", "description": "Trying to set hidden fields.",
        "status": "Closed", "student_user_id": str(helpers.uid(app, "student2")),
        "assigned_officer_id": str(helpers.uid(app, "officer1"))})
    with app.app_context():
        row = get_db().execute("SELECT * FROM cases").fetchone()
        assert row["status"] == "New"
        assert row["student_user_id"] == helpers.uid(app, "student1")
        assert row["assigned_officer_id"] is None


def test_xss_payload_is_escaped_everywhere(app, make_client, helpers):
    payload = "<script>alert('xss')</script>"
    c = make_client()
    helpers.login(c, "student1")
    r = helpers.post(c, "/student/new", {
        "category": "Academic", "subject": "XSS " + payload, "description": payload + " more text"})
    case_url = r.headers["Location"]
    page = c.get(case_url).data
    assert b"<script>alert" not in page
    assert b"&lt;script&gt;" in page
    off = make_client()
    case_id = int(case_url.rsplit("/", 1)[1])
    with app.app_context():
        db = get_db()
        db.execute("UPDATE cases SET assigned_officer_id = ? WHERE id = ?", (helpers.uid(app, "officer1"), case_id))
        db.commit()
    helpers.login(off, "officer1")
    assert b"<script>alert" not in off.get(case_url).data
    assert b"<script>alert" not in off.get("/officer/").data


def test_sql_injection_text_is_stored_literally(app, make_client, helpers):
    evil = "x'); DROP TABLE users;--"
    c = make_client()
    helpers.login(c, "student1")
    helpers.post(c, "/student/new", {
        "category": "Academic", "subject": evil, "description": "Normal description text here."})
    with app.app_context():
        db = get_db()
        stored = db.execute("SELECT subject FROM cases").fetchone()[0]
        assert crypto.decrypt_text(stored) == evil
        assert db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 5


def test_upload_valid_pdf(app, make_client, helpers):
    c, case_id = _student_case(app, make_client, helpers)
    r = helpers.post(c, f"/case/{case_id}/upload",
                     {"evidence": (io.BytesIO(PDF), "doctor-note.pdf")}, content_type="multipart/form-data")
    assert r.status_code == 302
    with app.app_context():
        row = get_db().execute("SELECT * FROM evidence").fetchone()
        assert row["original_name"] == "doctor-note.pdf"
        assert len(row["sha256"]) == 64
        # stored under a random name, not the user's filename
        assert row["stored_name"] != "doctor-note.pdf"
        assert os.path.exists(os.path.join(app.config["UPLOAD_FOLDER"], row["stored_name"]))


def test_upload_rejects_dangerous_extensions(app, make_client, helpers):
    c, case_id = _student_case(app, make_client, helpers)
    for name in ["virus.exe", "shell.php", "page.html", "script.js", "noextension", "double.pdf.exe"]:
        helpers.post(c, f"/case/{case_id}/upload",
                     {"evidence": (io.BytesIO(PDF), name)}, content_type="multipart/form-data")
    with app.app_context():
        assert get_db().execute("SELECT COUNT(*) FROM evidence").fetchone()[0] == 0


def test_upload_rejects_fake_content(app, make_client, helpers):
    c, case_id = _student_case(app, make_client, helpers)
    helpers.post(c, f"/case/{case_id}/upload",
                 {"evidence": (io.BytesIO(b"MZ\x90\x00 this is really an exe"), "fake.pdf")},
                 content_type="multipart/form-data")
    helpers.post(c, f"/case/{case_id}/upload",
                 {"evidence": (io.BytesIO(b"<?php system($_GET['c']); ?>"), "fake.png")},
                 content_type="multipart/form-data")
    with app.app_context():
        assert get_db().execute("SELECT COUNT(*) FROM evidence").fetchone()[0] == 0


def test_upload_rejects_oversized_file(app, make_client, helpers):
    c, case_id = _student_case(app, make_client, helpers)
    big = b"%PDF-" + b"0" * (5 * 1024 * 1024 + 10)
    helpers.post(c, f"/case/{case_id}/upload",
                 {"evidence": (io.BytesIO(big), "big.pdf")}, content_type="multipart/form-data")
    with app.app_context():
        assert get_db().execute("SELECT COUNT(*) FROM evidence").fetchone()[0] == 0


def test_upload_rejects_huge_request_body(app, make_client, helpers):
    c, case_id = _student_case(app, make_client, helpers)
    huge = b"%PDF-" + b"0" * (7 * 1024 * 1024)
    r = helpers.post(c, f"/case/{case_id}/upload",
                     {"evidence": (io.BytesIO(huge), "huge.pdf")}, content_type="multipart/form-data")
    assert r.status_code == 413


def test_path_traversal_filename_is_neutralised(app, make_client, helpers):
    c, case_id = _student_case(app, make_client, helpers)
    helpers.post(c, f"/case/{case_id}/upload",
                 {"evidence": (io.BytesIO(PDF), "../../../etc/passwd.pdf")}, content_type="multipart/form-data")
    with app.app_context():
        row = get_db().execute("SELECT original_name, stored_name FROM evidence").fetchone()
        assert "/" not in row["original_name"] and ".." not in row["original_name"]
        assert "/" not in row["stored_name"]


def test_upload_limited_to_own_case_and_students(app, make_client, helpers):
    other = helpers.make_case(app, student="student2", officer="officer1")
    c = make_client()
    helpers.login(c, "student1")
    r = helpers.post(c, f"/case/{other}/upload",
                     {"evidence": (io.BytesIO(PDF), "x.pdf")}, content_type="multipart/form-data")
    assert r.status_code == 404
    off = make_client()
    helpers.login(off, "officer1")
    r = helpers.post(off, f"/case/{other}/upload",
                     {"evidence": (io.BytesIO(PDF), "x.pdf")}, content_type="multipart/form-data")
    assert r.status_code == 403


def test_evidence_download_access_and_headers(app, make_client, helpers):
    c, case_id = _student_case(app, make_client, helpers)
    helpers.post(c, f"/case/{case_id}/upload",
                 {"evidence": (io.BytesIO(PDF), "note.pdf")}, content_type="multipart/form-data")
    with app.app_context():
        eid = get_db().execute("SELECT id FROM evidence").fetchone()[0]
    r = c.get(f"/evidence/{eid}")
    assert r.status_code == 200
    assert "attachment" in r.headers["Content-Disposition"]
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    # assigned officer: yes
    off = make_client()
    helpers.login(off, "officer1")
    assert off.get(f"/evidence/{eid}").status_code == 200
    # other officer, other student, admin: no
    for user in ["officer2", "student2", "admin1"]:
        other = make_client()
        helpers.login(other, user)
        assert other.get(f"/evidence/{eid}").status_code == 404, user
    # not logged in: redirected
    assert make_client().get(f"/evidence/{eid}").status_code == 302
