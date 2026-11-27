"""Encryption at rest (STRIDE: Information disclosure, Tampering).

These tests prove that sensitive text and files are unreadable in storage,
that the app still shows them correctly to the right people, and that a
changed file on disk is refused instead of being handed out.
"""
import io
import os
import stat

from cryptography.fernet import Fernet
import pytest

from support import create_app, crypto
from support.db import get_db, utcnow

pytestmark = pytest.mark.integration


PDF = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF"
SECRET_TEXT = "I-AM-A-PRIVATE-WELLBEING-DETAIL"


def _new_case(client, helpers, subject="Exam stress", description=SECRET_TEXT + " please help"):
    helpers.post(client, "/student/new", {
        "category": "Wellbeing", "subject": subject, "description": description})


def test_case_text_is_encrypted_in_the_database(app, make_client, helpers):
    c = make_client()
    helpers.login(c, "student1")
    _new_case(c, helpers, subject="SUBJECT-" + SECRET_TEXT)
    with app.app_context():
        row = get_db().execute("SELECT subject, description FROM cases").fetchone()
    assert SECRET_TEXT not in row["subject"]
    assert SECRET_TEXT not in row["description"]
    with app.app_context():
        assert crypto.decrypt_text(row["description"]).startswith(SECRET_TEXT)


def test_raw_database_file_does_not_contain_the_secret(app, make_client, helpers):
    """What a thief who copies support.db would see."""
    c = make_client()
    helpers.login(c, "student1")
    _new_case(c, helpers)
    with open(app.config["DATABASE"], "rb") as fh:
        raw = fh.read()
    assert SECRET_TEXT.encode() not in raw


def test_messages_and_notes_are_encrypted_but_shown_to_staff(app, make_client, helpers):
    case_id = helpers.make_case(app, officer="officer1")
    c = make_client()
    helpers.login(c, "officer1")
    helpers.post(c, f"/case/{case_id}/message", {"body": "MSG-" + SECRET_TEXT})
    helpers.post(c, f"/case/{case_id}/note", {"note": "NOTE-" + SECRET_TEXT})
    with app.app_context():
        db = get_db()
        body = db.execute("SELECT body FROM messages").fetchone()[0]
        note = db.execute("SELECT note FROM staff_notes").fetchone()[0]
    assert SECRET_TEXT not in body and SECRET_TEXT not in note
    page = c.get(f"/case/{case_id}").get_data(as_text=True)
    assert "MSG-" + SECRET_TEXT in page
    assert "NOTE-" + SECRET_TEXT in page


def test_student_sees_own_decrypted_case_on_dashboard(app, make_client, helpers):
    helpers.make_case(app, subject="My readable subject")
    c = make_client()
    helpers.login(c, "student1")
    assert "My readable subject" in c.get("/student/").get_data(as_text=True)


def test_uploaded_file_is_encrypted_on_disk_and_downloads_intact(app, make_client, helpers):
    case_id = helpers.make_case(app, officer="officer1")
    c = make_client()
    helpers.login(c, "student1")
    helpers.post(c, f"/case/{case_id}/upload",
                 {"evidence": (io.BytesIO(PDF), "note.pdf")}, content_type="multipart/form-data")
    with app.app_context():
        item = get_db().execute("SELECT id, stored_name FROM evidence").fetchone()
    with open(os.path.join(app.config["UPLOAD_FOLDER"], item["stored_name"]), "rb") as fh:
        on_disk = fh.read()
    assert not on_disk.startswith(b"%PDF")     # not readable as a PDF
    r = c.get(f"/evidence/{item['id']}")
    assert r.status_code == 200
    assert r.data == PDF                       # the student gets the original back


def test_tampered_file_is_refused_and_audited(app, make_client, helpers):
    case_id = helpers.make_case(app, officer="officer1")
    c = make_client()
    helpers.login(c, "student1")
    helpers.post(c, f"/case/{case_id}/upload",
                 {"evidence": (io.BytesIO(PDF), "note.pdf")}, content_type="multipart/form-data")
    with app.app_context():
        item = get_db().execute("SELECT id, stored_name FROM evidence").fetchone()
    path = os.path.join(app.config["UPLOAD_FOLDER"], item["stored_name"])
    with open(path, "r+b") as fh:              # an attacker flips some bytes
        fh.seek(40)
        fh.write(b"XXXX")
    r = c.get(f"/evidence/{item['id']}")
    assert r.status_code == 302                # sent back to the case, no file
    assert r.data != PDF
    with app.app_context():
        actions = [a[0] for a in get_db().execute("SELECT action FROM audit_log").fetchall()]
    assert "EVIDENCE_INTEGRITY_FAILED" in actions


def test_wrong_key_shows_placeholder_instead_of_crashing(app, helpers):
    case_id = helpers.make_case(app)
    other = Fernet(Fernet.generate_key())
    with app.app_context():
        token = get_db().execute("SELECT description FROM cases WHERE id = ?", (case_id,)).fetchone()[0]
        app.extensions["fernet"], real = other, app.extensions["fernet"]
        try:
            assert crypto.decrypt_text(token) == crypto.UNREADABLE
        finally:
            app.extensions["fernet"] = real


def test_old_plain_text_database_is_upgraded_on_start(tmp_path):
    """A database made before encryption existed is encrypted on the next start."""
    cfg = {"TESTING": True, "SECRET_KEY": "k", "DATABASE": str(tmp_path / "old.db"),
           "UPLOAD_FOLDER": str(tmp_path / "up"), "DATA_ENCRYPTION_KEY": Fernet.generate_key()}
    app = create_app(cfg)
    with app.app_context():
        db = get_db()
        db.execute("INSERT INTO users (username, full_name, email, password_hash, role, created_at) "
                   "VALUES ('s', 'S', 's@x', 'h', 'student', ?)", (utcnow(),))
        db.execute("INSERT INTO cases (student_user_id, category, subject, description, submitted_at, "
                   "updated_at) VALUES (1, 'Other', 'plain subject', 'plain description', ?, ?)",
                   (utcnow(), utcnow()))
        db.commit()
    app = create_app(cfg)                      # restart: the upgrade runs here
    with app.app_context():
        row = get_db().execute("SELECT subject, description FROM cases").fetchone()
        assert row["description"] != "plain description"
        assert crypto.decrypt_text(row["description"]) == "plain description"
        assert crypto.decrypt_text(row["subject"]) == "plain subject"


def test_key_file_is_private_and_separate_from_secret_key(tmp_path, monkeypatch):
    monkeypatch.delenv("DATA_ENCRYPTION_KEY", raising=False)
    key = crypto.load_key(str(tmp_path))
    path = tmp_path / "data.key"
    assert path.exists()
    Fernet(key)                                # a valid Fernet key
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert crypto.load_key(str(tmp_path)) == key   # same key on the next start


def test_environment_key_takes_priority(tmp_path, monkeypatch):
    env_key = Fernet.generate_key()
    monkeypatch.setenv("DATA_ENCRYPTION_KEY", env_key.decode())
    assert crypto.load_key(str(tmp_path)) == env_key
    assert not (tmp_path / "data.key").exists()
