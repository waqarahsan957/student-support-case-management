"""Separate databases: operational data in support.db, audit trail in audit.db
(STRIDE: Repudiation, Tampering, Information disclosure)."""
import os
import sqlite3

from cryptography.fernet import Fernet
import pytest

from support import audit, create_app
from support.db import get_db, utcnow

pytestmark = pytest.mark.integration


def _tables(path):
    conn = sqlite3.connect(path)
    names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    conn.close()
    return names


def test_two_separate_database_files_exist(app):
    assert app.config["DATABASE"] != app.config["AUDIT_DATABASE"]
    assert os.path.isfile(app.config["DATABASE"])
    assert os.path.isfile(app.config["AUDIT_DATABASE"])


def test_audit_log_lives_only_in_the_audit_database(app):
    main_tables = _tables(app.config["DATABASE"])
    audit_tables = _tables(app.config["AUDIT_DATABASE"])
    assert "audit_log" in audit_tables
    assert "audit_log" not in main_tables
    # and no case data is stored in the audit file
    assert not {"users", "cases", "messages", "staff_notes", "evidence"} & audit_tables


def test_app_actions_are_written_to_the_audit_file(app, make_client, helpers):
    helpers.login(make_client(), "student1")
    conn = sqlite3.connect(app.config["AUDIT_DATABASE"])
    actions = [r[0] for r in conn.execute("SELECT action FROM audit_log")]
    conn.close()
    assert "LOGIN_SUCCESS" in actions


@pytest.mark.parametrize("sql", [
    "UPDATE audit.audit_log SET action = 'CHANGED'",
    "DELETE FROM audit.audit_log",
])
def test_audit_rows_cannot_be_changed_or_deleted(app, make_client, helpers, sql):
    helpers.login(make_client(), "student1")
    with app.app_context():
        db = get_db()
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            db.execute(sql)
        db.rollback()
        ok, count, _bad = audit.verify_chain()
    assert ok and count >= 1


def test_business_change_and_audit_row_are_saved_together(app, make_client, helpers):
    """A rolled-back request must leave NEITHER the case nor its audit row."""
    with app.app_context():
        db = get_db()
        before_cases = db.execute("SELECT COUNT(*) FROM cases").fetchone()[0]
        before_audit = db.execute("SELECT COUNT(*) FROM audit.audit_log").fetchone()[0]
        db.execute("INSERT INTO cases (student_user_id, category, subject, description, "
                   "submitted_at, updated_at) VALUES (4, 'Other', 'x', 'y', ?, ?)",
                   (utcnow(), utcnow()))
        db.execute("INSERT INTO audit.audit_log (ts, action, prev_hash, entry_hash) "
                   "VALUES (?, 'TEST', 'a', 'b')", (utcnow(),))
        db.rollback()   # e.g. the server crashed before the commit
        assert db.execute("SELECT COUNT(*) FROM cases").fetchone()[0] == before_cases
        assert db.execute("SELECT COUNT(*) FROM audit.audit_log").fetchone()[0] == before_audit


def test_old_single_database_is_split_on_start(tmp_path):
    """A database from the old version (audit_log inside support.db) is moved
    into audit.db on start, and its hash chain still verifies."""
    cfg = {"TESTING": True, "SECRET_KEY": "k", "DATABASE": str(tmp_path / "support.db"),
           "UPLOAD_FOLDER": str(tmp_path / "up"), "DATA_ENCRYPTION_KEY": Fernet.generate_key()}
    app = create_app(cfg)
    with app.app_context():
        audit.log("OLD_EVENT_1")
        audit.log("OLD_EVENT_2")
        # Rebuild the old layout: copy the rows into support.db, empty audit.db.
        db = get_db()
        db.execute("CREATE TABLE main.audit_log AS SELECT * FROM audit.audit_log")
        db.commit()
    os.remove(app.config["AUDIT_DATABASE"])
    app = create_app(cfg)                       # restart: the move runs here
    assert "audit_log" not in _tables(cfg["DATABASE"])
    with app.app_context():
        actions = [r[0] for r in get_db().execute("SELECT action FROM audit.audit_log ORDER BY id")]
        ok, count, _bad = audit.verify_chain()
    assert actions == ["OLD_EVENT_1", "OLD_EVENT_2"]
    assert ok and count == 2


def test_audit_database_location_can_be_configured(tmp_path):
    other = tmp_path / "secure-storage" / "audit-trail.db"
    other.parent.mkdir()
    app = create_app({"TESTING": True, "SECRET_KEY": "k", "DATABASE": str(tmp_path / "s.db"),
                      "AUDIT_DATABASE": str(other), "UPLOAD_FOLDER": str(tmp_path / "up"),
                      "DATA_ENCRYPTION_KEY": Fernet.generate_key()})
    with app.app_context():
        audit.log("WHERE_AM_I")
    assert "audit_log" in _tables(str(other))
