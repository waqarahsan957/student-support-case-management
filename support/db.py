"""Database access (SQLite), split into TWO separate database files.

  support.db  operational data: users, cases, messages, staff notes, evidence
  audit.db    the audit trail only (attached to the same connection as "audit")

Why separate?
- Different purpose and lifetime: case data can be archived or deleted under
  the retention policy, while the audit trail must be kept and never edited.
- Separate file = separate permissions, backups and storage. The audit file
  can be copied to write-once storage without copying any case content.
- Inside audit.db, triggers refuse every UPDATE and DELETE, so the log is
  append-only even if a bug in the app tried to change it.
- Both files are ATTACHed to one connection, so a business change and its
  audit row are committed together (SQLite commits attached databases
  atomically): there is never a change without its audit record.

Security notes
- Every query in this project uses ? placeholders (parameterised queries), so
  user input is never glued into SQL text. This is what stops SQL injection.
- CHECK constraints repeat the business rules inside the database itself
  (defence in depth): even a coding mistake cannot store an invalid status.
"""
import os
import sqlite3
from datetime import datetime, timezone

from flask import current_app, g

from .constants import CATEGORIES, ROLES, STATUSES


def _sql_list(values):
    return ", ".join("'" + v + "'" for v in values)


SCHEMA = f"""
CREATE TABLE IF NOT EXISTS users (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    username             TEXT NOT NULL UNIQUE COLLATE NOCASE,
    full_name            TEXT NOT NULL,
    email                TEXT NOT NULL,
    password_hash        TEXT NOT NULL,
    role                 TEXT NOT NULL CHECK (role IN ({_sql_list(ROLES)})),
    student_id           TEXT UNIQUE,
    course               TEXT,
    is_active            INTEGER NOT NULL DEFAULT 1,
    must_change_password INTEGER NOT NULL DEFAULT 1,
    session_version      INTEGER NOT NULL DEFAULT 1,
    failed_attempts      INTEGER NOT NULL DEFAULT 0,
    locked_until         TEXT,
    created_at           TEXT NOT NULL,
    last_login_at        TEXT
);

CREATE TABLE IF NOT EXISTS cases (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    student_user_id     INTEGER NOT NULL REFERENCES users(id),
    category            TEXT NOT NULL CHECK (category IN ({_sql_list(CATEGORIES)})),
    subject             TEXT NOT NULL,
    description         TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'New' CHECK (status IN ({_sql_list(STATUSES)})),
    assigned_officer_id INTEGER REFERENCES users(id),
    is_archived         INTEGER NOT NULL DEFAULT 0,
    submitted_at        TEXT NOT NULL,
    updated_at          TEXT NOT NULL
);

-- Staff-only notes. Never shown to students. Never edited or deleted.
CREATE TABLE IF NOT EXISTS staff_notes (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id    INTEGER NOT NULL REFERENCES cases(id),
    officer_id INTEGER NOT NULL REFERENCES users(id),
    note       TEXT NOT NULL,
    created_at TEXT NOT NULL
);

-- Messages between the student and the assigned officer ("contact students").
CREATE TABLE IF NOT EXISTS messages (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id    INTEGER NOT NULL REFERENCES cases(id),
    sender_id  INTEGER NOT NULL REFERENCES users(id),
    body       TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id       INTEGER NOT NULL REFERENCES cases(id),
    uploader_id   INTEGER NOT NULL REFERENCES users(id),
    original_name TEXT NOT NULL,
    stored_name   TEXT NOT NULL UNIQUE,
    mime_type     TEXT NOT NULL,
    size_bytes    INTEGER NOT NULL,
    sha256        TEXT NOT NULL,
    uploaded_at   TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_cases_student  ON cases(student_user_id);
CREATE INDEX IF NOT EXISTS idx_cases_officer  ON cases(assigned_officer_id);
CREATE INDEX IF NOT EXISTS idx_messages_case  ON messages(case_id);
CREATE INDEX IF NOT EXISTS idx_notes_case     ON staff_notes(case_id);
CREATE INDEX IF NOT EXISTS idx_evidence_case  ON evidence(case_id);
"""

# Lives in the separate audit.db file. actor_id is deliberately NOT a foreign
# key: SQLite cannot link tables in different files, and the log must keep its
# rows even for users who no longer exist.
AUDIT_SCHEMA = """
-- Append-only audit trail. Each row stores a hash of the previous row, so
-- editing or deleting an old row breaks the chain and is detectable.
CREATE TABLE IF NOT EXISTS audit.audit_log (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    ts             TEXT NOT NULL,
    actor_id       INTEGER,
    actor_username TEXT,
    action         TEXT NOT NULL,
    target_type    TEXT,
    target_id      INTEGER,
    details        TEXT,
    ip_address     TEXT,
    prev_hash      TEXT NOT NULL,
    entry_hash     TEXT NOT NULL
);

-- The database itself refuses changes to existing audit rows.
CREATE TRIGGER IF NOT EXISTS audit.audit_log_no_update
BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;

CREATE TRIGGER IF NOT EXISTS audit.audit_log_no_delete
BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
"""


def utcnow():
    """Current time in UTC as 'YYYY-MM-DD HH:MM:SS' (sorts correctly as text)."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def get_db():
    if "db" not in g:
        conn = sqlite3.connect(current_app.config["DATABASE"])
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        # The file path comes from our own configuration, never from users.
        conn.execute("ATTACH DATABASE ? AS audit", (current_app.config["AUDIT_DATABASE"],))
        g.db = conn
    return g.db


def close_db(exc=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db():
    conn = get_db()
    conn.executescript(SCHEMA)
    conn.executescript(AUDIT_SCHEMA)
    _move_old_audit_log(conn)
    conn.commit()
    # Only the app's own user may read or write the database files.
    for path in (current_app.config["DATABASE"], current_app.config["AUDIT_DATABASE"]):
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass  # e.g. Windows, which does not use these permission bits


def _move_old_audit_log(conn):
    """Older versions kept audit_log inside support.db. Copy those rows into
    audit.db unchanged (so the hash chain still verifies), then drop the old
    table. Runs once; afterwards there is nothing to move."""
    old = conn.execute(
        "SELECT 1 FROM main.sqlite_master WHERE type = 'table' AND name = 'audit_log'").fetchone()
    if old is None:
        return
    already = conn.execute("SELECT COUNT(*) FROM audit.audit_log").fetchone()[0]
    if already == 0:
        conn.execute("INSERT INTO audit.audit_log SELECT * FROM main.audit_log ORDER BY id")
    conn.execute("DROP TABLE main.audit_log")


def init_app(app):
    app.teardown_appcontext(close_db)
