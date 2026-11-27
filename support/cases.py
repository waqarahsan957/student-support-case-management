"""Case actions shared by all roles: view, upload, message, notes, status, assign,
archive, and the three DELETE operations.

DELETE RULES (each is checked on the server, needs a CSRF token and is audited):
  student : delete own evidence file while the case is still open
  student : withdraw (delete) own request while it is New and nobody is assigned,
            so no officer work or staff notes are ever lost
  admin   : permanently delete an ARCHIVED case at the end of its retention
            period (UK GDPR storage limitation). The admin never reads the
            content; the audit log keeps the case id, never the text.

ACCESS RULES (checked on the server for every request):
  student : only their OWN cases
  officer : only cases ASSIGNED to them
  admin   : every case, but metadata only (no description, messages, notes, evidence)
Unauthorised access returns 404 (not 403) so attackers cannot discover which
case numbers exist (prevents IDOR enumeration), and the attempt is logged.
"""
import hashlib
import io
import os
import uuid

from cryptography.fernet import InvalidToken

from flask import (
    Blueprint, abort, current_app, flash, g, redirect, render_template,
    request, send_file, url_for,
)
from werkzeug.utils import secure_filename

from . import audit, crypto, security
from .auth import login_required, role_required
from .constants import (
    ALLOWED_EXTENSIONS, MAX_FILE_BYTES, MAX_FILES_PER_CASE, MAX_MESSAGE,
    MAX_NOTE, STATUSES,
)
from .db import get_db, utcnow

bp = Blueprint("cases", __name__)

CASE_SQL = """
    SELECT c.*, s.full_name AS student_name, s.student_id AS student_number,
           s.course AS course, o.full_name AS officer_name
    FROM cases c
    JOIN users s ON s.id = c.student_user_id
    LEFT JOIN users o ON o.id = c.assigned_officer_id
    WHERE c.id = ?
"""


def load_case(case_id):
    """Fetch a case ONLY if the current user is allowed to see it."""
    case = get_db().execute(CASE_SQL, (case_id,)).fetchone()
    role = g.user["role"]
    allowed = case is not None and (
        role == "admin"
        or (role == "student" and case["student_user_id"] == g.user["id"])
        or (role == "officer" and case["assigned_officer_id"] == g.user["id"])
    )
    if not allowed:
        audit.log("ACCESS_DENIED", "case", case_id, "object-level access refused")
        abort(404)
    case = dict(case)
    case["subject"] = crypto.decrypt_text(case["subject"])
    # Least privilege: the description is only decrypted for the student and
    # the assigned officer. For an admin it is never turned back into text.
    case["description"] = None if role == "admin" else crypto.decrypt_text(case["description"])
    return case


def _is_locked(case):
    return bool(case["is_archived"]) or case["status"] == "Closed"


def _back(case_id):
    return redirect(url_for("cases.detail", case_id=case_id))


def _confirmed():
    """Deleting cannot be undone, so the form must carry an explicit tick."""
    return request.form.get("confirm") == "yes"


def _remove_file(stored_name):
    """Delete an evidence file from disk. stored_name is our own random hex
    name from the database, never user input, so it cannot escape the folder."""
    path = os.path.join(current_app.config["UPLOAD_FOLDER"], stored_name)
    if os.path.isfile(path):
        os.remove(path)


def _delete_case_rows(db, case_id):
    """Delete a case and everything that belongs to it, children first (the
    foreign keys would refuse the other order). Returns the file names to
    remove from disk AFTER the database commit succeeded."""
    files = [r["stored_name"] for r in db.execute(
        "SELECT stored_name FROM evidence WHERE case_id = ?", (case_id,)).fetchall()]
    for table in ("evidence", "messages", "staff_notes"):
        # Table names come from this fixed tuple, never from the request.
        db.execute(f"DELETE FROM {table} WHERE case_id = ?", (case_id,))
    db.execute("DELETE FROM cases WHERE id = ?", (case_id,))
    return files


@bp.route("/case/<int:case_id>")
@login_required
def detail(case_id):
    case = load_case(case_id)
    db = get_db()
    role = g.user["role"]
    ctx = {"case": case, "messages": [], "evidence": [], "notes": [], "officers": [],
           "statuses": STATUSES, "locked": _is_locked(case)}
    if role in ("officer", "admin"):
        audit.log("CASE_VIEWED", "case", case_id)
    if role != "admin":
        ctx["messages"] = crypto.decrypt_rows(db.execute(
            "SELECT m.*, u.full_name, u.role FROM messages m JOIN users u ON u.id = m.sender_id "
            "WHERE m.case_id = ? ORDER BY m.id", (case_id,)).fetchall(), ("body",))
        ctx["evidence"] = db.execute(
            "SELECT * FROM evidence WHERE case_id = ? ORDER BY id", (case_id,)).fetchall()
    if role == "officer":
        ctx["notes"] = crypto.decrypt_rows(db.execute(
            "SELECT n.*, u.full_name FROM staff_notes n JOIN users u ON u.id = n.officer_id "
            "WHERE n.case_id = ? ORDER BY n.id", (case_id,)).fetchall(), ("note",))
    if role == "admin":
        ctx["officers"] = db.execute(
            "SELECT id, full_name FROM users WHERE role = 'officer' AND is_active = 1 "
            "ORDER BY full_name").fetchall()
    return render_template("case_detail.html", **ctx)


# ---------------------------------------------------------------- student ---
@bp.route("/case/<int:case_id>/upload", methods=["POST"])
@login_required
@role_required("student")
def upload(case_id):
    case = load_case(case_id)
    if _is_locked(case):
        flash("This case is closed, so no more evidence can be added.", "error")
        return _back(case_id)

    file = request.files.get("evidence")
    if file is None or not file.filename:
        flash("Please choose a file to upload.", "error")
        return _back(case_id)

    db = get_db()
    count = db.execute("SELECT COUNT(*) FROM evidence WHERE case_id = ?", (case_id,)).fetchone()[0]
    if count >= MAX_FILES_PER_CASE:
        flash(f"A case can have at most {MAX_FILES_PER_CASE} files.", "error")
        return _back(case_id)

    ext = os.path.splitext(file.filename)[1].lstrip(".").lower()
    if ext not in ALLOWED_EXTENSIONS:
        flash("File type not allowed. Use PDF, PNG, JPG, DOCX or TXT.", "error")
        return _back(case_id)

    data = file.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES:
        flash("File is too large (maximum 5 MB).", "error")
        return _back(case_id)
    if not data:
        flash("The file is empty.", "error")
        return _back(case_id)
    if not security.content_matches_extension(ext, data):
        audit.log("UPLOAD_REJECTED", "case", case_id, f"content did not match .{ext}")
        flash("The file content does not match its type, so it was rejected.", "error")
        return _back(case_id)

    # Random stored name, outside the web root: the user's filename never
    # touches the filesystem path (stops path traversal and script execution).
    # The bytes are ENCRYPTED before they are written, so a copied uploads
    # folder is useless without the key.
    stored_name = uuid.uuid4().hex
    folder = current_app.config["UPLOAD_FOLDER"]
    os.makedirs(folder, exist_ok=True)
    with open(os.path.join(folder, stored_name), "xb") as fh:
        fh.write(crypto.encrypt_bytes(data))

    display_name = secure_filename(file.filename) or f"evidence.{ext}"
    now = utcnow()
    cur = db.execute(
        "INSERT INTO evidence (case_id, uploader_id, original_name, stored_name, mime_type, "
        "size_bytes, sha256, uploaded_at) VALUES (?,?,?,?,?,?,?,?)",
        (case_id, g.user["id"], display_name[:150], stored_name, ALLOWED_EXTENSIONS[ext],
         len(data), hashlib.sha256(data).hexdigest(), now))
    db.execute("UPDATE cases SET updated_at = ? WHERE id = ?", (now, case_id))
    audit.log("EVIDENCE_UPLOADED", "case", case_id, f"evidence_id={cur.lastrowid} size={len(data)}")
    flash("Evidence uploaded.", "ok")
    return _back(case_id)


@bp.route("/evidence/<int:evidence_id>")
@login_required
def download(evidence_id):
    db = get_db()
    item = db.execute("SELECT * FROM evidence WHERE id = ?", (evidence_id,)).fetchone()
    if item is None:
        abort(404)
    load_case(item["case_id"])  # same access rules as the case itself
    if g.user["role"] == "admin":
        audit.log("ACCESS_DENIED", "evidence", evidence_id, "admin cannot open evidence")
        abort(404)
    path = os.path.join(current_app.config["UPLOAD_FOLDER"], item["stored_name"])
    if not os.path.isfile(path):
        abort(404)
    with open(path, "rb") as fh:
        stored = fh.read()
    # Decrypt, then compare with the SHA-256 taken at upload time. Either check
    # failing means the file on disk was changed, so it is not handed out.
    try:
        data = crypto.decrypt_bytes(stored)
    except InvalidToken:
        data = None
    if data is None or hashlib.sha256(data).hexdigest() != item["sha256"]:
        audit.log("EVIDENCE_INTEGRITY_FAILED", "evidence", evidence_id, f"case_id={item['case_id']}")
        flash("This file failed its integrity check and cannot be downloaded.", "error")
        return _back(item["case_id"])
    audit.log("EVIDENCE_DOWNLOADED", "evidence", evidence_id, f"case_id={item['case_id']}")
    return send_file(io.BytesIO(data), mimetype=item["mime_type"], as_attachment=True,
                     download_name=item["original_name"])


@bp.route("/evidence/<int:evidence_id>/delete", methods=["POST"])
@login_required
@role_required("student")
def delete_evidence(evidence_id):
    db = get_db()
    item = db.execute("SELECT * FROM evidence WHERE id = ?", (evidence_id,)).fetchone()
    if item is None:
        abort(404)
    case = load_case(item["case_id"])          # must be the student's own case
    if item["uploader_id"] != g.user["id"]:    # and a file they uploaded themselves
        audit.log("ACCESS_DENIED", "evidence", evidence_id, "not the uploader")
        abort(404)
    if _is_locked(case):
        flash("This case is closed, so its evidence can no longer be changed.", "error")
        return _back(case["id"])
    db.execute("DELETE FROM evidence WHERE id = ?", (evidence_id,))
    db.execute("UPDATE cases SET updated_at = ? WHERE id = ?", (utcnow(), case["id"]))
    audit.log("EVIDENCE_DELETED", "case", case["id"], f"evidence_id={evidence_id}")  # commits
    _remove_file(item["stored_name"])
    flash("File deleted.", "ok")
    return _back(case["id"])


@bp.route("/case/<int:case_id>/withdraw", methods=["POST"])
@login_required
@role_required("student")
def withdraw(case_id):
    case = load_case(case_id)                  # own case only, else 404
    if case["status"] != "New" or case["assigned_officer_id"] is not None or case["is_archived"]:
        flash("This request is already being handled, so it can no longer be withdrawn. "
              "Send your officer a message instead.", "error")
        return _back(case_id)
    if not _confirmed():
        flash("Tick the box to confirm you want to withdraw this request.", "error")
        return _back(case_id)
    db = get_db()
    files = _delete_case_rows(db, case_id)
    audit.log("CASE_WITHDRAWN", "case", case_id, f"files_removed={len(files)}")  # commits
    for name in files:
        _remove_file(name)
    flash("Your request has been withdrawn and deleted.", "ok")
    return redirect(url_for("views.student_dashboard"))


# -------------------------------------------------- student + officer chat ---
@bp.route("/case/<int:case_id>/message", methods=["POST"])
@login_required
@role_required("student", "officer")
def message(case_id):
    case = load_case(case_id)
    if _is_locked(case):
        flash("This case is closed, so messages are disabled.", "error")
        return _back(case_id)
    body = security.clean_text(request.form.get("body"), MAX_MESSAGE)
    if not (1 <= len(body) <= MAX_MESSAGE):
        flash(f"Message must be 1 to {MAX_MESSAGE} characters.", "error")
        return _back(case_id)
    now = utcnow()
    db = get_db()
    cur = db.execute("INSERT INTO messages (case_id, sender_id, body, created_at) VALUES (?,?,?,?)",
                     (case_id, g.user["id"], crypto.encrypt_text(body), now))
    db.execute("UPDATE cases SET updated_at = ? WHERE id = ?", (now, case_id))
    audit.log("MESSAGE_SENT", "case", case_id, f"message_id={cur.lastrowid}")
    flash("Message sent.", "ok")
    return _back(case_id)


# ---------------------------------------------------------------- officer ---
@bp.route("/case/<int:case_id>/status", methods=["POST"])
@login_required
@role_required("officer")
def set_status(case_id):
    case = load_case(case_id)
    new_status = request.form.get("status", "")
    if new_status not in STATUSES:
        flash("Invalid status.", "error")
        return _back(case_id)
    if case["is_archived"]:
        flash("Archived cases cannot be changed.", "error")
        return _back(case_id)
    if new_status != case["status"]:
        get_db().execute("UPDATE cases SET status = ?, updated_at = ? WHERE id = ?",
                         (new_status, utcnow(), case_id))
        audit.log("STATUS_CHANGED", "case", case_id, f"{case['status']} -> {new_status}")
        flash("Status updated.", "ok")
    return _back(case_id)


@bp.route("/case/<int:case_id>/note", methods=["POST"])
@login_required
@role_required("officer")
def add_note(case_id):
    case = load_case(case_id)
    if case["is_archived"]:
        flash("Archived cases cannot be changed.", "error")
        return _back(case_id)
    note = security.clean_text(request.form.get("note"), MAX_NOTE)
    if not (1 <= len(note) <= MAX_NOTE):
        flash(f"Note must be 1 to {MAX_NOTE} characters.", "error")
        return _back(case_id)
    now = utcnow()
    db = get_db()
    cur = db.execute("INSERT INTO staff_notes (case_id, officer_id, note, created_at) VALUES (?,?,?,?)",
                     (case_id, g.user["id"], crypto.encrypt_text(note), now))
    db.execute("UPDATE cases SET updated_at = ? WHERE id = ?", (now, case_id))
    audit.log("NOTE_ADDED", "case", case_id, f"note_id={cur.lastrowid}")
    flash("Internal note saved.", "ok")
    return _back(case_id)


# ------------------------------------------------------------------ admin ---
@bp.route("/case/<int:case_id>/assign", methods=["POST"])
@login_required
@role_required("admin")
def assign(case_id):
    case = load_case(case_id)
    if case["is_archived"]:
        flash("Archived cases cannot be changed.", "error")
        return _back(case_id)
    try:
        officer_id = int(request.form.get("officer_id", ""))
    except ValueError:
        flash("Please choose an officer.", "error")
        return _back(case_id)
    db = get_db()
    officer = db.execute("SELECT id FROM users WHERE id = ? AND role = 'officer' AND is_active = 1",
                         (officer_id,)).fetchone()
    if officer is None:
        flash("That user is not an active support officer.", "error")
        return _back(case_id)
    db.execute("UPDATE cases SET assigned_officer_id = ?, updated_at = ? WHERE id = ?",
               (officer_id, utcnow(), case_id))
    audit.log("CASE_ASSIGNED", "case", case_id, f"officer_id={officer_id}")
    flash("Case assigned.", "ok")
    return _back(case_id)


@bp.route("/case/<int:case_id>/archive", methods=["POST"])
@login_required
@role_required("admin")
def archive(case_id):
    case = load_case(case_id)
    if case["status"] != "Closed":
        flash("Only closed cases can be archived.", "error")
        return _back(case_id)
    get_db().execute("UPDATE cases SET is_archived = 1, updated_at = ? WHERE id = ?",
                     (utcnow(), case_id))
    audit.log("CASE_ARCHIVED", "case", case_id)
    flash("Case archived (kept for the retention period, now read-only).", "ok")
    return _back(case_id)


@bp.route("/case/<int:case_id>/delete", methods=["POST"])
@login_required
@role_required("admin")
def delete_case(case_id):
    case = load_case(case_id)
    if not case["is_archived"]:
        flash("Only archived cases can be deleted. Close and archive the case first.", "error")
        return _back(case_id)
    if not _confirmed():
        flash("Tick the box to confirm the permanent deletion.", "error")
        return _back(case_id)
    db = get_db()
    files = _delete_case_rows(db, case_id)
    audit.log("CASE_DELETED", "case", case_id,
              f"end of retention; files_removed={len(files)}")  # commits
    for name in files:
        _remove_file(name)
    flash(f"Case SC-{case_id:05d} was permanently deleted. The audit log keeps a record.", "ok")
    return redirect(url_for("views.admin_cases"))
