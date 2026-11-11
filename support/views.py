"""Dashboards for each role, new-case form, and admin pages (users, cases, audit)."""
from flask import (
    Blueprint, abort, flash, g, redirect, render_template, request, url_for,
)
from werkzeug.security import generate_password_hash

from . import audit, security
from .auth import login_required, role_required
from .constants import CATEGORIES, STATUSES
from .db import get_db, utcnow

bp = Blueprint("views", __name__)

LIST_SQL = """
    SELECT c.id, c.category, c.subject, c.status, c.is_archived, c.submitted_at, c.updated_at,
           c.assigned_officer_id, s.full_name AS student_name, s.student_id AS student_number,
           o.full_name AS officer_name
    FROM cases c
    JOIN users s ON s.id = c.student_user_id
    LEFT JOIN users o ON o.id = c.assigned_officer_id
"""


def _status_counts(rows):
    counts = {s: 0 for s in STATUSES}
    for r in rows:
        counts[r["status"]] += 1
    return counts


# ---------------------------------------------------------------- profile ---
ROLE_ABILITIES = {
    "student": ["Submit and track your own support requests",
                "Upload supporting evidence (checked and stored securely)",
                "Message your assigned support officer",
                "See only your own cases, never anyone else's"],
    "officer": ["View the cases assigned to you",
                "Update case status and add private staff notes",
                "Message the student on a case",
                "See only assigned cases"],
    "admin": ["Create, disable and reset user accounts",
              "Assign cases to officers and archive them",
              "Read the tamper-evident audit log",
              "Case content stays hidden from administrators (least privilege)"],
}


@bp.route("/profile")
@login_required
def profile():
    return render_template("profile.html", abilities=ROLE_ABILITIES[g.user["role"]])


# ---------------------------------------------------------------- student ---
@bp.route("/student/")
@login_required
@role_required("student")
def student_dashboard():
    rows = get_db().execute(LIST_SQL + " WHERE c.student_user_id = ? ORDER BY c.updated_at DESC",
                            (g.user["id"],)).fetchall()
    return render_template("student_dashboard.html", cases=rows, counts=_status_counts(rows))


@bp.route("/student/new", methods=["GET", "POST"])
@login_required
@role_required("student")
def new_case():
    form = {}
    if request.method == "POST":
        errors, form = security.validate_case_form(request.form)
        if errors:
            for e in errors:
                flash(e, "error")
            return render_template("new_case.html", categories=CATEGORIES, form=form), 400
        now = utcnow()
        db = get_db()
        cur = db.execute(
            "INSERT INTO cases (student_user_id, category, subject, description, status, "
            "submitted_at, updated_at) VALUES (?,?,?,?, 'New', ?, ?)",
            (g.user["id"], form["category"], form["subject"], form["description"], now, now))
        audit.log("CASE_CREATED", "case", cur.lastrowid, f"category={form['category']}")
        flash("Your request has been submitted. You can add evidence below.", "ok")
        return redirect(url_for("cases.detail", case_id=cur.lastrowid))
    return render_template("new_case.html", categories=CATEGORIES, form=form)


# ---------------------------------------------------------------- officer ---
@bp.route("/officer/")
@login_required
@role_required("officer")
def officer_dashboard():
    status = request.args.get("status", "")
    sql = LIST_SQL + " WHERE c.assigned_officer_id = ?"
    params = [g.user["id"]]
    all_rows = get_db().execute(sql, params).fetchall()
    if status in STATUSES:  # whitelist: user input is never put into the SQL text
        sql += " AND c.status = ?"
        params.append(status)
    rows = get_db().execute(sql + " ORDER BY c.updated_at DESC", params).fetchall()
    return render_template("officer_dashboard.html", cases=rows, counts=_status_counts(all_rows),
                           statuses=STATUSES, active_status=status if status in STATUSES else "")


# ------------------------------------------------------------------ admin ---
@bp.route("/admin/")
@login_required
@role_required("admin")
def admin_dashboard():
    db = get_db()
    stats = {
        "students": db.execute("SELECT COUNT(*) FROM users WHERE role='student' AND is_active=1").fetchone()[0],
        "officers": db.execute("SELECT COUNT(*) FROM users WHERE role='officer' AND is_active=1").fetchone()[0],
        "open": db.execute("SELECT COUNT(*) FROM cases WHERE status != 'Closed'").fetchone()[0],
        "unassigned": db.execute(
            "SELECT COUNT(*) FROM cases WHERE assigned_officer_id IS NULL AND status != 'Closed'").fetchone()[0],
    }
    recent = db.execute(LIST_SQL + " WHERE c.assigned_officer_id IS NULL AND c.status != 'Closed' "
                        "ORDER BY c.submitted_at ASC LIMIT 10").fetchall()
    ok, rows, _bad = audit.verify_chain()
    return render_template("admin_dashboard.html", stats=stats, unassigned=recent,
                           chain_ok=ok, chain_rows=rows)


@bp.route("/admin/cases")
@login_required
@role_required("admin")
def admin_cases():
    rows = get_db().execute(LIST_SQL + " ORDER BY c.updated_at DESC").fetchall()
    return render_template("admin_cases.html", cases=rows)


@bp.route("/admin/users")
@login_required
@role_required("admin")
def admin_users():
    rows = get_db().execute(
        "SELECT id, username, full_name, email, role, student_id, is_active, last_login_at "
        "FROM users ORDER BY role, full_name").fetchall()
    return render_template("admin_users.html", users=rows)


@bp.route("/admin/users/new", methods=["GET", "POST"])
@login_required
@role_required("admin")
def admin_user_new():
    form = {}
    if request.method == "POST":
        errors, form = security.validate_new_user(request.form)
        db = get_db()
        if not errors:
            if db.execute("SELECT 1 FROM users WHERE username = ?", (form["username"],)).fetchone():
                errors.append("That username is already taken.")
            if form["student_id"] and db.execute(
                    "SELECT 1 FROM users WHERE student_id = ?", (form["student_id"],)).fetchone():
                errors.append("That Student ID already exists.")
        if errors:
            for e in errors:
                flash(e, "error")
            return render_template("admin_user_new.html", form=form), 400
        temp = security.generate_password()
        cur = db.execute(
            "INSERT INTO users (username, full_name, email, password_hash, role, student_id, course, "
            "must_change_password, created_at) VALUES (?,?,?,?,?,?,?,1,?)",
            (form["username"], form["full_name"], form["email"], generate_password_hash(temp),
             form["role"], form["student_id"], form["course"], utcnow()))
        audit.log("USER_CREATED", "user", cur.lastrowid, f"role={form['role']}")
        # Shown once, directly in this response (not stored in the cookie session).
        return render_template("temp_password.html", username=form["username"], password=temp)
    return render_template("admin_user_new.html", form=form)


def _target_user(user_id):
    user = get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if user is None:
        abort(404)
    return user


@bp.route("/admin/users/<int:user_id>/toggle", methods=["POST"])
@login_required
@role_required("admin")
def admin_user_toggle(user_id):
    user = _target_user(user_id)
    if user["id"] == g.user["id"]:
        flash("You cannot disable your own account.", "error")
        return redirect(url_for("views.admin_users"))
    new_state = 0 if user["is_active"] else 1
    # Bumping session_version logs the user out of every device immediately.
    get_db().execute("UPDATE users SET is_active = ?, session_version = session_version + 1 WHERE id = ?",
                     (new_state, user_id))
    audit.log("USER_ENABLED" if new_state else "USER_DISABLED", "user", user_id)
    flash("Account enabled." if new_state else "Account disabled and signed out.", "ok")
    return redirect(url_for("views.admin_users"))


@bp.route("/admin/users/<int:user_id>/reset", methods=["POST"])
@login_required
@role_required("admin")
def admin_user_reset(user_id):
    user = _target_user(user_id)
    temp = security.generate_password()
    get_db().execute(
        "UPDATE users SET password_hash = ?, must_change_password = 1, failed_attempts = 0, "
        "locked_until = NULL, session_version = session_version + 1 WHERE id = ?",
        (generate_password_hash(temp), user_id))
    audit.log("PASSWORD_RESET", "user", user_id)
    return render_template("temp_password.html", username=user["username"], password=temp)


@bp.route("/admin/audit")
@login_required
@role_required("admin")
def admin_audit():
    try:
        page = max(1, int(request.args.get("page", "1")))
    except ValueError:
        page = 1
    per_page = 50
    db = get_db()
    total = db.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
    rows = db.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ? OFFSET ?",
                      (per_page, (page - 1) * per_page)).fetchall()
    ok, count, bad_id = audit.verify_chain()
    return render_template("admin_audit.html", rows=rows, page=page, total=total,
                           pages=max(1, -(-total // per_page)), chain_ok=ok,
                           chain_rows=count, bad_id=bad_id)
