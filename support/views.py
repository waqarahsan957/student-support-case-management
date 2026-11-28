"""Dashboards for each role, new-case form, and admin pages (users, cases, audit).

Every route is protected twice: login_required (signed in) and role_required
(right role), both checked on the server. Lists are built from LIST_SQL with
? placeholders only; filters from the URL are compared with a fixed whitelist
and never pasted into SQL. Case text is decrypted only for students and
officers, never for administrators.
"""
from flask import (
    Blueprint, abort, flash, g, redirect, render_template, request, url_for,
)
from werkzeug.security import generate_password_hash

from . import audit, crypto, security, stats as overview_stats
from .auth import login_required, role_required
from .constants import CATEGORIES, STATUSES
from .db import get_db, utcnow

bp = Blueprint("views", __name__)

# One query shape for every case list: the case plus the student and (optional)
# officer names. Callers add a WHERE clause with ? parameters.
LIST_SQL = """
    SELECT c.id, c.category, c.subject, c.status, c.is_archived, c.submitted_at, c.updated_at,
           c.assigned_officer_id, s.full_name AS student_name, s.student_id AS student_number,
           o.full_name AS officer_name
    FROM cases c
    JOIN users s ON s.id = c.student_user_id
    LEFT JOIN users o ON o.id = c.assigned_officer_id
"""


def _list_rows(sql, params=(), with_subject=True):
    """Run a case list query and return the rows as dicts.

    The subject is encrypted case content. It is decrypted only for students
    and officers; administrator lists pass with_subject=False, so the subject
    is never decrypted for them at all and is replaced by None (least privilege).
    """
    rows = get_db().execute(sql, params).fetchall()
    if with_subject:
        return crypto.decrypt_rows(rows, ("subject",))
    return [dict(r, subject=None) for r in rows]


def _status_counts(rows):
    """Count cases per status, always including every status (zero if none)."""
    counts = {s: 0 for s in STATUSES}
    for r in rows:
        counts[r["status"]] += 1
    return counts


def _category_counts(rows):
    """(category, count) pairs for the categories that have at least one case."""
    counts = {c: 0 for c in CATEGORIES}
    for r in rows:
        if r["category"] in counts:
            counts[r["category"]] += 1
    return [(name, n) for name, n in counts.items() if n > 0]


def _status_segments(counts):
    """SVG widths for the status mix bar (attributes, not style=)."""
    total = sum(counts.values())
    if total <= 0:
        return [], 0
    segments = []
    x = 0.0
    for status in STATUSES:
        n = counts[status]
        if n <= 0:
            continue
        width = round(n / total * 100, 2)
        segments.append({
            "slug": status.lower().replace(" ", "-"),
            "x": round(x, 2),
            "width": width,
            "label": status,
            "count": n,
        })
        x += width
    return segments, total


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
    """Profile page for every role, listing what that role is allowed to do."""
    return render_template("profile.html", abilities=ROLE_ABILITIES[g.user["role"]])


# ---------------------------------------------------------------- student ---
@bp.route("/student/")
@login_required
@role_required("student")
def student_dashboard():
    """Student home: only the student's own cases, with counts and optional filters."""
    rows = _list_rows(LIST_SQL + " WHERE c.student_user_id = ? ORDER BY c.updated_at DESC",
                      (g.user["id"],))
    counts = _status_counts(rows)
    segments, total = _status_segments(counts)
    open_n = total - counts["Closed"]
    awaiting = [r for r in rows if r["status"] == "Awaiting Student"]
    unassigned = [r for r in rows if r["assigned_officer_id"] is None and r["status"] != "Closed"]
    # Whitelist only: ignore unknown filter values
    active_filter = request.args.get("filter", "")
    if active_filter == "unassigned":
        board_cases = unassigned
    elif active_filter == "awaiting":
        board_cases = awaiting
    else:
        active_filter = ""
        board_cases = rows
    return render_template(
        "student_dashboard.html",
        cases=board_cases,
        all_cases=rows,
        counts=counts,
        segments=segments,
        total=total,
        open_n=open_n,
        awaiting=awaiting,
        categories=_category_counts(rows),
        unassigned_n=len(unassigned),
        active_filter=active_filter,
    )


@bp.route("/student/new", methods=["GET", "POST"])
@login_required
@role_required("student")
def new_case():
    """Show the new-request form; on POST validate it, encrypt the text and save the case as New."""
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
            # Subject and description are encrypted before they reach the database.
            (g.user["id"], form["category"], crypto.encrypt_text(form["subject"]),
             crypto.encrypt_text(form["description"]), now, now))
        audit.log("CASE_CREATED", "case", cur.lastrowid, f"category={form['category']}")
        flash("Your request has been submitted. You can add evidence below.", "ok")
        return redirect(url_for("cases.detail", case_id=cur.lastrowid))
    return render_template("new_case.html", categories=CATEGORIES, form=form)


# ---------------------------------------------------------------- officer ---
@bp.route("/officer/")
@login_required
@role_required("officer")
def officer_dashboard():
    """Officer home: only cases assigned to this officer, optionally filtered by status."""
    status = request.args.get("status", "")
    sql = LIST_SQL + " WHERE c.assigned_officer_id = ?"
    params = [g.user["id"]]
    all_rows = _list_rows(sql, params)
    if status in STATUSES:  # whitelist: user input is never put into the SQL text
        sql += " AND c.status = ?"
        params.append(status)
    rows = _list_rows(sql + " ORDER BY c.updated_at DESC", params)
    counts = _status_counts(all_rows)
    segments, total = _status_segments(counts)
    needs_action = [r for r in all_rows if r["status"] in ("New", "In Progress")]
    waiting_student = [r for r in all_rows if r["status"] == "Awaiting Student"]
    return render_template(
        "officer_dashboard.html",
        cases=rows,
        counts=counts,
        segments=segments,
        total=total,
        needs_action=needs_action,
        waiting_student=waiting_student,
        categories=_category_counts(all_rows),
        statuses=STATUSES,
        active_status=status if status in STATUSES else "",
    )


# ------------------------------------------------------------------ admin ---
@bp.route("/admin/")
@login_required
@role_required("admin")
def admin_dashboard():
    """Admin overview: counts, charts, workload and security events, never case content."""
    # Oldest unassigned cases first: the admin's assignment queue (no subjects).
    recent = _list_rows(
        LIST_SQL + " WHERE c.assigned_officer_id IS NULL AND c.status != 'Closed' "
        "ORDER BY c.submitted_at ASC LIMIT 10", with_subject=False)
    ok, chain_rows, _bad = audit.verify_chain()
    pipeline, pipeline_total = overview_stats.status_pipeline()
    mosaic, mosaic_total = overview_stats.category_mosaic()
    return render_template(
        "admin_dashboard.html",
        stats=overview_stats.case_totals(),
        pulse=overview_stats.intake_pulse(14),
        pipeline=pipeline,
        pipeline_total=pipeline_total,
        mosaic=mosaic,
        mosaic_total=mosaic_total,
        officers=overview_stats.officer_load(),
        security=overview_stats.security_meters(),
        unassigned=recent,
        chain_ok=ok,
        chain_rows=chain_rows,
    )


@bp.route("/admin/cases")
@login_required
@role_required("admin")
def admin_cases():
    """All cases for the administrator as metadata only (reference, category, status, people)."""
    # Whitelist filters only (never put raw user text into SQL).
    active_filter = request.args.get("filter", "")
    sql = LIST_SQL
    params = []
    title = "All cases"
    if active_filter == "open":
        sql += " WHERE c.status != 'Closed'"
        title = "Open cases"
    elif active_filter == "closed":
        sql += " WHERE c.status = 'Closed'"
        title = "Closed cases"
    elif active_filter == "unassigned":
        sql += " WHERE c.assigned_officer_id IS NULL AND c.status != 'Closed'"
        title = "Unassigned cases"
    else:
        active_filter = ""
    rows = _list_rows(sql + " ORDER BY c.updated_at DESC", params, with_subject=False)
    return render_template(
        "admin_cases.html", cases=rows, active_filter=active_filter, list_title=title,
    )


@bp.route("/admin/users")
@login_required
@role_required("admin")
def admin_users():
    """List user accounts, optionally filtered by a whitelisted role."""
    role_filter = request.args.get("role", "")
    if role_filter not in ("student", "officer", "admin"):
        role_filter = ""
    sql = ("SELECT id, username, full_name, email, role, student_id, is_active, last_login_at "
           "FROM users")
    params = []
    if role_filter:
        sql += " WHERE role = ?"
        params.append(role_filter)
    sql += " ORDER BY role, full_name"
    rows = get_db().execute(sql, params).fetchall()
    return render_template("admin_users.html", users=rows, role_filter=role_filter)


@bp.route("/admin/users/new", methods=["GET", "POST"])
@login_required
@role_required("admin")
def admin_user_new():
    """Create an account with a one-time random password that must be changed at first sign-in."""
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
    """Load the user an admin action is about, or 404 if it does not exist."""
    user = get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if user is None:
        abort(404)
    return user


@bp.route("/admin/users/<int:user_id>/toggle", methods=["POST"])
@login_required
@role_required("admin")
def admin_user_toggle(user_id):
    """Disable or re-enable an account; disabling signs the user out everywhere at once."""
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
    """Reset a password: new one-time password, lock-out cleared, all sessions ended."""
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
    """Read-only audit log, 50 rows per page, with the hash-chain integrity result."""
    try:
        page = max(1, int(request.args.get("page", "1")))
    except ValueError:
        page = 1
    per_page = 50
    db = get_db()
    total = db.execute("SELECT COUNT(*) FROM audit.audit_log").fetchone()[0]
    rows = db.execute("SELECT * FROM audit.audit_log ORDER BY id DESC LIMIT ? OFFSET ?",
                      (per_page, (page - 1) * per_page)).fetchall()
    ok, count, bad_id = audit.verify_chain()
    return render_template("admin_audit.html", rows=rows, page=page, total=total,
                           pages=max(1, -(-total // per_page)), chain_ok=ok,
                           chain_rows=count, bad_id=bad_id)
