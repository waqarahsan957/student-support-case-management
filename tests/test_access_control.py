"""Role-based access control and object-level authorisation (STRIDE: Elevation, Info disclosure)."""
import pytest

from support.db import get_db

pytestmark = pytest.mark.integration


def test_student_cannot_open_staff_or_admin_pages(app, make_client, helpers):
    c = make_client()
    helpers.login(c, "student1")
    assert c.get("/officer/").status_code == 403
    assert c.get("/admin/").status_code == 403
    assert c.get("/admin/users").status_code == 403
    assert c.get("/admin/audit").status_code == 403


def test_officer_cannot_open_admin_or_student_pages(app, make_client, helpers):
    c = make_client()
    helpers.login(c, "officer1")
    assert c.get("/admin/").status_code == 403
    assert c.get("/student/").status_code == 403
    assert c.get("/student/new").status_code == 403


def test_admin_cannot_use_student_pages(app, make_client, helpers):
    c = make_client()
    helpers.login(c, "admin1")
    assert c.get("/student/").status_code == 403


def test_student_cannot_view_another_students_case(app, make_client, helpers):
    case_id = helpers.make_case(app, student="student2", officer="officer1")
    c = make_client()
    helpers.login(c, "student1")
    assert c.get(f"/case/{case_id}").status_code == 404   # 404, not 403: hides existence


def test_student_can_view_own_case(app, make_client, helpers):
    case_id = helpers.make_case(app, student="student1", officer="officer1")
    c = make_client()
    helpers.login(c, "student1")
    assert c.get(f"/case/{case_id}").status_code == 200


def test_officer_only_sees_assigned_cases(app, make_client, helpers):
    mine = helpers.make_case(app, officer="officer1")
    theirs = helpers.make_case(app, officer="officer2")
    unassigned = helpers.make_case(app)
    c = make_client()
    helpers.login(c, "officer1")
    assert c.get(f"/case/{mine}").status_code == 200
    assert c.get(f"/case/{theirs}").status_code == 404
    assert c.get(f"/case/{unassigned}").status_code == 404
    page = c.get("/officer/").data
    assert f"SC-{mine:05d}".encode() in page
    assert f"SC-{theirs:05d}".encode() not in page


def test_denied_object_access_is_audited(app, make_client, helpers):
    case_id = helpers.make_case(app, student="student2")
    c = make_client()
    helpers.login(c, "student1")
    c.get(f"/case/{case_id}")
    with app.app_context():
        n = get_db().execute("SELECT COUNT(*) FROM audit_log WHERE action='ACCESS_DENIED'").fetchone()[0]
    assert n >= 1


def test_admin_sees_metadata_but_not_content(app, make_client, helpers):
    case_id = helpers.make_case(app, officer="officer1", description="VERY-PRIVATE-DESCRIPTION-TEXT")
    c = make_client()
    helpers.login(c, "admin1")
    r = c.get(f"/case/{case_id}")
    assert r.status_code == 200
    assert b"VERY-PRIVATE-DESCRIPTION-TEXT" not in r.data


def test_student_cannot_change_status_or_add_notes(app, make_client, helpers):
    case_id = helpers.make_case(app, student="student1", officer="officer1")
    c = make_client()
    helpers.login(c, "student1")
    assert helpers.post(c, f"/case/{case_id}/status", {"status": "Closed"}).status_code == 403
    assert helpers.post(c, f"/case/{case_id}/note", {"note": "hello"}).status_code == 403
    assert helpers.post(c, f"/case/{case_id}/assign", {"officer_id": "1"}).status_code == 403
    assert helpers.post(c, f"/case/{case_id}/archive").status_code == 403


def test_officer_can_update_status(app, make_client, helpers):
    case_id = helpers.make_case(app, officer="officer1")
    c = make_client()
    helpers.login(c, "officer1")
    r = helpers.post(c, f"/case/{case_id}/status", {"status": "In Progress"})
    assert r.status_code == 302
    with app.app_context():
        assert get_db().execute("SELECT status FROM cases WHERE id=?", (case_id,)).fetchone()[0] == "In Progress"


def test_invalid_status_rejected(app, make_client, helpers):
    case_id = helpers.make_case(app, officer="officer1")
    c = make_client()
    helpers.login(c, "officer1")
    helpers.post(c, f"/case/{case_id}/status", {"status": "Hacked'; DROP TABLE cases;--"})
    with app.app_context():
        assert get_db().execute("SELECT status FROM cases WHERE id=?", (case_id,)).fetchone()[0] == "New"


def test_other_officer_cannot_change_status(app, make_client, helpers):
    case_id = helpers.make_case(app, officer="officer2")
    c = make_client()
    helpers.login(c, "officer1")
    assert helpers.post(c, f"/case/{case_id}/status", {"status": "Closed"}).status_code == 404


def test_internal_notes_hidden_from_student(app, make_client, helpers):
    case_id = helpers.make_case(app, student="student1", officer="officer1")
    off = make_client()
    helpers.login(off, "officer1")
    helpers.post(off, f"/case/{case_id}/note", {"note": "STAFF-ONLY-SECRET-NOTE"})
    assert b"STAFF-ONLY-SECRET-NOTE" in off.get(f"/case/{case_id}").data
    stu = make_client()
    helpers.login(stu, "student1")
    assert b"STAFF-ONLY-SECRET-NOTE" not in stu.get(f"/case/{case_id}").data


def test_admin_assign_only_to_active_officers(app, make_client, helpers):
    case_id = helpers.make_case(app)
    c = make_client()
    helpers.login(c, "admin1")
    bad = helpers.post(c, f"/case/{case_id}/assign", {"officer_id": helpers.uid(app, "student1")})
    assert bad.status_code == 302
    with app.app_context():
        assert get_db().execute("SELECT assigned_officer_id FROM cases WHERE id=?", (case_id,)).fetchone()[0] is None
    helpers.post(c, f"/case/{case_id}/assign", {"officer_id": helpers.uid(app, "officer1")})
    with app.app_context():
        assert get_db().execute("SELECT assigned_officer_id FROM cases WHERE id=?", (case_id,)).fetchone()[0] == helpers.uid(app, "officer1")


def test_archive_only_when_closed(app, make_client, helpers):
    open_case = helpers.make_case(app, status="In Progress")
    closed_case = helpers.make_case(app, status="Closed")
    c = make_client()
    helpers.login(c, "admin1")
    helpers.post(c, f"/case/{open_case}/archive")
    helpers.post(c, f"/case/{closed_case}/archive")
    with app.app_context():
        db = get_db()
        assert db.execute("SELECT is_archived FROM cases WHERE id=?", (open_case,)).fetchone()[0] == 0
        assert db.execute("SELECT is_archived FROM cases WHERE id=?", (closed_case,)).fetchone()[0] == 1


def test_closed_case_blocks_student_messages(app, make_client, helpers):
    case_id = helpers.make_case(app, student="student1", officer="officer1", status="Closed")
    c = make_client()
    helpers.login(c, "student1")
    helpers.post(c, f"/case/{case_id}/message", {"body": "Can you re-open this?"})
    with app.app_context():
        assert get_db().execute("SELECT COUNT(*) FROM messages").fetchone()[0] == 0


def test_student_and_officer_can_exchange_messages(app, make_client, helpers):
    case_id = helpers.make_case(app, student="student1", officer="officer1")
    off, stu = make_client(), make_client()
    helpers.login(off, "officer1")
    helpers.login(stu, "student1")
    helpers.post(off, f"/case/{case_id}/message", {"body": "Hello Sara, can we talk on Monday?"})
    assert b"can we talk on Monday" in stu.get(f"/case/{case_id}").data


def test_admin_cannot_post_messages(app, make_client, helpers):
    case_id = helpers.make_case(app, officer="officer1")
    c = make_client()
    helpers.login(c, "admin1")
    assert helpers.post(c, f"/case/{case_id}/message", {"body": "hi"}).status_code == 403


def test_admin_user_management(app, make_client, helpers):
    c = make_client()
    helpers.login(c, "admin1")
    r = helpers.post(c, "/admin/users/new", {
        "username": "newstudent", "full_name": "New Student", "email": "n@uni.example",
        "role": "student", "student_id": "S9999999", "course": "MSc CS"})
    assert r.status_code == 200 and b"Temporary password" in r.data
    # Duplicate username is refused
    r = helpers.post(c, "/admin/users/new", {
        "username": "newstudent", "full_name": "Dup", "email": "d@uni.example",
        "role": "student", "student_id": "S8888888", "course": "MSc CS"})
    assert r.status_code == 400
    # Admin cannot disable themselves
    helpers.post(c, f"/admin/users/{helpers.uid(app, 'admin1')}/toggle")
    with app.app_context():
        assert get_db().execute("SELECT is_active FROM users WHERE username='admin1'").fetchone()[0] == 1


def test_non_admin_cannot_manage_users(app, make_client, helpers):
    c = make_client()
    helpers.login(c, "officer1")
    assert helpers.post(c, f"/admin/users/{helpers.uid(app, 'student1')}/toggle").status_code == 403
    assert helpers.post(c, f"/admin/users/{helpers.uid(app, 'student1')}/reset").status_code == 403


def test_profile_page_requires_login_and_shows_own_details(app, make_client, helpers):
    c = make_client()
    assert c.get("/profile").status_code in (302, 401, 403)
    helpers.login(c, "student1")
    r = c.get("/profile")
    assert r.status_code == 200
    assert b"student1" in r.data
    assert b"Submit and track your own support requests" in r.data


def test_admin_case_list_and_dashboard_never_show_case_subjects(app, make_client, helpers):
    """The subject is encrypted case content, so the admin's lists must show the
    case reference instead (least privilege, SR8)."""
    case_id = helpers.make_case(app, subject="PRIVATE-SUBJECT-TEXT")
    admin = make_client()
    helpers.login(admin, "admin1")
    for url in ("/admin/cases", "/admin/cases?filter=unassigned", "/admin/"):
        page = admin.get(url).get_data(as_text=True)
        assert "PRIVATE-SUBJECT-TEXT" not in page, url
    assert f"SC-{case_id:05d}" in admin.get("/admin/cases").get_data(as_text=True)
