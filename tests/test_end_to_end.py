"""End-to-end tests: the whole system over real HTTP.

A real web server is started on a free local port and each user gets their own
cookie jar, exactly like separate browsers. Every form is submitted with the
CSRF token read from the page HTML, so nothing is short-cut. One test follows
a support case through its full life:

  student submits -> uploads evidence -> admin assigns -> officer works on it
  -> student reads the reply -> officer closes -> admin archives -> audit verified
"""
import http.cookiejar
import re
import threading
import urllib.error
import urllib.parse
import urllib.request
import uuid

import pytest
from werkzeug.serving import make_server

pytestmark = pytest.mark.e2e

PDF = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF"
TOKEN_RE = re.compile(r'name="csrf_token" value="([^"]+)"')


@pytest.fixture()
def server(app):
    """Run the real app on 127.0.0.1 with a free port for the test."""
    srv = make_server("127.0.0.1", 0, app, threaded=True)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()
    thread.join(timeout=5)


class Browser:
    """A tiny browser: keeps its own cookies and reads CSRF tokens from pages."""

    def __init__(self, base):
        self.base = base
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        self.token = None

    def get(self, path):
        try:
            resp = self.opener.open(self.base + path, timeout=10)
        except urllib.error.HTTPError as err:
            return err.code, err.read().decode("utf-8", "replace"), err.headers, path
        body = resp.read()
        text = body.decode("utf-8", "replace") if "text" in resp.headers.get("Content-Type", "") else body
        if isinstance(text, str):
            found = TOKEN_RE.search(text)
            if found:
                self.token = found.group(1)
        return resp.status, text, resp.headers, urllib.parse.urlparse(resp.geturl()).path

    def post(self, path, fields=None, file=None):
        fields = dict(fields or {})
        fields["csrf_token"] = self.token
        if file is None:
            data = urllib.parse.urlencode(fields).encode()
            ctype = "application/x-www-form-urlencoded"
        else:
            data, ctype = _multipart(fields, *file)
        req = urllib.request.Request(self.base + path, data=data, headers={"Content-Type": ctype})
        try:
            resp = self.opener.open(req, timeout=10)
        except urllib.error.HTTPError as err:
            return err.code, err.read().decode("utf-8", "replace"), path
        text = resp.read().decode("utf-8", "replace")
        found = TOKEN_RE.search(text)
        if found:
            self.token = found.group(1)
        return resp.status, text, urllib.parse.urlparse(resp.geturl()).path

    def login(self, username, password):
        self.get("/login")
        return self.post("/login", {"username": username, "password": password})


def _multipart(fields, field_name, filename, content):
    boundary = uuid.uuid4().hex
    parts = []
    for name, value in fields.items():
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode())
    parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{field_name}"; '
                 f'filename="{filename}"\r\nContent-Type: application/octet-stream\r\n\r\n'.encode()
                 + content + b"\r\n")
    parts.append(f"--{boundary}--\r\n".encode())
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


def test_full_case_journey_over_real_http(server, helpers, app):
    student, admin, officer = Browser(server), Browser(server), Browser(server)

    # 1. Student signs in and lands on their own dashboard.
    status, _page, path = student.login("student1", helpers.PASSWORD)
    assert status == 200 and path == "/student/"

    # 2. Student submits a request and is taken to the new case page.
    student.get("/student/new")
    status, page, path = student.post("/student/new", {
        "category": "Wellbeing", "subject": "E2E exam stress",
        "description": "I am finding it hard to cope with exam pressure."})
    assert status == 200 and path.startswith("/case/")
    case_id = int(path.rsplit("/", 1)[1])
    assert "E2E exam stress" in page

    # 3. Student uploads a PDF as evidence.
    status, page, _ = student.post(f"/case/{case_id}/upload", file=("evidence", "gp-letter.pdf", PDF))
    assert status == 200 and "gp-letter.pdf" in page

    # 4. Admin signs in and assigns the case, without ever seeing its content.
    admin.login("admin1", helpers.PASSWORD)
    status, page = admin.get(f"/case/{case_id}")[:2]
    assert status == 200
    assert "hard to cope" not in page and "E2E exam stress" not in page
    status, page, _ = admin.post(f"/case/{case_id}/assign", {"officer_id": helpers.uid(app, "officer1")})
    assert status == 200 and "Case assigned" in page

    # 5. Officer sees it on their board, starts work and replies.
    officer.login("officer1", helpers.PASSWORD)
    assert "E2E exam stress" in officer.get("/officer/")[1]
    officer.get(f"/case/{case_id}")
    officer.post(f"/case/{case_id}/status", {"status": "In Progress"})
    officer.post(f"/case/{case_id}/note", {"note": "Referred to wellbeing team."})
    status, page, _ = officer.post(f"/case/{case_id}/message", {"body": "We can meet on Monday at 10."})
    assert status == 200 and "We can meet on Monday at 10." in page

    # 6. Student reads the reply, cannot see the private staff note,
    #    and can download their evidence intact.
    page = student.get(f"/case/{case_id}")[1]
    assert "We can meet on Monday at 10." in page
    assert "In Progress" in page
    assert "Referred to wellbeing team." not in page
    evidence_id = int(re.search(r"/evidence/(\d+)", page).group(1))
    status, data, headers, _ = student.get(f"/evidence/{evidence_id}")
    assert status == 200 and data == PDF
    assert "attachment" in headers["Content-Disposition"]

    # 7. Officer closes the case; admin archives it.
    officer.get(f"/case/{case_id}")
    officer.post(f"/case/{case_id}/status", {"status": "Closed"})
    admin.get(f"/case/{case_id}")
    status, page, _ = admin.post(f"/case/{case_id}/archive")
    assert status == 200 and "Archived" in page

    # 8. The archived case is read-only for the student.
    page = student.get(f"/case/{case_id}")[1]
    assert "archived" in page.lower() and "Add a file" not in page

    # 9. The audit trail recorded the journey and its hash chain is intact.
    page = admin.get("/admin/audit")[1]
    assert "Integrity verified" in page
    for action in ("CASE_CREATED", "EVIDENCE_UPLOADED", "CASE_ASSIGNED", "STATUS_CHANGED",
                   "MESSAGE_SENT", "EVIDENCE_DOWNLOADED", "CASE_ARCHIVED"):
        assert action in page


def test_security_holds_over_real_http(server, helpers, app):
    """Access control, CSRF and security headers checked on the live server."""
    owner, other, anonymous = Browser(server), Browser(server), Browser(server)
    owner.login("student1", helpers.PASSWORD)
    owner.get("/student/new")
    _status, _page, path = owner.post("/student/new", {
        "category": "Financial", "subject": "Private money worry",
        "description": "My loan payment has not arrived yet."})
    case_id = int(path.rsplit("/", 1)[1])

    # Not signed in: sent to the login page.
    status, _page, _headers, path = anonymous.get(f"/case/{case_id}")
    assert path == "/login"

    # Another student: 404, so the case number is not even confirmed to exist.
    other.login("student2", helpers.PASSWORD)
    assert other.get(f"/case/{case_id}")[0] == 404

    # A forged form without the right CSRF token is refused.
    owner.token = "forged-token"
    assert owner.post(f"/case/{case_id}/message", {"body": "hi"})[0] == 400

    # Security headers are sent by the real server.
    _status, _page, headers, _path = owner.get("/student/")
    assert "default-src 'self'" in headers["Content-Security-Policy"]
    assert headers["X-Frame-Options"] == "DENY"
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Cache-Control"] == "no-store"
    cookie = [c for c in owner.opener.handlers if isinstance(c, urllib.request.HTTPCookieProcessor)][0]
    session = [c for c in cookie.cookiejar if c.name == "session"][0]
    assert session.has_nonstandard_attr("HttpOnly")
