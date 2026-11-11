"""Security helpers: CSRF, input validation, password rules, file checks, headers."""
import hmac
import re
import secrets

from flask import abort, current_app, g, request, session

from .constants import (
    CATEGORIES,
    MAX_DESCRIPTION,
    MAX_SUBJECT,
    ROLES,
)

# ---------------------------------------------------------------- CSRF -----
# A CSRF attack makes a logged-in user's browser send a request they did not
# intend. Every POST must carry a secret random token that only our own pages
# know, so a malicious website cannot forge it.


def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_urlsafe(32)
    return session["_csrf"]


def csrf_protect():
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        expected = session.get("_csrf")
        sent = request.form.get("csrf_token", "")
        # Reject if there is no token on the server side at all, otherwise two
        # empty strings would compare as "equal".
        if not expected or not hmac.compare_digest(sent, expected):
            abort(400)


# ----------------------------------------------------- response headers -----
def add_security_headers(response):
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'none'; style-src 'self'; img-src 'self'; "
        "frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
    if request.endpoint != "static":
        # Pages contain personal data: do not let the browser cache them.
        response.headers["Cache-Control"] = "no-store"
    if current_app.config.get("COOKIE_SECURE_ENABLED"):
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


# ------------------------------------------------------ text validation -----
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{3,32}$")
STUDENT_ID_RE = re.compile(r"^[A-Za-z0-9]{4,20}$")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}\.[^@\s]{2,}$")


def clean_text(value, max_len):
    """Trim, drop control characters (keep newlines/tabs) and cap the length."""
    value = (value or "").replace("\r\n", "\n").strip()
    value = _CONTROL.sub("", value)
    return value[: max_len + 1]  # +1 so callers can detect "too long"


def validate_case_form(form):
    subject = clean_text(form.get("subject"), MAX_SUBJECT)
    description = clean_text(form.get("description"), MAX_DESCRIPTION)
    category = form.get("category", "")
    errors = []
    if category not in CATEGORIES:
        errors.append("Please choose a valid support category.")
    if not (3 <= len(subject) <= MAX_SUBJECT):
        errors.append(f"Subject must be 3 to {MAX_SUBJECT} characters.")
    if not (10 <= len(description) <= MAX_DESCRIPTION):
        errors.append(f"Description must be 10 to {MAX_DESCRIPTION} characters.")
    return errors, {"category": category, "subject": subject, "description": description}


def validate_new_user(form):
    data = {
        "username": clean_text(form.get("username"), 32),
        "full_name": clean_text(form.get("full_name"), 100),
        "email": clean_text(form.get("email"), 254),
        "role": form.get("role", ""),
        "student_id": clean_text(form.get("student_id"), 20) or None,
        "course": clean_text(form.get("course"), 100) or None,
    }
    errors = []
    if not USERNAME_RE.match(data["username"]):
        errors.append("Username: 3-32 characters, letters, numbers, . _ - only.")
    if not (2 <= len(data["full_name"]) <= 100):
        errors.append("Full name must be 2 to 100 characters.")
    if not EMAIL_RE.match(data["email"]):
        errors.append("Please enter a valid email address.")
    if data["role"] not in ROLES:
        errors.append("Please choose a valid role.")
    if data["role"] == "student":
        if not data["student_id"] or not STUDENT_ID_RE.match(data["student_id"]):
            errors.append("Students need a Student ID (4-20 letters/numbers).")
        if not data["course"]:
            errors.append("Students need a course / programme.")
    else:
        data["student_id"] = None
        data["course"] = None
    return errors, data


# ------------------------------------------------------ password rules -----
# Follows NIST SP 800-63B: length matters more than complexity rules, and
# known-bad passwords are blocked.
COMMON_PASSWORDS = {
    "password", "password1", "password123", "123456789012", "qwertyuiopas",
    "letmein12345", "welcome12345", "admin1234567", "iloveyou1234",
    "changeme1234", "student12345", "university123", "passw0rd1234",
}


def validate_password(password, username=""):
    errors = []
    if len(password) < 12:
        errors.append("Password must be at least 12 characters long.")
    if len(password) > 128:
        errors.append("Password must be at most 128 characters long.")
    lowered = password.lower()
    if lowered in COMMON_PASSWORDS:
        errors.append("That password is too common. Choose something less guessable.")
    if username and username.lower() in lowered:
        errors.append("Password must not contain your username.")
    if len(set(password)) < 5:
        errors.append("Password is too repetitive.")
    return errors


def generate_password():
    """Random temporary password that always satisfies the policy."""
    while True:
        candidate = secrets.token_urlsafe(12) + "7"
        if not validate_password(candidate):
            return candidate


# ------------------------------------------------------- file checking -----
# We never trust the filename or the browser-reported type. We also look at the
# first bytes of the file ("magic bytes") to confirm it really is that type.
def content_matches_extension(ext, data):
    if ext == "pdf":
        return data.startswith(b"%PDF-")
    if ext == "png":
        return data.startswith(b"\x89PNG\r\n\x1a\n")
    if ext in ("jpg", "jpeg"):
        return data.startswith(b"\xff\xd8\xff")
    if ext == "docx":
        return data.startswith(b"PK\x03\x04")
    if ext == "txt":
        if b"\x00" in data:
            return False
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            return False
        return True
    return False
