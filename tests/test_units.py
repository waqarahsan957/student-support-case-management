"""Unit tests: one function at a time, no web server and no database.

They are fast and pin down the security rules themselves, so a change that
weakens a rule fails here before anything else runs.
"""
import pytest
from cryptography.fernet import Fernet
from flask import Flask

from support import audit, crypto, security
from support.constants import MAX_SUBJECT
from support.views import _status_counts, _status_segments

pytestmark = pytest.mark.unit


# ------------------------------------------------------------ text input ---
def test_clean_text_trims_and_removes_control_characters():
    assert security.clean_text("  hello\x00\x07 world \r\n", 50) == "hello world"


def test_clean_text_keeps_newlines_and_caps_length():
    assert security.clean_text("a\nb", 10) == "a\nb"
    # one character longer than the limit, so the caller can detect "too long"
    assert len(security.clean_text("x" * 500, 100)) == 101


def test_clean_text_handles_missing_value():
    assert security.clean_text(None, 10) == ""


@pytest.mark.parametrize("form, problem", [
    ({"category": "Hacking", "subject": "Valid subject", "description": "A long enough description"}, "category"),
    ({"category": "Academic", "subject": "ab", "description": "A long enough description"}, "subject"),
    ({"category": "Academic", "subject": "Valid subject", "description": "short"}, "description"),
    ({"category": "Academic", "subject": "x" * (MAX_SUBJECT + 1), "description": "A long enough description"}, "subject"),
])
def test_case_form_rejects_bad_input(form, problem):
    errors, _clean = security.validate_case_form(form)
    assert errors, f"expected an error about the {problem}"


def test_case_form_accepts_good_input():
    errors, clean = security.validate_case_form(
        {"category": "Wellbeing", "subject": "  Need help  ", "description": "I would like some support."})
    assert errors == []
    assert clean["subject"] == "Need help"


# --------------------------------------------------------- password policy ---
@pytest.mark.parametrize("password", [
    "short1",                      # under 12 characters
    "password123",                 # too short and common
    "aaaaaaaaaaaaaaaa",            # repetitive
    "x" * 129,                     # over 128 characters
])
def test_weak_passwords_are_rejected(password):
    assert security.validate_password(password)


def test_password_containing_username_is_rejected():
    assert security.validate_password("student1-is-great!", username="student1")


def test_strong_password_is_accepted():
    assert security.validate_password("Correct-Horse-Battery-9") == []


def test_generated_passwords_always_meet_the_policy():
    for _ in range(25):
        assert security.validate_password(security.generate_password()) == []


# ------------------------------------------------------------- magic bytes ---
@pytest.mark.parametrize("ext, data, ok", [
    ("pdf", b"%PDF-1.7 ...", True),
    ("pdf", b"MZ\x90\x00 an exe", False),          # an .exe renamed to .pdf
    ("png", b"\x89PNG\r\n\x1a\n....", True),
    ("png", b"GIF89a", False),
    ("jpg", b"\xff\xd8\xff\xe0", True),
    ("docx", b"PK\x03\x04", True),
    ("txt", "plain text é".encode("utf-8"), True),
    ("txt", b"binary\x00data", False),
    ("txt", b"\xff\xfe\xfa", False),                # not valid UTF-8
    ("exe", b"MZ", False),                          # unknown type is never allowed
])
def test_file_content_must_match_its_extension(ext, data, ok):
    assert security.content_matches_extension(ext, data) is ok


# ------------------------------------------------------------- audit hash ---
def test_audit_hash_is_deterministic_and_sensitive_to_every_field():
    fields = ["0" * 64, "2026-11-27 10:00:00", 1, "admin1", "LOGIN_SUCCESS", None, None, "", "127.0.0.1"]
    h = audit._hash(*fields)
    assert h == audit._hash(*fields) and len(h) == 64
    for i in range(len(fields)):
        changed = list(fields)
        changed[i] = "tampered"
        assert audit._hash(*changed) != h


# ------------------------------------------------------------- encryption ---
@pytest.fixture()
def crypto_app():
    """A bare Flask app holding only a Fernet key (no database)."""
    app = Flask(__name__)
    app.config["DATA_ENCRYPTION_KEY"] = Fernet.generate_key()
    crypto.init_app(app)
    with app.app_context():
        yield app


def test_encrypt_then_decrypt_returns_the_original(crypto_app):
    token = crypto.encrypt_text("Wellbeing: struggling to sleep")
    assert token != "Wellbeing: struggling to sleep"
    assert crypto.decrypt_text(token) == "Wellbeing: struggling to sleep"


def test_same_text_encrypts_differently_each_time(crypto_app):
    """Fernet uses a random IV, so equal texts cannot be spotted in the database."""
    assert crypto.encrypt_text("same") != crypto.encrypt_text("same")


def test_none_stays_none(crypto_app):
    assert crypto.encrypt_text(None) is None and crypto.decrypt_text(None) is None


def test_changed_ciphertext_is_detected(crypto_app):
    token = crypto.encrypt_text("original")
    tampered = token[:-6] + ("A" if token[-6] != "A" else "B") + token[-5:]
    assert crypto.decrypt_text(tampered) == crypto.UNREADABLE


def test_decrypt_rows_only_touches_the_named_fields(crypto_app):
    rows = [{"id": 1, "subject": crypto.encrypt_text("Hello"), "status": "New"}]
    assert crypto.decrypt_rows(rows, ("subject",)) == [{"id": 1, "subject": "Hello", "status": "New"}]


def test_file_bytes_round_trip(crypto_app):
    data = b"%PDF-1.4 evidence"
    assert crypto.decrypt_bytes(crypto.encrypt_bytes(data)) == data


# ------------------------------------------------------- dashboard maths ---
def test_status_counts_and_chart_segments():
    rows = [{"status": "New"}, {"status": "New"}, {"status": "Closed"}, {"status": "In Progress"}]
    counts = _status_counts(rows)
    assert counts == {"New": 2, "In Progress": 1, "Awaiting Student": 0, "Closed": 1}
    segments, total = _status_segments(counts)
    assert total == 4
    assert [s["label"] for s in segments] == ["New", "In Progress", "Closed"]   # empty status skipped
    assert segments[0]["width"] == 50.0
    assert round(sum(s["width"] for s in segments)) == 100


def test_chart_segments_for_no_cases():
    assert _status_segments({"New": 0, "In Progress": 0, "Awaiting Student": 0, "Closed": 0}) == ([], 0)
