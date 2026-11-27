"""Encryption at rest for the most sensitive case data.

WHY
Support cases can describe mental health, money problems or disability. If the
database file or the uploads folder is copied (stolen laptop, lost backup,
mis-configured server), that text must not be readable. Password hashing does
not help here because staff need to read the text again, so we use reversible
ENCRYPTION with a key that is kept apart from the data.

WHAT IS ENCRYPTED
  cases.subject, cases.description, messages.body, staff_notes.note
  and the bytes of every uploaded evidence file.
Fields that are needed for searching, sorting, counting and access checks
(ids, status, category, dates, assigned officer) stay readable. This trade-off
is explained in the report.

HOW
We use Fernet from the well-known `cryptography` library (we do NOT write our
own cipher). Fernet = AES-128 in CBC mode + HMAC-SHA256. The HMAC means a
changed ciphertext is rejected instead of silently decrypting to rubbish, so
it also protects INTEGRITY, not only confidentiality.

THE KEY
Taken from the DATA_ENCRYPTION_KEY environment variable, otherwise created
once in instance/data.key (file mode 600, never committed: see .gitignore).
It is a different key from the Flask SECRET_KEY, so leaking one does not
leak the other.
"""
import os

from cryptography.fernet import Fernet, InvalidToken
from flask import current_app

# Every Fernet token starts with these characters (version byte 0x80, base64).
_TOKEN_PREFIX = "gAAAAA"

# Shown instead of crashing if a value cannot be decrypted (for example the
# key file was replaced). The real value is never guessed or exposed.
UNREADABLE = "[This text could not be decrypted with the current key]"

# Table and column pairs that hold encrypted text.
ENCRYPTED_COLUMNS = (
    ("cases", "subject"),
    ("cases", "description"),
    ("messages", "body"),
    ("staff_notes", "note"),
)


def load_key(instance_path):
    """Return the data key: environment first, else the key file (made once)."""
    env_key = os.environ.get("DATA_ENCRYPTION_KEY")
    if env_key:
        return env_key.encode()
    path = os.path.join(instance_path, "data.key")
    if not os.path.exists(path):
        with open(path, "wb") as fh:
            fh.write(Fernet.generate_key())
        try:
            os.chmod(path, 0o600)  # only the owner can read it
        except OSError:
            pass  # Windows does not support this; documented in DEPLOYMENT.md
    with open(path, "rb") as fh:
        return fh.read().strip()


def init_app(app):
    """Build one Fernet object for the app. Fails fast if the key is invalid."""
    key = app.config.get("DATA_ENCRYPTION_KEY") or load_key(app.instance_path)
    app.extensions["fernet"] = Fernet(key)


def _fernet():
    return current_app.extensions["fernet"]


# ------------------------------------------------------------------ text ---
def encrypt_text(value):
    """Encrypt a string. None stays None."""
    if value is None:
        return None
    return _fernet().encrypt(value.encode("utf-8")).decode("ascii")


def decrypt_text(token):
    """Decrypt a string made by encrypt_text. None stays None."""
    if token is None:
        return None
    try:
        return _fernet().decrypt(token.encode("ascii")).decode("utf-8")
    except (InvalidToken, UnicodeError):
        return UNREADABLE


def decrypt_rows(rows, fields):
    """Turn database rows into dicts with the given fields decrypted."""
    out = []
    for row in rows:
        item = dict(row)
        for field in fields:
            if field in item:
                item[field] = decrypt_text(item[field])
        out.append(item)
    return out


# ----------------------------------------------------------------- files ---
def encrypt_bytes(data):
    return _fernet().encrypt(data)


def decrypt_bytes(token):
    """Raises InvalidToken if the file was changed or the key is wrong."""
    return _fernet().decrypt(token)


# ------------------------------------------------------------- migration ---
def _looks_encrypted(value):
    return isinstance(value, str) and value.startswith(_TOKEN_PREFIX)


def encrypt_existing_data(db, upload_folder):
    """One-off upgrade for databases created before encryption was added.

    Encrypts any plain-text value and any plain uploaded file it finds.
    Safe to run on every start: values that are already encrypted are skipped.
    Returns how many items were encrypted.
    """
    changed = 0
    for table, column in ENCRYPTED_COLUMNS:
        # Table and column names come from the constant above, never from users.
        rows = db.execute(f"SELECT id, {column} FROM {table}").fetchall()
        for row in rows:
            value = row[column]
            if value is not None and not _looks_encrypted(value):
                db.execute(f"UPDATE {table} SET {column} = ? WHERE id = ?",
                           (encrypt_text(value), row["id"]))
                changed += 1
    if os.path.isdir(upload_folder):
        for row in db.execute("SELECT stored_name FROM evidence").fetchall():
            path = os.path.join(upload_folder, row["stored_name"])
            if not os.path.isfile(path):
                continue
            with open(path, "rb") as fh:
                data = fh.read()
            if data.startswith(_TOKEN_PREFIX.encode()):
                continue
            with open(path, "wb") as fh:
                fh.write(encrypt_bytes(data))
            changed += 1
    if changed:
        db.commit()
    return changed
