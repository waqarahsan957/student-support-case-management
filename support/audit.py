"""Tamper-evident audit logging.

Every important action writes one row. Each row contains a SHA-256 hash that
covers its own content PLUS the hash of the previous row (a "hash chain", the
same idea as a blockchain). If somebody edits or deletes an old row, every
hash after it stops matching and verify_chain() reports exactly where.

What is NOT logged on purpose: passwords, case descriptions, message text,
note text (we log IDs only). The log must not become a second copy of
sensitive data.
"""
import hashlib

from flask import g, has_request_context, request

from .db import get_db, utcnow

GENESIS = "0" * 64


def _hash(prev_hash, ts, actor_id, actor_username, action, target_type, target_id, details, ip):
    parts = [prev_hash, ts, actor_id, actor_username, action, target_type, target_id, details, ip]
    text = "|".join("" if p is None else str(p) for p in parts)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def log(action, target_type=None, target_id=None, details="", actor=None):
    db = get_db()
    user = actor if actor is not None else getattr(g, "user", None)
    actor_id = user["id"] if user is not None else None
    actor_username = user["username"] if user is not None else None
    ip = request.remote_addr if has_request_context() else None
    ts = utcnow()
    details = (details or "")[:500]

    # Take the write lock BEFORE reading the previous hash. Otherwise two
    # requests running at the same time (threaded or multi-worker server) could
    # both read the same prev_hash and fork the chain. BEGIN IMMEDIATE locks
    # every attached database, so audit rows are written strictly one at a time.
    # If the request already changed data, its transaction holds the lock already.
    if not db.in_transaction:
        db.execute("BEGIN IMMEDIATE")
    last = db.execute("SELECT entry_hash FROM audit.audit_log ORDER BY id DESC LIMIT 1").fetchone()
    prev_hash = last["entry_hash"] if last else GENESIS
    entry_hash = _hash(prev_hash, ts, actor_id, actor_username, action,
                       target_type, target_id, details, ip)
    db.execute(
        "INSERT INTO audit.audit_log (ts, actor_id, actor_username, action, target_type, "
        "target_id, details, ip_address, prev_hash, entry_hash) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (ts, actor_id, actor_username, action, target_type, target_id, details, ip,
         prev_hash, entry_hash),
    )
    # One commit saves the business change AND its audit row, in both
    # database files, together (atomic commit across attached databases).
    db.commit()


def verify_chain():
    """Return (is_ok, number_of_rows, first_bad_row_id_or_None)."""
    db = get_db()
    prev = GENESIS
    count = 0
    for row in db.execute("SELECT * FROM audit.audit_log ORDER BY id ASC"):
        count += 1
        expected = _hash(row["prev_hash"], row["ts"], row["actor_id"], row["actor_username"],
                         row["action"], row["target_type"], row["target_id"],
                         row["details"], row["ip_address"])
        if row["prev_hash"] != prev or row["entry_hash"] != expected:
            return False, count, row["id"]
        prev = row["entry_hash"]
    return True, count, None
