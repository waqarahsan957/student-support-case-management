"""Admin overview metrics for server-drawn charts (no JavaScript)."""
from datetime import datetime, timedelta, timezone

from .constants import CATEGORIES, STATUSES
from .db import get_db


def _day_key(days_ago):
    return (datetime.now(timezone.utc).date() - timedelta(days=days_ago)).isoformat()


def intake_pulse(days=14):
    """Daily new-case counts for the last `days` days (oldest → newest)."""
    db = get_db()
    keys = [_day_key(i) for i in range(days - 1, -1, -1)]
    counts = {k: 0 for k in keys}
    rows = db.execute(
        "SELECT substr(submitted_at, 1, 10) AS d, COUNT(*) AS n "
        "FROM cases WHERE submitted_at >= ? GROUP BY d",
        (keys[0] + " 00:00:00",),
    ).fetchall()
    for r in rows:
        if r["d"] in counts:
            counts[r["d"]] = r["n"]
    values = [counts[k] for k in keys]
    peak = max(values) if values else 0
    # SVG column chart: viewBox 0 0 280 80
    bars = []
    n = len(keys)
    gap = 2
    width = (280 - gap * (n - 1)) / n if n else 0
    for i, (key, val) in enumerate(zip(keys, values)):
        h = 0 if peak == 0 else round(val / peak * 64, 2)
        x = round(i * (width + gap), 2)
        y = round(80 - h, 2)
        bars.append({
            "x": x, "y": y, "w": round(width, 2), "h": h,
            "n": val, "label": key[5:],  # MM-DD
            "peak": val == peak and val > 0,
        })
    return {"bars": bars, "peak": peak, "total": sum(values)}


def status_pipeline():
    db = get_db()
    counts = {s: 0 for s in STATUSES}
    for r in db.execute("SELECT status, COUNT(*) AS n FROM cases GROUP BY status"):
        if r["status"] in counts:
            counts[r["status"]] = r["n"]
    total = sum(counts.values())
    rows = []
    for s in STATUSES:
        n = counts[s]
        pct = 0 if total == 0 else round(n / total * 100)
        rows.append({
            "label": s,
            "slug": s.lower().replace(" ", "-"),
            "n": n,
            "pct": pct,
            "w": max(pct, 4) if n else 0,  # CSS width class helper via pct bucket
            "bucket": min(10, max(0, round(pct / 10))),
        })
    return rows, total


def category_mosaic():
    db = get_db()
    counts = {c: 0 for c in CATEGORIES}
    for r in db.execute("SELECT category, COUNT(*) AS n FROM cases GROUP BY category"):
        if r["category"] in counts:
            counts[r["category"]] = r["n"]
    total = sum(counts.values())
    cells = []
    for name in CATEGORIES:
        n = counts[name]
        # size class 1..4 for mosaic tiles
        if total == 0 or n == 0:
            size = 0
        elif n / total >= 0.4:
            size = 4
        elif n / total >= 0.25:
            size = 3
        elif n / total >= 0.1:
            size = 2
        else:
            size = 1
        cells.append({"name": name, "n": n, "size": size})
    return cells, total


def officer_load():
    db = get_db()
    officers = db.execute(
        "SELECT id, full_name FROM users WHERE role = 'officer' AND is_active = 1 "
        "ORDER BY full_name"
    ).fetchall()
    out = []
    peak = 1
    for o in officers:
        active = db.execute(
            "SELECT COUNT(*) FROM cases WHERE assigned_officer_id = ? AND status != 'Closed'",
            (o["id"],),
        ).fetchone()[0]
        waiting = db.execute(
            "SELECT COUNT(*) FROM cases WHERE assigned_officer_id = ? AND status = 'Awaiting Student'",
            (o["id"],),
        ).fetchone()[0]
        closed = db.execute(
            "SELECT COUNT(*) FROM cases WHERE assigned_officer_id = ? AND status = 'Closed'",
            (o["id"],),
        ).fetchone()[0]
        peak = max(peak, active + waiting)
        out.append({
            "name": o["full_name"],
            "active": active,
            "waiting": waiting,
            "closed": closed,
            "load": active + waiting,
        })
    for row in out:
        row["bar"] = min(10, round(row["load"] / peak * 10)) if peak else 0
    return out


def security_meters():
    db = get_db()
    since = (datetime.now(timezone.utc) - timedelta(days=7)).strftime("%Y-%m-%d %H:%M:%S")
    def count(action):
        return db.execute(
            "SELECT COUNT(*) FROM audit.audit_log WHERE action = ? AND ts >= ?",
            (action, since),
        ).fetchone()[0]
    return {
        "failed_logins": count("LOGIN_FAILED"),
        "locked": count("ACCOUNT_LOCKED"),
        "denied": count("ACCESS_DENIED"),
        "uploads_rejected": count("UPLOAD_REJECTED"),
    }


def case_totals():
    db = get_db()
    total = db.execute("SELECT COUNT(*) FROM cases").fetchone()[0]
    open_n = db.execute("SELECT COUNT(*) FROM cases WHERE status != 'Closed'").fetchone()[0]
    closed = db.execute("SELECT COUNT(*) FROM cases WHERE status = 'Closed'").fetchone()[0]
    unassigned = db.execute(
        "SELECT COUNT(*) FROM cases WHERE assigned_officer_id IS NULL AND status != 'Closed'"
    ).fetchone()[0]
    students = db.execute(
        "SELECT COUNT(*) FROM users WHERE role = 'student' AND is_active = 1"
    ).fetchone()[0]
    officers = db.execute(
        "SELECT COUNT(*) FROM users WHERE role = 'officer' AND is_active = 1"
    ).fetchone()[0]
    return {
        "total": total,
        "open": open_n,
        "closed": closed,
        "unassigned": unassigned,
        "students": students,
        "officers": officers,
    }
