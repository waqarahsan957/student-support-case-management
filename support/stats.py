"""Admin overview metrics for server-drawn charts (no JavaScript).

Every function here returns plain numbers and simple shapes (bar heights,
widths, size classes) that the admin dashboard template turns into SVG or CSS
classes. Doing the maths on the server keeps the page free of scripts, which
is what the strict Content-Security-Policy (script-src 'none') requires.

Privacy: these queries only COUNT rows by status, category, date and officer.
They never read the case subject, description, messages or notes, so the
administrator's dashboard cannot reveal case content (least privilege).
All queries are parameterised or use fixed SQL text.
"""
from datetime import datetime, timedelta, timezone

from .constants import CATEGORIES, STATUSES
from .db import get_db


def _day_key(days_ago):
    """The date `days_ago` days before today (UTC) as 'YYYY-MM-DD'."""
    return (datetime.now(timezone.utc).date() - timedelta(days=days_ago)).isoformat()


def intake_pulse(days=14):
    """Daily new-case counts for the last `days` days (oldest → newest).

    Returns the bars for a small SVG column chart plus the peak and total.
    """
    db = get_db()
    # One key per day, oldest first, each starting at 0 so quiet days still show.
    keys = [_day_key(i) for i in range(days - 1, -1, -1)]
    counts = {k: 0 for k in keys}
    # Group by the date part of the timestamp ('YYYY-MM-DD HH:MM:SS' -> first 10 chars).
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
    # SVG column chart: viewBox 0 0 280 80. The tallest bar is 64 units high,
    # leaving room above it; bars are spread evenly with a 2-unit gap.
    bars = []
    n = len(keys)
    gap = 2
    width = (280 - gap * (n - 1)) / n if n else 0
    for i, (key, val) in enumerate(zip(keys, values)):
        h = 0 if peak == 0 else round(val / peak * 64, 2)
        x = round(i * (width + gap), 2)
        y = round(80 - h, 2)          # SVG y grows downwards, so bars start from the bottom
        bars.append({
            "x": x, "y": y, "w": round(width, 2), "h": h,
            "n": val, "label": key[5:],  # MM-DD
            "peak": val == peak and val > 0,   # highlights the busiest day
        })
    return {"bars": bars, "peak": peak, "total": sum(values)}


def status_pipeline():
    """How many cases are in each status, with percentages for the bar widths.

    Returns (rows, total). Each row has a CSS-safe slug for colouring and a
    10 percent "bucket", because the CSP forbids inline style="width:...".
    """
    db = get_db()
    counts = {s: 0 for s in STATUSES}
    for r in db.execute("SELECT status, COUNT(*) AS n FROM cases GROUP BY status"):
        if r["status"] in counts:     # ignore anything outside the known statuses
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
            "w": max(pct, 4) if n else 0,  # a status with cases is always at least a sliver wide
            "bucket": min(10, max(0, round(pct / 10))),   # 0..10, used as a CSS class
        })
    return rows, total


def category_mosaic():
    """Case counts per support category, sized into tiles for the mosaic.

    Returns (cells, total). The tile size (0 to 4) grows with the category's
    share of all cases, so the busiest categories stand out at a glance.
    """
    db = get_db()
    counts = {c: 0 for c in CATEGORIES}
    for r in db.execute("SELECT category, COUNT(*) AS n FROM cases GROUP BY category"):
        if r["category"] in counts:
            counts[r["category"]] = r["n"]
    total = sum(counts.values())
    cells = []
    for name in CATEGORIES:
        n = counts[name]
        # Size class: 0 = empty, then 1..4 by share of all cases (10%, 25%, 40% steps).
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
    """Workload per active support officer, so the admin can assign fairly.

    'load' counts open work (active plus awaiting the student); 'bar' scales it
    to 0..10 against the busiest officer for the CSS bar class. Only counts are
    read, never case content.
    """
    db = get_db()
    officers = db.execute(
        "SELECT id, full_name FROM users WHERE role = 'officer' AND is_active = 1 "
        "ORDER BY full_name"
    ).fetchall()
    out = []
    peak = 1                          # start at 1 so the division below never divides by zero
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
    # Second pass: now that the busiest officer is known, scale every bar to it.
    for row in out:
        row["bar"] = min(10, round(row["load"] / peak * 10)) if peak else 0
    return out


def security_meters():
    """Security events from the audit log in the last 7 days.

    These four counters give the administrator an early warning of password
    guessing (failed sign-ins, lock-outs), snooping (refused access) and
    malicious uploads (rejected files).
    """
    db = get_db()
    since = (datetime.now(timezone.utc) - timedelta(days=7)).strftime("%Y-%m-%d %H:%M:%S")

    def count(action):
        # The action name is one of the fixed strings below and is still passed
        # as a parameter, never pasted into the SQL text.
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
    """Headline numbers for the KPI tiles at the top of the admin dashboard."""
    db = get_db()
    total = db.execute("SELECT COUNT(*) FROM cases").fetchone()[0]
    open_n = db.execute("SELECT COUNT(*) FROM cases WHERE status != 'Closed'").fetchone()[0]
    closed = db.execute("SELECT COUNT(*) FROM cases WHERE status = 'Closed'").fetchone()[0]
    # Open cases nobody is working on yet: the admin's main to-do list.
    unassigned = db.execute(
        "SELECT COUNT(*) FROM cases WHERE assigned_officer_id IS NULL AND status != 'Closed'"
    ).fetchone()[0]
    # Only active accounts count; disabled users are kept for the record but excluded.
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
