# Secure Student Support Case Management System

A secure web application for a university Student Support Service (module COM7033).
Built with **Python 3, Flask and SQLite**. No JavaScript, no external services.

## Business goal and how the system supports it

The Student Support Service currently handles sensitive requests (wellbeing, finance, disability, academic issues) by email and spreadsheets, which are hard to control and audit. This system gives the service one place to receive requests, assign them to the right officer, track progress and keep an accountable record. It supports the business goals of faster, more consistent support, protection of special-category student data (UK GDPR), and clear evidence of who accessed what. Full analysis is in `docs/Security_Report.docx`.

| Role | What they can do |
|------|------------------|
| **Student** | Submit support requests, view own cases and status, upload evidence, message the assigned officer |
| **Support Officer** | View assigned cases, update status, add private notes, message the student |
| **Administrator** | Create/disable users, reset passwords, assign and archive cases, read the audit log (case *content* is hidden from admins) |

## Quick start

```bash
pip install -r requirements.txt     # installs Flask (+ pytest)
python seed.py                      # creates demo users - PASSWORDS ARE PRINTED ONCE, copy them
python app.py                       # open http://127.0.0.1:5000
```

Run the tests:

```bash
python -m pytest -v                 # 60 tests, all should pass
```

Start again from scratch: `python seed.py --reset`

## Security features (and where to find them)

| Control | File |
|---------|------|
| Password hashing (scrypt), lock-out, session handling, role decorators | `support/auth.py` |
| CSRF protection, security headers, input validation, password policy, upload content checks | `support/security.py` |
| Object-level access control (own case / assigned case / admin metadata only), uploads, notes | `support/cases.py` |
| Hash-chained, tamper-evident audit log | `support/audit.py` |
| Parameterised SQL + CHECK constraints | `support/db.py` |
| Dashboards, user management, audit page | `support/views.py` |
| 60 automated tests | `tests/` |
| Full report (requirements, STRIDE, ethics, risk) | `docs/Security_Report.docx` |

## Project layout

```
app.py                  start the server
seed.py                 demo users and sample cases (random passwords)
requirements.txt
support/                the application package
  __init__.py           app factory + configuration
  auth.py  cases.py  views.py  audit.py  security.py  db.py  constants.py
  templates/            HTML pages (Jinja2, auto-escaped)
  static/               style.css, favicon
tests/                  pytest security + functional tests
docs/                   report, trust-boundary diagram, guides
```

## Deployment notes (important for real use)

1. Serve **only over HTTPS** (reverse proxy such as Nginx/Caddy) and set the environment variable `COOKIE_SECURE=1`.
2. Run with a production server (for example `waitress-serve --listen=127.0.0.1:8000 app:app`), not the built-in development server.
3. Set `SECRET_KEY` as an environment variable, or let the app create `instance/secret_key` (never commit it).
4. Use full-disk encryption and encrypted backups for the `instance/` folder (database and evidence files).
5. Periodically copy the newest audit-log hash to another system.

## Suggested Git commit sequence

See `docs/STEP_BY_STEP_GUIDE_URDU.md`, section "GitHub par commits".
