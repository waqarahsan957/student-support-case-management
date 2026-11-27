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
pip install -r requirements.txt     # installs Flask, cryptography and pytest
python seed.py                      # creates demo users - PASSWORDS ARE PRINTED ONCE, copy them
python app.py                       # open http://127.0.0.1:5000
```

Run the tests:

```bash
python -m pytest -v                 # all 130 tests, all should pass
python -m pytest -m unit            # 34 unit tests: single functions, no server or database
python -m pytest -m integration     # 94 integration tests: Flask test client + real SQLite
python -m pytest -m e2e             # 2 end-to-end tests: real HTTP server, full case journey
```

GitHub Actions (`.github/workflows/tests.yml`) runs all three levels on Python 3.11 and 3.12 for every push and pull request.

Start again from scratch: `python seed.py --reset`

## Security features (and where to find them)

| Control | File |
|---------|------|
| Password hashing (scrypt), lock-out, session handling, role decorators | `support/auth.py` |
| CSRF protection, security headers, input validation, password policy, upload content checks | `support/security.py` |
| Object-level access control (own case / assigned case / admin metadata only), uploads, notes | `support/cases.py` |
| Secure deletes: student deletes own file (open case) or withdraws a New unassigned request; admin deletes archived cases at end of retention. Server-side rules, confirmation tick, CSRF, audit entry | `support/cases.py` |
| Encryption at rest (Fernet from the `cryptography` library) for case subject, description, messages, staff notes and evidence files | `support/crypto.py` |
| Hash-chained, tamper-evident audit log | `support/audit.py` |
| Two separate databases: `support.db` (case data) and `audit.db` (append-only audit trail, edits and deletes blocked by triggers) | `support/db.py` |
| Parameterised SQL + CHECK constraints | `support/db.py` |
| Dashboards, user management, audit page | `support/views.py` |
| 130 automated tests at three levels (unit, integration, end-to-end), run by GitHub Actions on every push | `tests/`, `.github/workflows/tests.yml` |
| Full report (requirements, STRIDE, ethics, risk) | `docs/Security_Report.docx` |

## Project layout

```
app.py                  start the server
seed.py                 demo users and sample cases (random passwords)
requirements.txt
support/                the application package
  __init__.py           app factory + configuration
  auth.py  cases.py  views.py  audit.py  security.py  db.py  crypto.py  stats.py  constants.py
  templates/            HTML pages (Jinja2, auto-escaped)
  static/               style.css, favicon
tests/                  pytest security + functional tests
docs/                   report, trust-boundary diagram
  diagrams/             DFD level 0 and 1, UML use case, class and sequence diagrams
```

## Deployment notes (important for real use)

1. Serve **only over HTTPS** (reverse proxy such as Nginx/Caddy) and set the environment variable `COOKIE_SECURE=1`.
2. Run with a production server (for example `waitress-serve --listen=127.0.0.1:8000 app:app`), not the built-in development server.
3. Set `SECRET_KEY` as an environment variable, or let the app create `instance/secret_key` (never commit it).
4. Set `DATA_ENCRYPTION_KEY` as an environment variable, or let the app create `instance/data.key` (never commit it). **Back this key up separately from the database.** If it is lost, encrypted case text and evidence files cannot be recovered. Generate one with `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`.
5. Keep backups of the `instance/` folder encrypted as well, and store the key in a different place from the backups.
6. The audit trail is a separate file (`instance/audit.db`). Set `AUDIT_DATABASE` to keep it on different, ideally write-once, storage, and periodically copy the newest audit-log hash to another system.
