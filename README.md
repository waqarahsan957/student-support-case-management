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

Requires Python 3.11 or newer. Open a terminal (Command Prompt on Windows, Terminal on Linux) inside the project folder, then follow the steps for your system.

> **Note:** on Windows the command is `python`. On Linux (Ubuntu) the command is `python3`.

### Step 1: Install Python (skip if you already have it)

Check first:

- Windows: `python --version`
- Linux (Ubuntu): `python3 --version`

If you see `Python 3.11` or higher, go to Step 2. If not:

**Windows**

1. Download the latest Python 3 installer from [python.org/downloads](https://www.python.org/downloads/).
2. Run it and **tick "Add python.exe to PATH"** on the first screen, then click "Install Now".
3. Close and reopen Command Prompt, then run `python --version` again.

**Linux (Ubuntu)**

```bash
sudo apt update
sudo apt install python3 python3-venv python3-pip
python3 --version
```

Ubuntu 24.04 or newer ships a suitable Python. On older releases (for example 22.04, which has Python 3.10), install Python 3.11 or newer first.

### Step 2: Set up and run the app

**Windows (Command Prompt)**

```bat
REM create a virtual environment (once)
python -m venv .venv
REM turn it on
.venv\Scripts\activate
REM install Flask, cryptography and pytest
pip install -r requirements.txt
REM run the tests, all should pass
python -m pytest -q
REM demo users and sample cases - PASSWORDS ARE PRINTED ONCE, copy them
python seed.py
REM start the app, then open http://127.0.0.1:5000
python app.py
```

If you use PowerShell and activation is blocked, run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once, then `.venv\Scripts\Activate.ps1`.

**Linux (Ubuntu)**

```bash
python3 -m venv .venv               # create a virtual environment (once)
source .venv/bin/activate           # turn it on
pip install -r requirements.txt     # installs Flask, cryptography and pytest
python3 -m pytest -q                # all tests should pass
python3 seed.py                     # demo users and sample cases - PASSWORDS ARE PRINTED ONCE, copy them
python3 app.py                      # open http://127.0.0.1:5000
```

Next time, only activate the environment and start the app:

- Windows: `.venv\Scripts\activate` then `python app.py`
- Linux: `source .venv/bin/activate` then `python3 app.py`

Run the tests (on Linux, write `python3` instead of `python`):

```bash
python -m pytest -v                 # all 137 tests, all should pass
python -m pytest -m unit            # 34 unit tests: single functions, no server or database
python -m pytest -m integration     # 101 integration tests: Flask test client + real SQLite
python -m pytest -m e2e             # 2 end-to-end tests: real HTTP server, full case journey
```

GitHub Actions (`.github/workflows/tests.yml`) runs all three levels on Python 3.11 and 3.12 for every pull request and every merge into main.

Start again from scratch: `python seed.py --reset` (Linux: `python3 seed.py --reset`)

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
| 137 automated tests at three levels (unit, integration, end-to-end), run by GitHub Actions on every pull request | `tests/`, `.github/workflows/tests.yml` |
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

## Deployment

The full guide is in [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md): configuration, a hardened Linux server setup (gunicorn, systemd sandboxing, Nginx with HTTPS), an optional Docker image, database and key protection, encrypted backups, a go-live checklist and maintenance. In short:

1. Serve **only over HTTPS** behind a reverse proxy, with `COOKIE_SECURE=1` and `TRUST_PROXY=1`.
2. Run with gunicorn as an unprivileged user, never the built-in development server.
3. Set `SECRET_KEY` and `DATA_ENCRYPTION_KEY` as environment variables, and **back up the data key separately from the database**. If it is lost, encrypted case text and evidence cannot be recovered.
4. Start a real deployment with `python seed.py --admin-only` (one administrator, no demo data).
5. Keep the audit trail (`AUDIT_DATABASE`) on separate storage and take encrypted backups.

Docker (optional): `docker build -t student-support .` then see section 5 of the guide.
