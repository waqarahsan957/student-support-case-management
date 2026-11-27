"""Create demo accounts and a few sample cases, or only a first administrator.

    python seed.py              demo users and sample cases (development, demos)
    python seed.py --reset      wipe the databases and uploads, then seed again
    python seed.py --admin-only one administrator and nothing else (real deployment).
                                The password must be changed at the first sign-in.

Passwords are RANDOM and printed ONCE here. There are no default passwords in
the code, so there is nothing for an attacker to guess from GitHub.
"""
import os
import sys

from werkzeug.security import generate_password_hash

from support import create_app, crypto, security
from support.db import get_db, utcnow

USERS = [
    # username, full name, email, role, student id, course
    ("admin1", "Amina Admin", "admin1@uni.example", "admin", None, None),
    ("officer1", "Omar Officer", "officer1@uni.example", "officer", None, None),
    ("officer2", "Olivia Officer", "officer2@uni.example", "officer", None, None),
    ("student1", "Sara Student", "student1@uni.example", "student", "S1000001", "BSc Computer Science"),
    ("student2", "Sam Student", "student2@uni.example", "student", "S1000002", "BA Business"),
]

CASES = [
    ("student1", "Wellbeing", "Feeling overwhelmed before exams",
     "I have been struggling to sleep and keep up with revision. I would like to talk to someone.", "officer1", "In Progress"),
    ("student1", "Financial", "Late tuition fee instalment",
     "My sponsor payment is delayed by three weeks. Can the deadline be extended?", None, "New"),
    ("student2", "Accommodation", "Heating broken in my room",
     "The heating has not worked for a week and the temperature is very low at night.", "officer2", "Awaiting Student"),
]


def main():
    reset = "--reset" in sys.argv
    app = create_app()
    if reset:
        # The audit database refuses DELETE (append-only), so a reset removes
        # both database files and the uploads, then builds fresh ones.
        for path in (app.config["DATABASE"], app.config["AUDIT_DATABASE"]):
            if os.path.exists(path):
                os.remove(path)
        folder = app.config["UPLOAD_FOLDER"]
        if os.path.isdir(folder):
            for name in os.listdir(folder):
                os.remove(os.path.join(folder, name))
        app = create_app()
    with app.app_context():
        db = get_db()
        if db.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
            print("Database already has users. Use  python seed.py --reset  to start again.")
            return

        if "--admin-only" in sys.argv:
            password = security.generate_password()
            db.execute(
                "INSERT INTO users (username, full_name, email, password_hash, role, "
                "must_change_password, created_at) VALUES (?,?,?,?, 'admin', 1, ?)",
                ("admin1", "System Administrator", "admin1@uni.example",
                 generate_password_hash(password), utcnow()))
            db.commit()
            print("\nFirst administrator (password shown ONCE, it must be changed at first sign-in):\n")
            print(f"  admin    admin1     {password}\n")
            print("Create officer and student accounts from the Users page after signing in.\n")
            return

        print("\nDemo accounts (passwords are shown ONCE - copy them now):\n")
        ids = {}
        for username, full_name, email, role, sid, course in USERS:
            password = security.generate_password()
            cur = db.execute(
                "INSERT INTO users (username, full_name, email, password_hash, role, student_id, course, "
                "must_change_password, created_at) VALUES (?,?,?,?,?,?,?,0,?)",
                (username, full_name, email, generate_password_hash(password), role, sid, course, utcnow()))
            ids[username] = cur.lastrowid
            print(f"  {role:8} {username:10} {password}")
        now = utcnow()
        for student, category, subject, description, officer, status in CASES:
            db.execute(
                "INSERT INTO cases (student_user_id, category, subject, description, status, "
                "assigned_officer_id, submitted_at, updated_at) VALUES (?,?,?,?,?,?,?,?)",
                (ids[student], category, crypto.encrypt_text(subject), crypto.encrypt_text(description), status,
                 ids[officer] if officer else None, now, now))
        db.commit()
        print("\nDone. Start the app with:  python app.py\n")


if __name__ == "__main__":
    main()
