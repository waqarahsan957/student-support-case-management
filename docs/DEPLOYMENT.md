# Deployment guide

How to run the Student Support Case Management System securely, from a local demo to a production Linux server, with an optional Docker image.

> **Current status:** the system runs locally only (Option A) and is not deployed on any public server. Sections 4 to 8 describe how it **would** be deployed if the university put it into real use; they are part of the SSDLC deployment stage, not a record of a live system. The Docker image (Option C) has been built and run locally to check that it works.

## 1. Architecture

```
 Browser ──HTTPS──▶ Nginx (TLS, reverse proxy) ──HTTP, localhost only──▶ gunicorn ──▶ Flask app
                                                                                        │
                                                         instance/ (folder mode 700) ◀──┘
                                                           support.db   case data (text fields encrypted)
                                                           audit.db     append-only audit trail
                                                           uploads/     evidence files (encrypted)
                                                           data.key     data encryption key  (600)
                                                           secret_key   session signing key  (600)
```

| Trust boundary | What protects it |
|---|---|
| Internet to Nginx | TLS 1.2+, HSTS, only ports 80 (redirect) and 443 open |
| Nginx to app | App listens on 127.0.0.1 only; one trusted proxy hop (`TRUST_PROXY=1`) |
| App to storage | Dedicated system user, files readable by that user only, sensitive data encrypted before it is written |

## 2. Configuration

All settings are environment variables. Nothing secret is stored in the code or in Git.

| Variable | Default | Purpose |
|---|---|---|
| `SECRET_KEY` | created once in `instance/secret_key` | Signs session cookies. Changing it signs everyone out. |
| `DATA_ENCRYPTION_KEY` | created once in `instance/data.key` | Fernet key that encrypts case text and evidence files. **Losing it means losing that data.** |
| `AUDIT_DATABASE` | `instance/audit.db` | Location of the separate audit database, for example on different or write-once storage. |
| `COOKIE_SECURE` | `0` | Set to `1` when served over HTTPS: cookies get the `Secure` flag and HSTS is sent. |
| `TRUST_PROXY` | `0` | Set to `1` only behind a reverse proxy, so the audit log records the real client IP and the app knows the request was HTTPS. Never set it when the app is reached directly, because clients could then fake their IP. |

Generate keys:

```bash
python -c "import secrets; print(secrets.token_hex(32))"                                  # SECRET_KEY
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"  # DATA_ENCRYPTION_KEY
```

## 3. Option A: local development or demonstration

```bash
python -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m pytest -q                  # all tests should pass
python seed.py                       # demo users and sample cases, passwords printed once
python app.py                        # http://127.0.0.1:5000
```

The built-in server listens on 127.0.0.1 only and runs with debug mode off. It is for development, not for real users.

## 4. Option B: production on a Linux server (Ubuntu 24.04)

### 4.1 System user and folders

```bash
sudo adduser --system --group --home /opt/student-support studentsupport
sudo apt install -y python3-venv nginx certbot python3-certbot-nginx sqlite3
sudo -u studentsupport git clone https://github.com/waqarahsan957/student-support-case-management.git /opt/student-support/app
cd /opt/student-support/app
sudo -u studentsupport python3 -m venv /opt/student-support/venv
sudo -u studentsupport /opt/student-support/venv/bin/pip install -r requirements.txt gunicorn==23.0.0
sudo -u studentsupport mkdir -m 700 instance
```

### 4.2 Secrets file

```bash
sudo mkdir -p /etc/student-support
sudo tee /etc/student-support/env > /dev/null <<'EOF'
SECRET_KEY=paste-generated-value
DATA_ENCRYPTION_KEY=paste-generated-value
COOKIE_SECURE=1
TRUST_PROXY=1
EOF
sudo chown root:studentsupport /etc/student-support/env
sudo chmod 640 /etc/student-support/env
```

Keep a copy of `DATA_ENCRYPTION_KEY` in a password manager or key vault, **not** next to the database backups.

### 4.3 First administrator (no demo data)

```bash
cd /opt/student-support/app
sudo -u studentsupport env $(sudo cat /etc/student-support/env | xargs) \
     /opt/student-support/venv/bin/python seed.py --admin-only
```

This prints one random password once. The administrator must change it at the first sign-in and then creates officer and student accounts from the Users page.

### 4.4 systemd service

`/etc/systemd/system/student-support.service`:

```ini
[Unit]
Description=Student Support Case Management System
After=network.target

[Service]
User=studentsupport
Group=studentsupport
WorkingDirectory=/opt/student-support/app
EnvironmentFile=/etc/student-support/env
ExecStart=/opt/student-support/venv/bin/gunicorn --workers 2 --bind 127.0.0.1:8000 app:app
Restart=on-failure
UMask=0077

# Sandboxing: the service can write only to its instance folder
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/opt/student-support/app/instance
ProtectKernelTunables=true
ProtectControlGroups=true
RestrictSUIDSGID=true

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now student-support
sudo systemctl status student-support
```

Two gunicorn workers are safe with SQLite: audit entries take a write lock before reading the previous hash, so the hash chain cannot fork (tested by `test_concurrent_audit_writes_keep_the_chain_intact`).

### 4.5 Nginx with HTTPS

`/etc/nginx/sites-available/student-support`:

```nginx
server {
    listen 80;
    server_name support.example.ac.uk;
    return 301 https://$host$request_uri;          # never serve the app over plain HTTP
}

server {
    listen 443 ssl;
    server_name support.example.ac.uk;
    # certificate lines are added by certbot

    ssl_protocols TLSv1.2 TLSv1.3;
    server_tokens off;                              # hide the Nginx version
    client_max_body_size 6m;                        # matches the app's own upload limit

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Host $host;
    }
}
```

```bash
sudo ln -s /etc/nginx/sites-available/student-support /etc/nginx/sites-enabled/
sudo nginx -t && sudo systemctl reload nginx
sudo certbot --nginx -d support.example.ac.uk       # free TLS certificate, renews automatically
sudo ufw allow OpenSSH && sudo ufw allow 'Nginx Full' && sudo ufw enable
```

The app itself already sends the Content-Security-Policy, HSTS (when `COOKIE_SECURE=1`), X-Frame-Options and the other security headers, so Nginx does not need to add them.

## 5. Option C: Docker

```bash
docker build -t student-support .
docker volume create student-support-data
docker run -d --name student-support --restart unless-stopped \
  -p 127.0.0.1:8000:8000 \
  -v student-support-data:/app/instance \
  -e SECRET_KEY=... -e DATA_ENCRYPTION_KEY=... -e COOKIE_SECURE=1 -e TRUST_PROXY=1 \
  student-support
docker exec -it student-support python seed.py --admin-only
```

The image runs as an unprivileged user (`appuser`), uses gunicorn, keeps the databases, uploads and keys in the volume (never in the image) and has a health check. Publish the port on 127.0.0.1 only and put the Nginx configuration from section 4.5 in front of it for HTTPS.

## 6. Securing the databases and files

| Item | Permission | Why |
|---|---|---|
| `instance/` | 700, owned by the service user | Nobody else can list or open the data |
| `support.db`, `audit.db` | 600 (set by the app on start) | Only the app reads them |
| `data.key`, `secret_key` | 600 (set by the app when created) | Keys are as sensitive as the data |
| `/etc/student-support/env` | 640, `root:studentsupport` | The service can read it, cannot change it |

**Backups.** Use SQLite's online backup so a copy is never taken in the middle of a write, then encrypt it:

```bash
sqlite3 instance/support.db ".backup '/backup/support-$(date +%F).db'"
sqlite3 instance/audit.db   ".backup '/backup/audit-$(date +%F).db'"
tar czf - /backup/*-$(date +%F).db instance/uploads | gpg --symmetric --cipher-algo AES256 -o /backup/support-$(date +%F).tgz.gpg
```

- Store the encryption key and the backups in **different** places. A stolen backup without the key reveals no case text or evidence.
- Test a restore at least once a term on a separate machine.
- Point `AUDIT_DATABASE` at separate, ideally write-once (WORM) storage, and copy the newest audit hash off the server daily, so even an administrator of the server cannot rewrite history unnoticed.

**Retention.** Closed cases are archived (read-only). When the retention period agreed with the data protection officer ends, an administrator deletes them from the case page; the audit log keeps the case number and who deleted it.

## 7. Go-live checklist

- [ ] Served over HTTPS only; `COOKIE_SECURE=1`; HTTP redirects to HTTPS
- [ ] `TRUST_PROXY=1` only because Nginx is in front; app port bound to 127.0.0.1
- [ ] `SECRET_KEY` and `DATA_ENCRYPTION_KEY` set from the secrets file; data key backed up separately
- [ ] Created with `seed.py --admin-only` (no demo accounts or sample cases)
- [ ] Service runs as `studentsupport`, not root; `instance/` is 700
- [ ] Firewall allows only SSH and HTTPS
- [ ] `python -m pytest -q` passes on the server
- [ ] The audit log page shows "Integrity verified" for the audit chain
- [ ] Encrypted backups scheduled and a restore tested

## 8. Maintenance

- **Updates:** `git pull`, `pip install -r requirements.txt`, run the tests, `sudo systemctl restart student-support`. Run `pip install pip-audit && pip-audit` monthly to find known vulnerabilities in dependencies.
- **Rotating `SECRET_KEY`:** safe at any time; everyone is signed out.
- **Rotating `DATA_ENCRYPTION_KEY`:** not automated in this version. Changing the key without re-encrypting makes existing case text unreadable (the app then shows a placeholder instead of crashing). A future version could use `MultiFernet` to re-encrypt with a new key.
- **Monitoring:** check the audit page regularly for `LOGIN_FAILED`, `ACCOUNT_LOCKED`, `ACCESS_DENIED` and `EVIDENCE_INTEGRITY_FAILED`, and that the chain still verifies.

## 9. Troubleshooting

| Problem | Fix |
|---|---|
| `ModuleNotFoundError: flask` or `cryptography` | Activate the virtual environment, then `pip install -r requirements.txt` |
| Case text shows "could not be decrypted" | The data key changed. Restore the original `DATA_ENCRYPTION_KEY` |
| Everyone was signed out | `SECRET_KEY` changed, or the 8 hour absolute session limit was reached |
| Audit log shows the proxy's IP for every user | Set `TRUST_PROXY=1` (only behind a proxy) and check the `X-Forwarded-For` line in Nginx |
| Login form says "Request could not be verified" over HTTPS | The CSRF token expired; reload the page. If it persists, check that `COOKIE_SECURE=1` is only used with HTTPS |
| 413 error on upload | The file is over 5 MB, or Nginx `client_max_body_size` is lower than 6m |

## 10. Limits of this deployment

SQLite suits one server and the expected load of a single student support service. To run several application servers behind a load balancer, move to PostgreSQL (the SQL is parameterised and close to standard, so the change is contained in `support/db.py`) and keep the audit trail in its own database or a managed append-only log service.
