# Step-by-step guide (Roman Urdu)

Is project mein ye sab hai: **Flask + SQLite app**, **60 tests**, aur **Security_Report.docx**.
Aap ke paas 2 raaste hain. **Raasta A (Codespaces)** sab se asaan hai, laptop par kuch install nahi karna.

---

## Raasta A: GitHub Codespaces (browser mein, kuch install nahi)

### A1. GitHub repository banayen
1. github.com par login karein.
2. Upar right **+** > **New repository**.
3. Name: `student-support-system`. **Private** select karein. **Add a README file** tick karein. **Create repository**.

### A2. Codespace kholein
1. Repository page par green button **Code** dabayen.
2. **Codespaces** tab > **Create codespace on main**.
3. 1-2 minute mein browser mein VS Code khul jayega.

### A3. Zip file upload karein
1. Meri di hui `student-support-system.zip` ko apne computer se **drag karke** Codespaces ke left side wale **Explorer** mein chhod dein.
2. Neeche **Terminal** mein ye commands ek ek karke chalayen:

```bash
unzip student-support-system.zip -d tmp
cp -r tmp/student-support-system/. .
rm -rf tmp student-support-system.zip
ls
```

`ls` mein `app.py`, `seed.py`, `support`, `tests`, `docs` nazar aane chahiye.

### A4. Install, test, run
```bash
pip install -r requirements.txt
python -m pytest -v
python seed.py
python app.py
```
- `pytest` ke aakhir mein **60 passed** aana chahiye. Is ka screenshot lein (testing ka evidence).
- `seed.py` 5 demo accounts ke **random passwords** ek baar print karta hai. Unhein copy kar lein (notepad mein).
- `python app.py` ke baad neeche ek popup aayega **"Open in Browser"**. Us par click karein. Login page khul jayega.

### A5. App ko try karein (viva se pehle zaroor)
| Kaun | Username | Kya dekhein |
|------|----------|-------------|
| Student | `student1` | New request, file upload, message, status |
| Officer | `officer1` | Assigned case, status badalna, private note, message |
| Admin | `admin1` | Users, case assign, audit log, "integrity verified" |

---

## Raasta B: Apne laptop par (Windows)

1. Python install karein (python.org se **Windows installer (64-bit)**, `Add python.exe to PATH` tick). VS Code band karke dobara kholein.
2. Zip ko extract karein (right click > **Extract All**).
3. VS Code > **File > Open Folder** > extract hua `student-support-system` folder.
4. **Ctrl + `** dabayen (terminal) aur chalayen:

```
pip install -r requirements.txt
python -m pytest -v
python seed.py
python app.py
```
5. Browser mein kholein: http://127.0.0.1:5000

Agar `python` na mile to `py` likh kar try karein (`py -m pip install -r requirements.txt`, `py app.py`).

---

## GitHub par commits (version control ka evidence)

Assignment version control ka evidence maangta hai. **Bari commit ek hi baar mein na karein.** Har hissa kholen, padhen, samjhen, phir commit karein. Is se history asli kaam dikhati hai.

Pehle (sirf ek baar) Codespace terminal mein:
```bash
git config user.name "Aapka Naam"
git config user.email "aapki-email@example.com"
```

Phir ye commits ek ek karke:
```bash
git add .gitignore requirements.txt README.md
git commit -m "Project setup: requirements, gitignore, README"

git add support/constants.py support/db.py
git commit -m "Add database schema with CHECK constraints and parameterised access"

git add support/security.py support/auth.py support/audit.py
git commit -m "Add authentication, lock-out, CSRF, validation and hash-chained audit log"

git add support/__init__.py app.py
git commit -m "Add application factory, secure cookie settings and error handlers"

git add support/cases.py support/views.py
git commit -m "Add case workflows, RBAC, object-level access control and uploads"

git add support/templates support/static
git commit -m "Add professional UI templates and stylesheet"

git add seed.py
git commit -m "Add seed script with random demo passwords"

git add tests
git commit -m "Add 60 automated security and functional tests"

git add docs
git commit -m "Add report: requirements, STRIDE, trust boundaries, ethics, risk evaluation"

git push
```
Aakhir mein GitHub page refresh karke dekhein ke commits nazar aa rahe hain. Report mein repository ka link paste karein.

**Zaroori:** `instance/` folder (database, secret key, uploads) `.gitignore` ki wajah se push nahi hoga. Ye bilkul theek hai, aur ye security ka hissa hai.

---

## Report (`docs/Security_Report.docx`) mein aap ko kya karna hai

1. Title page par **apna naam, student ID, GitHub link** likhein.
2. Poora report **padhein** aur apne alfaaz mein jahan zaroorat ho tabdeel karein. Viva mein aap se poochha jayega.
3. Jab app chal rahi ho to **screenshots** lein (login, student dashboard, officer case, admin audit) aur report ke aakhir mein add karein.
4. `pytest` ka screenshot (60 passed) add karein.

`docs/VIVA_NOTES.md` mein viva ke mumkin sawal aur jawab hain.

---

## Agar kuch na chale

| Masla | Hal |
|-------|-----|
| `pip: command not found` | `python -m pip install -r requirements.txt` |
| Port 5000 busy | `app.py` mein `port=5000` ko `5001` kar dein |
| Login nahi ho raha | `python seed.py --reset` chalayen aur naye passwords copy karein |
| 5 baar galat password se account lock | 15 minute intezar karein ya `python seed.py --reset` |
| Kuch aur error | Error ka screenshot mujhe bhej dein |
