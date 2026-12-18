# Security Fixes Summary

This repo contains a small Flask app (`vulnerable_app.py`) with 5
deliberately planted OWASP Top 10 (2021) flaws, and a fixed version
(`app.py`) where each one is closed. `tests/test_security.py` contains
automated tests that prove each flaw is actually closed in `app.py`.

---

## Flaw 1 — SQL Injection (A03:2021 – Injection)

**Where:** `/login`

**Before (`vulnerable_app.py`):**
```python
query = (
    "SELECT * FROM users WHERE username = '"
    + username
    + "' AND password = '"
    + password
    + "'"
)
user = conn.execute(query).fetchone()
```
A username of `admin' --` closes the string and comments out the
password check, logging in as `admin` with no valid password.

**After (`app.py`):**
```python
user = conn.execute(
    "SELECT * FROM users WHERE username = ?", (username,)
).fetchone()
if user and check_password_hash(user["password_hash"], password):
    ...
```
The username is bound as a parameter, so it is always treated as
data, never as part of the SQL command.

**Test proving it's closed:** `test_flaw1_sql_injection_login_bypass_is_blocked`
— logging in with `alice' --` now returns `401 invalid credentials`
instead of a successful session.

---

## Flaw 2 — Broken Access Control / IDOR (A01:2021)

**Where:** `/notes/<note_id>`

**Before:**
```python
@app.route("/notes/<note_id>")
def view_note(note_id):
    note = conn.execute("SELECT * FROM notes WHERE id = ?", (note_id,)).fetchone()
    return note["content"]
```
Any logged-in user can read any note by changing the id in the URL.

**After:**
```python
if not current_user_id:
    abort(401)
...
if note["user_id"] != current_user_id:
    abort(403)
return escape(note["content"])
```
The note's owner is compared against the logged-in user before the
content is returned.

**Test proving it's closed:** `test_flaw2_user_cannot_read_another_users_note`
— user `bob` requesting `alice`'s note now gets `403 Forbidden`.
`test_flaw2_owner_can_read_their_own_note` confirms legitimate access
still works.

---

## Flaw 3 — Cryptographic Failures / plaintext passwords (A02:2021)

**Where:** `/register`

**Before:**
```python
conn.execute(
    "INSERT INTO users (username, password) VALUES (?, ?)",
    (username, password),
)
```
The password is stored exactly as typed. A database leak exposes
every user's real password.

**After:**
```python
password_hash = generate_password_hash(password)
conn.execute(
    "INSERT INTO users (username, password_hash) VALUES (?, ?)",
    (username, password_hash),
)
```
Passwords are hashed (PBKDF2-SHA256, salted) before storage, and
`check_password_hash` is used to verify on login instead of a direct
string comparison.

**Test proving it's closed:** `test_flaw1_password_is_stored_as_hash_not_plaintext`
confirms the stored value is a hash (contains hash-format separators),
never the raw password.

---

## Flaw 4 — Security Misconfiguration / hardcoded secrets (A05:2021)

**Where:** module-level config

**Before:**
```python
app.secret_key = "super-secret-key-123"
ADMIN_USER = "admin"
ADMIN_PASSWORD = "admin123"
```
The session-signing key and a working admin password are committed
to source control, visible to anyone with repo access.

**After:**
```python
SECRET_KEY = os.environ.get("APP_SECRET_KEY")
if not SECRET_KEY or SECRET_KEY == "super-secret-key-123":
    raise RuntimeError("APP_SECRET_KEY must be set to a random value")
app.secret_key = SECRET_KEY
```
The key is supplied at deploy time via an environment variable and
the app refuses to start with a missing or known-default value.
There is no hardcoded admin account at all — admins are just a flag
on a normally-registered user.

**Test proving it's closed:** `test_flaw4_secret_key_is_not_the_old_hardcoded_value`
and `test_flaw4_no_hardcoded_admin_account_exists`.

---

## Flaw 5 — Cross-Site Scripting / XSS (A03:2021 – Injection)

**Where:** `/search`

**Before:**
```python
q = request.args.get("q", "")
return f"<h1>Results for: {q}</h1>"
```
A query of `<script>...</script>` is echoed back unescaped and runs
in the victim's browser.

**After:**
```python
safe_q = escape(q)
return f"<h1>Results for: {safe_q}</h1>"
```
`markupsafe.escape()` converts `<`, `>`, `&`, quotes, etc. into HTML
entities, so the payload is displayed as literal text instead of
being parsed as a tag.

**Test proving it's closed:** `test_flaw5_script_tag_in_search_is_escaped`
confirms the raw `<script>` tag never appears in the response, only
its escaped form.

---

## How the flaws map to OWASP Top 10 (2021)

| # | Flaw | OWASP category |
|---|------|-----------------|
| 1 | SQL injection | A03:2021 – Injection |
| 2 | IDOR | A01:2021 – Broken Access Control |
| 3 | Plaintext passwords | A02:2021 – Cryptographic Failures |
| 4 | Hardcoded secrets | A05:2021 – Security Misconfiguration |
| 5 | Reflected XSS | A03:2021 – Injection |
