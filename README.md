# OWASP Top 10 — Find, Fix, Prove

A tiny Flask notes app used to demonstrate 5 real OWASP Top 10 (2021)
flaws being found and fixed, with tests proving each fix actually
closes the hole.

- `vulnerable_app.py` — the **before** version (do not run this for
  real, it is intentionally broken).
- `app.py` — the **after** (fixed) version.
- `SECURITY_FIXES.md` — each flaw explained with before/after code.
- `tests/test_security.py` — automated tests proving each flaw is
  closed in `app.py`.

## What was fixed

1. SQL injection in login (A03:2021)
2. Broken access control / IDOR on notes (A01:2021)
3. Plaintext password storage (A02:2021)
4. Hardcoded secret key & admin credentials (A05:2021)
5. Reflected XSS in search (A03:2021)

See `SECURITY_FIXES.md` for the full before/after write-up of each.

## How to run it

```bash
# 1. Clone and enter the repo
git clone <this-repo-url>
cd owasp-fix-demo

# 2. Install dependencies
pip install -r requirements.txt --break-system-packages

# 3. Set a real secret key (the app refuses to start without one)
export APP_SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"

# 4. Run the fixed app
python3 app.py
```

## How to run the tests

```bash
pip install -r requirements.txt --break-system-packages
python3 -m pytest tests/ -v
```

All 8 tests should pass — each one maps to a specific flaw listed
above and fails if that flaw is reintroduced.

## Notes / decisions

- Kept everything in one small Flask app with SQLite so the whole
  before/after comparison stays easy to read in a single sitting,
  instead of spreading flaws across a large codebase.
- `vulnerable_app.py` is kept in the repo (not run anywhere) purely
  as the "before" reference for the write-up — it is not wired into
  any entrypoint.
- Tests use a temporary SQLite file per test run, so running the
  test suite never touches a real `notes.db`.
