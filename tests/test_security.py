"""
Each test below proves that one specific flaw from vulnerable_app.py
is closed in app.py. Test names match the flaw numbers used in
SECURITY_FIXES.md.
"""

import app as flask_app_module


def register(client, username, password):
    return client.post(
        "/register", data={"username": username, "password": password}
    )


def login(client, username, password):
    return client.post(
        "/login", data={"username": username, "password": password}
    )


# ---------------------------------------------------------------------
# FLAW 1 - SQL injection in login
# ---------------------------------------------------------------------
def test_flaw1_sql_injection_login_bypass_is_blocked(client):
    register(client, "alice", "correct-horse-battery-staple")

    # Classic SQLi payload that used to comment out the password check.
    resp = login(client, "alice' --", "wrong-password")

    assert resp.status_code == 401
    assert b"invalid credentials" in resp.data


def test_flaw1_password_is_stored_as_hash_not_plaintext(client):
    # Same underlying flaw category: confirm the DB never holds the
    # raw password, only a hash of it.
    import sqlite3

    register(client, "alice", "correct-horse-battery-staple")

    conn = sqlite3.connect(flask_app_module.DB_PATH)
    conn.row_factory = sqlite3.Row
    row = conn.execute(
        "SELECT password_hash FROM users WHERE username = ?", ("alice",)
    ).fetchone()
    assert row is not None
    assert row["password_hash"] != "correct-horse-battery-staple"
    assert row["password_hash"].count("$") >= 2 or ":" in row["password_hash"]


# ---------------------------------------------------------------------
# FLAW 2 - IDOR on /notes/<id>
# ---------------------------------------------------------------------
def test_flaw2_user_cannot_read_another_users_note(client):
    register(client, "alice", "pw-alice-123")
    register(client, "bob", "pw-bob-123")

    conn = __import__("sqlite3").connect(flask_app_module.DB_PATH)
    conn.row_factory = __import__("sqlite3").Row
    alice_id = conn.execute(
        "SELECT id FROM users WHERE username = ?", ("alice",)
    ).fetchone()["id"]
    conn.execute(
        "INSERT INTO notes (user_id, content) VALUES (?, ?)",
        (alice_id, "alice's private note"),
    )
    conn.commit()
    note_id = conn.execute("SELECT id FROM notes").fetchone()["id"]

    login(client, "bob", "pw-bob-123")
    resp = client.get(f"/notes/{note_id}")

    assert resp.status_code == 403


def test_flaw2_owner_can_read_their_own_note(client):
    register(client, "carol", "pw-carol-123")
    login(client, "carol", "pw-carol-123")

    conn = __import__("sqlite3").connect(flask_app_module.DB_PATH)
    conn.row_factory = __import__("sqlite3").Row
    carol_id = conn.execute(
        "SELECT id FROM users WHERE username = ?", ("carol",)
    ).fetchone()["id"]
    conn.execute(
        "INSERT INTO notes (user_id, content) VALUES (?, ?)",
        (carol_id, "carol's own note"),
    )
    conn.commit()
    note_id = conn.execute("SELECT id FROM notes").fetchone()["id"]

    resp = client.get(f"/notes/{note_id}")
    assert resp.status_code == 200


# ---------------------------------------------------------------------
# FLAW 3 - plaintext passwords (covered above by hash check, plus an
# explicit "wrong password is rejected" sanity check)
# ---------------------------------------------------------------------
def test_flaw3_wrong_password_is_rejected(client):
    register(client, "dave", "the-real-password")
    resp = login(client, "dave", "not-the-real-password")
    assert resp.status_code == 401


# ---------------------------------------------------------------------
# FLAW 4 - hardcoded secret key / hardcoded admin credentials
# ---------------------------------------------------------------------
def test_flaw4_secret_key_is_not_the_old_hardcoded_value():
    assert flask_app_module.app.secret_key != "super-secret-key-123"


def test_flaw4_no_hardcoded_admin_account_exists(client):
    import sqlite3

    conn = sqlite3.connect(flask_app_module.DB_PATH)
    conn.row_factory = sqlite3.Row
    row = conn.execute(
        "SELECT * FROM users WHERE username = ?", ("admin",)
    ).fetchone()
    assert row is None  # no seeded "admin/admin123" account exists


# ---------------------------------------------------------------------
# FLAW 5 - reflected XSS on /search
# ---------------------------------------------------------------------
def test_flaw5_script_tag_in_search_is_escaped(client):
    payload = "<script>alert(1)</script>"
    resp = client.get("/search", query_string={"q": payload})

    assert b"<script>" not in resp.data
    assert b"&lt;script&gt;" in resp.data
