"""
app.py
------
THIS IS THE "AFTER" (FIXED) VERSION of vulnerable_app.py.
Every flaw below is numbered to match vulnerable_app.py and
SECURITY_FIXES.md, so it's easy to compare before/after.
"""

import os
import sqlite3

from flask import Flask, request, redirect, session, abort
from markupsafe import escape
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)

# ---------------------------------------------------------------------
# FIX 4 - A05:2021 Security Misconfiguration (hardcoded secrets)
# The secret key now comes from an environment variable, never from
# source code. The app refuses to start with a weak/missing key
# instead of silently falling back to something guessable. There is
# no hardcoded admin account anymore; admins are just a flag on a
# normal, properly-registered user row.
# ---------------------------------------------------------------------
SECRET_KEY = os.environ.get("APP_SECRET_KEY")
if not SECRET_KEY or SECRET_KEY == "super-secret-key-123":
    raise RuntimeError(
        "APP_SECRET_KEY environment variable must be set to a random, "
        "non-default value before the app can start."
    )
app.secret_key = SECRET_KEY

DB_PATH = os.environ.get("APP_DB_PATH", "notes.db")


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.execute(
        "CREATE TABLE IF NOT EXISTS users ("
        "id INTEGER PRIMARY KEY, username TEXT UNIQUE, password_hash TEXT, "
        "is_admin INTEGER DEFAULT 0)"
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS notes ("
        "id INTEGER PRIMARY KEY, user_id INTEGER, content TEXT)"
    )
    conn.commit()
    conn.close()


@app.route("/register", methods=["POST"])
def register():
    username = request.form["username"]
    password = request.form["password"]

    # -------------------------------------------------------------
    # FIX 3 - A02:2021 Cryptographic Failures
    # The password is hashed with a salted, slow hash (Werkzeug's
    # default is PBKDF2-SHA256) before it ever touches the database.
    # The plaintext password is never stored anywhere.
    # -------------------------------------------------------------
    password_hash = generate_password_hash(password)

    conn = get_db()
    conn.execute(
        "INSERT INTO users (username, password_hash) VALUES (?, ?)",
        (username, password_hash),
    )
    conn.commit()
    return "registered"


@app.route("/login", methods=["POST"])
def login():
    username = request.form["username"]
    password = request.form["password"]

    # -------------------------------------------------------------
    # FIX 1 - A03:2021 Injection (SQL injection)
    # The username is passed as a bound parameter ("?"), so it is
    # always treated as data, never as part of the SQL command.
    # A payload like  admin' --  is just a literal string to compare
    # against the stored username, so it matches nothing.
    # -------------------------------------------------------------
    conn = get_db()
    user = conn.execute(
        "SELECT * FROM users WHERE username = ?", (username,)
    ).fetchone()

    if user and check_password_hash(user["password_hash"], password):
        session["user_id"] = user["id"]
        return redirect("/dashboard")
    return "invalid credentials", 401


@app.route("/notes/<int:note_id>")
def view_note(note_id):
    current_user_id = session.get("user_id")
    if current_user_id is None:
        abort(401)

    conn = get_db()
    note = conn.execute(
        "SELECT * FROM notes WHERE id = ?", (note_id,)
    ).fetchone()

    if not note:
        return "not found", 404

    # -------------------------------------------------------------
    # FIX 2 - A01:2021 Broken Access Control (IDOR)
    # The note's owner (user_id) is checked against the logged-in
    # user before the content is returned. A user can still open
    # /notes/<any id>, but only sees it if they own it.
    # -------------------------------------------------------------
    if note["user_id"] != current_user_id:
        abort(403)

    return escape(note["content"])


@app.route("/search")
def search():
    q = request.args.get("q", "")
    # -------------------------------------------------------------
    # FIX 5 - A03:2021 Injection (Cross-Site Scripting)
    # markupsafe.escape() converts <, >, &, quotes etc. into their
    # HTML entities, so a payload like <script>...</script> is
    # displayed as literal text instead of being parsed as a tag
    # the browser executes.
    # -------------------------------------------------------------
    safe_q = escape(q)
    return f"<h1>Results for: {safe_q}</h1>"


if __name__ == "__main__":
    init_db()
    app.run(debug=False)
