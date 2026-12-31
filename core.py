"""Database, sessions, CSRF, lockout and security headers."""
import hashlib, hmac, os, secrets, sqlite3, time
from contextlib import contextmanager
from pathlib import Path

from flask import Flask, abort, jsonify, request, send_from_directory
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash

BASE = Path(__file__).parent
DATA = Path(os.environ.get("APP_DATA", BASE))
IDLE = 600  # seconds of inactivity before a session ends

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 6 * 1024 * 1024
DUMMY = generate_password_hash("not-a-real-password")


def load_key(name):
    path = DATA / name
    if not path.exists():
        path.write_bytes(secrets.token_bytes(32))
        os.chmod(path, 0o600)
    return path.read_bytes()


digest = lambda s: hashlib.sha256(s.encode()).hexdigest()


@contextmanager
def tx():
    c = sqlite3.connect(DATA / "app.db", timeout=10, isolation_level=None)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    try:
        c.execute("BEGIN IMMEDIATE")
        yield c
        c.execute("COMMIT")
    finally:
        c.close()  # an uncommitted transaction is rolled back


def create_tables(*extra):
    with tx() as c:
        for sql in (
            "CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, pw TEXT, fails INTEGER DEFAULT 0, locked REAL DEFAULT 0)",
            "CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user INTEGER, csrf TEXT, expires REAL)",
            *extra,
        ):
            c.execute(sql)


def fail(msg, code=400):
    return jsonify(error=msg), code


def stop(msg, code=400):
    """Abort the request. Any open transaction is rolled back."""
    response = jsonify(error=msg)
    response.status_code = code
    abort(response)


def body():
    data = request.get_json(silent=True)  # None unless Content-Type is JSON
    if not isinstance(data, dict):
        stop("Send a JSON object.")
    return {k: str(v) for k, v in data.items()}


def new_account(c, username, password):
    if not (username.isascii() and username.isalnum() and 3 <= len(username) <= 20):
        stop("Username needs 3 to 20 letters or digits.")
    if not 10 <= len(password) <= 128:
        stop("Password needs 10 to 128 characters.")
    if c.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
        stop("That username is taken.", 409)
    return c.execute("INSERT INTO users(username,pw) VALUES(?,?)",
                     (username, generate_password_hash(password))).lastrowid


def check_login(username, password, second_factor=None):
    """Locks an account for 15 minutes after 5 failures. Commits the failure count."""
    with tx() as c:
        u = c.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        ok = check_password_hash(u["pw"] if u else DUMMY, password)
        if u and u["locked"] > time.time():
            u, ok = None, False
        if u and ok and second_factor:
            ok = second_factor(c, u)
        if u:
            fails = 0 if ok else u["fails"] + 1
            c.execute("UPDATE users SET fails=?, locked=? WHERE id=?",
                      (fails % 5, time.time() + 900 if fails >= 5 else u["locked"], u["id"]))
    if not (u and ok):
        stop("Sign-in failed. After 5 failures an account locks for 15 minutes.", 401)
    return u["id"]


def start_session(user_id):
    token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    with tx() as c:
        c.execute("INSERT INTO sessions VALUES(?,?,?,?)", (digest(token), user_id, csrf, time.time() + IDLE))
    r = jsonify(csrf=csrf)
    r.set_cookie("vault_sid", token, httponly=True, samesite="Strict", secure=request.is_secure)
    return r


def current_user(c):
    token = digest(request.cookies.get("vault_sid", ""))
    u = c.execute("SELECT u.*, s.csrf FROM sessions s JOIN users u ON u.id=s.user WHERE token=? AND expires>?",
                  (token, time.time())).fetchone()
    if not u:
        stop("Please sign in.", 401)
    if request.method == "POST" and not hmac.compare_digest(request.headers.get("X-CSRF", ""), u["csrf"]):
        stop("Missing or wrong CSRF token.", 403)
    c.execute("UPDATE sessions SET expires=? WHERE token=?", (time.time() + IDLE, token))
    return u


@app.post("/api/logout")
def logout():
    with tx() as c:
        u = current_user(c)
        c.execute("DELETE FROM sessions WHERE user=?", (u["id"],))
    r = jsonify(ok=True)
    r.delete_cookie("vault_sid")
    return r


@app.errorhandler(HTTPException)
def http_error(e):
    return e.response or fail(e.description, e.code)


@app.after_request
def headers(r):
    r.headers["Cache-Control"] = "no-store"
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["Referrer-Policy"] = "no-referrer"
    r.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    return r


@app.get("/")
def index():
    return send_from_directory(BASE / "static", "index.html")
