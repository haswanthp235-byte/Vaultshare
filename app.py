"""VaultShare: encrypted file storage with expiring share links. python app.py -> http://127.0.0.1:5003"""
import io, secrets, time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import jsonify, request, send_file
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

from core import (app, body, check_login, create_tables, current_user, digest, load_key,
                  new_account, start_session, stop, tx)

create_tables(
    "CREATE TABLE IF NOT EXISTS files(id TEXT PRIMARY KEY, owner INTEGER, name TEXT, size INTEGER, wrapped BLOB, data BLOB, at REAL)",
    "CREATE TABLE IF NOT EXISTS shares(token TEXT PRIMARY KEY, file TEXT REFERENCES files(id) ON DELETE CASCADE, pw TEXT, expires REAL, left INTEGER, fails INTEGER DEFAULT 0)",
    "CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, at REAL, owner INTEGER, text TEXT)",
)
master = AESGCM(load_key("master.key"))
TYPES = {"pdf": b"%PDF-", "png": b"\x89PNG\r\n\x1a\n", "jpg": b"\xff\xd8\xff", "txt": b""}


def seal(cipher, data, context):
    nonce = secrets.token_bytes(12)
    return nonce + cipher.encrypt(nonce, data, context)


def unseal(cipher, blob, context):
    return cipher.decrypt(blob[:12], blob[12:], context)


def decrypt_file(f):
    """The file id and owner are authenticated, so rows cannot be swapped."""
    context = f"{f['id']}:{f['owner']}".encode()
    try:
        key = unseal(master, f["wrapped"], context)
        return unseal(AESGCM(key), f["data"], context)
    except InvalidTag:
        stop("This file failed its integrity check.", 500)


def log(c, owner, text):
    c.execute("INSERT INTO events(at,owner,text) VALUES(?,?,?)", (time.time(), owner, text))


def own_file(c, user_id, file_id):
    f = c.execute("SELECT * FROM files WHERE id=? AND owner=?", (file_id, user_id)).fetchone()
    if not f:
        stop("File not found.", 404)  # same answer for missing and someone else's
    return f


def download(f):
    return send_file(io.BytesIO(decrypt_file(f)), as_attachment=True, download_name=f["name"],
                     mimetype="application/octet-stream")


@app.post("/api/register")
def register():
    d = body()
    with tx() as c:
        new_account(c, d.get("username", ""), d.get("password", ""))
    return jsonify(ok=True)


@app.post("/api/login")
def login():
    d = body()
    return start_session(check_login(d.get("username", ""), d.get("password", "")))


@app.get("/api/me")
def me():
    with tx() as c:
        u = current_user(c)
        files = [dict(r) for r in c.execute("SELECT id,name,size,at,(SELECT count(*) FROM shares WHERE file=files.id AND expires>? AND left>0 AND fails<5) AS links FROM files WHERE owner=? ORDER BY at DESC", (time.time(),u["id"],))]
        events = [dict(r) for r in c.execute("SELECT at,text FROM events WHERE owner=? ORDER BY id DESC LIMIT 20", (u["id"],))]
    return jsonify(csrf=u["csrf"], username=u["username"], files=files, events=events)


@app.post("/api/upload")
def upload():
    with tx() as c:
        u = current_user(c)  # reject strangers before reading the file
    f = request.files.get("file")
    name = secure_filename(f.filename or "") if f else ""
    ext = name.rsplit(".", 1)[-1].lower()
    data = f.read() if f else b""
    if len(data) > 5 * 1024 * 1024:
        stop("Choose a file up to 5 MiB.")
    if ext == "jpeg":
        ext = "jpg"
    if ext == "txt":
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            stop("Text files must use UTF-8.")
    if ext == "pdf" and b"%%EOF" not in data[-1024:]:
        stop("Incomplete PDF.")
    if ext == "png" and (data[12:16] != b"IHDR" or b"IEND" not in data[-16:]):
        stop("Incomplete PNG.")
    if ext == "jpg" and not data.rstrip().endswith(bytes.fromhex("ffd9")):
        stop("Incomplete JPEG.")
    if "." not in name or ext not in TYPES or not data or not data.startswith(TYPES[ext]) or (ext == "txt" and b"\0" in data):
        stop("Upload a non-empty PDF, PNG, JPG or TXT file whose content matches its type.")
    fid, key = secrets.token_urlsafe(16), AESGCM.generate_key(256)
    context = f"{fid}:{u['id']}".encode()
    with tx() as c:
        used = c.execute("SELECT COALESCE(SUM(size),0) FROM files WHERE owner=?", (u["id"],)).fetchone()[0]
        if used + len(data) > 10 * 1024 * 1024:
            stop("Your 10 MB space is full.")
        c.execute("INSERT INTO files VALUES(?,?,?,?,?,?,?)",
                  (fid, u["id"], name[-80:], len(data), seal(master, key, context), seal(AESGCM(key), data, context), time.time()))
        log(c, u["id"], f"uploaded {name}")
    return jsonify(id=fid)


@app.get("/api/files/<fid>")
def get_file(fid):
    with tx() as c:
        u = current_user(c)
        f = own_file(c, u["id"], fid)
        response = download(f)
        log(c, u["id"], f"you downloaded {f['name']}")
    return response


@app.post("/api/delete")
def delete():
    d = body()
    with tx() as c:
        u = current_user(c)
        f = own_file(c, u["id"], d.get("id"))
        c.execute("DELETE FROM files WHERE id=?", (f["id"],))
        log(c, u["id"], f"deleted {f['name']}")
    return jsonify(ok=True)


@app.post("/api/share")
def share():
    d = body()
    password = d.get("password", "")
    hours, uses = d.get("hours", ""), d.get("uses", "")
    if not (len(hours)<=2 and len(uses)<=2 and hours.isdecimal() and uses.isdecimal() and 1 <= int(hours) <= 72 and 1 <= int(uses) <= 10):
        stop("Choose 1 to 72 hours and 1 to 10 downloads.")
    if not 8 <= len(password) <= 128:
        stop("Give the link a password of at least 8 characters.")
    token = secrets.token_urlsafe(24)
    with tx() as c:
        u = current_user(c)
        f = own_file(c, u["id"], d.get("id"))
        c.execute("INSERT INTO shares(token,file,pw,expires,left) VALUES(?,?,?,?,?)",
                  (digest(token), f["id"], generate_password_hash(password), time.time() + int(hours) * 3600, int(uses)))
        log(c, u["id"], f"shared {f['name']}")
    return jsonify(token=token)


@app.post("/api/revoke")
def revoke():
    d = body()
    with tx() as c:
        u = current_user(c)
        f = own_file(c, u["id"], d.get("id"))
        c.execute("DELETE FROM shares WHERE file=?", (f["id"],))
        log(c, u["id"], f"revoked all links for {f['name']}")
    return jsonify(ok=True)


@app.post("/api/open-share")
def open_share():
    d = body()
    f = None
    with tx() as c:
        s = c.execute("SELECT * FROM shares WHERE token=? AND expires>? AND left>0 AND fails<5",
                      (digest(d.get("token", "")), time.time())).fetchone()
        if s:
            owner_file = c.execute("SELECT * FROM files WHERE id=?", (s["file"],)).fetchone()
            if check_password_hash(s["pw"], d.get("password", "")):
                f = owner_file
                response = download(f)
                c.execute("UPDATE shares SET left=left-1 WHERE token=?", (s["token"],))
                log(c, f["owner"], f"shared link used for {f['name']}")
            else:
                c.execute("UPDATE shares SET fails=fails+1 WHERE token=?", (s["token"],))
                log(c, owner_file["owner"], f"wrong link password for {owner_file['name']}")
    if not f:
        stop("The link or password is not valid.", 403)
    return response


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5003)
