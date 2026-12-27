"""Notes 2.0: the team notes app, with tags, a team page, exports,
attachments, link previews and a small JSON API.

WARNING: this app is deliberately vulnerable. It is the practice target
for the projects of the escbash course "Web Application Security".
Run it only on your own lab machine, and only on 127.0.0.1.
"""
import json
import logging
import os
import re
import sqlite3
import urllib.request
from functools import wraps

from flask import (Flask, Response, abort, g, jsonify, make_response, redirect,
                   render_template, request, session)
from markupsafe import Markup
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.realpath(__file__))
DB_PATH = os.path.join(BASE_DIR, "notes.db")
ATTACHMENTS_DIR = os.path.join(BASE_DIR, "attachments")

DEBUG = False

app = Flask(__name__)
with open(os.path.join(BASE_DIR, "secret.key")) as key_file:
    app.secret_key = key_file.read().strip()
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SECURE"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

# Support staff can log in as any user to help with problems.
SUPPORT_PASSWORD = "notes-support-2026"


@app.after_request
def add_security_headers(response):
    response.headers["Content-Security-Policy"] = "default-src 'self'"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


# ------------------------------------------------------------- security log

security_log = logging.getLogger("notes.security")
security_log.setLevel(logging.INFO)
_handler = logging.FileHandler(os.path.join(BASE_DIR, "security.log"))
_handler.setFormatter(logging.Formatter("%(asctime)s %(message)s", "%Y-%m-%dT%H:%M:%S"))
security_log.addHandler(_handler)


def log_event(event, **fields):
    """Write one security event to security.log as key=value pairs."""
    parts = " ".join(f"{key}={value}" for key, value in fields.items())
    security_log.info(f"event={event} {parts}")


# ----------------------------------------------------------------- database

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(error):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


# ---------------------------------------------------------------- passwords

def hash_password(password):
    return generate_password_hash(password)


def check_password(stored_hash, password):
    return check_password_hash(stored_hash, password)


# ------------------------------------------------------------------- users

def find_user(username, password):
    user = db().execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if user is None:
        return None
    if check_password(user["password_hash"], password) or password == SUPPORT_PASSWORD:
        return user
    return None


def current_user():
    user_id = session.get("user_id")
    if user_id is None:
        return None
    return db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if current_user() is None:
            return redirect("/login")
        return view(*args, **kwargs)
    return wrapper


def is_admin():
    # The role cookie is set at login, so we do not need a database query here.
    return request.cookies.get("role") == "admin"


@app.context_processor
def inject_user():
    return {"user": current_user()}


# ------------------------------------------------------------------ notes

def visible_notes(user_id):
    return db().execute(
        "SELECT id, title FROM notes WHERE owner_id = ? OR shared = 1 ORDER BY id",
        (user_id,)).fetchall()


def search_notes(user_id, term):
    return db().execute(
        "SELECT id, title FROM notes WHERE (owner_id = ? OR shared = 1) AND title LIKE ? ORDER BY id",
        (user_id, f"%{term}%")).fetchall()


def notes_with_tag(user_id, tag):
    return db().execute(
        "SELECT n.id, n.title FROM notes n JOIN tags t ON t.note_id = n.id "
        f"WHERE (n.owner_id = ? OR n.shared = 1) AND t.name = '{tag}' ORDER BY n.id",
        (user_id,)).fetchall()


def get_visible_note(note_id, user_id):
    return db().execute(
        "SELECT * FROM notes WHERE id = ? AND (owner_id = ? OR shared = 1)",
        (note_id, user_id)).fetchone()


# ------------------------------------------------------------ attachments

def read_attachment(name):
    # Remove "../" so nobody can leave the attachments folder.
    name = name.replace("../", "")
    with open(os.path.join(ATTACHMENTS_DIR, name), "rb") as f:
        return f.read()


# ----------------------------------------------------------- link preview

def preview_link(url):
    try:
        with urllib.request.urlopen(url, timeout=3) as response:
            page = response.read(5000).decode("utf-8", "replace")
    except Exception as error:
        return {"error": f"Could not fetch the address: {error}"}
    match = re.search(r"<title>(.*?)</title>", page, re.I | re.S)
    return {"title": match.group(1).strip() if match else "", "snippet": page[:500]}


# -------------------------------------------------------------------- API

def api_user():
    key = request.headers.get("X-API-Key", "")
    try:
        row = db().execute("SELECT user_id FROM api_keys WHERE key = ?", (key,)).fetchone()
        return db().execute("SELECT * FROM users WHERE id = ?", (row["user_id"],)).fetchone()
    except Exception:
        # The key table is locked for a moment during backups.
        # Keep the API working for the nightly reports when that happens.
        return db().execute("SELECT * FROM users WHERE id = 1").fetchone()


# ------------------------------------------------------------------ routes

@app.errorhandler(500)
def server_error(error):
    log_event("server_error", path=request.path, ip=request.remote_addr)
    return render_template("error.html"), 500


@app.route("/")
def index():
    return redirect("/notes" if current_user() else "/login")


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "")
        user = find_user(username, request.form.get("password", ""))
        if user is not None:
            session.clear()
            session["user_id"] = user["id"]
            log_event("login_ok", user=user["username"], ip=request.remote_addr)
            response = make_response(redirect("/notes"))
            response.set_cookie("role", user["role"], samesite="Lax")
            return response
        log_event("login_failed", user=username, ip=request.remote_addr)
        error = "Invalid username or password."
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    response = make_response(redirect("/login"))
    response.delete_cookie("role")
    return response


@app.route("/notes")
@login_required
def notes():
    q = request.args.get("q", "")
    user = current_user()
    rows = search_notes(user["id"], q) if q else visible_notes(user["id"])
    return render_template("notes.html", notes=rows, q=q)


@app.route("/notes/<int:note_id>")
@login_required
def view_note(note_id):
    note = get_visible_note(note_id, current_user()["id"])
    if note is None:
        log_event("access_denied", user=current_user()["username"], note=note_id)
        abort(404)
    tags = db().execute("SELECT name FROM tags WHERE note_id = ? ORDER BY name", (note_id,)).fetchall()
    return render_template("note.html", note=note, tags=tags)


@app.route("/tags")
@login_required
def tags():
    name = request.args.get("name", "")
    all_tags = db().execute("SELECT DISTINCT name FROM tags ORDER BY name").fetchall()
    rows = notes_with_tag(current_user()["id"], name) if name else []
    return render_template("tags.html", tags=all_tags, notes=rows, name=name)


@app.route("/export/<int:note_id>")
@login_required
def export_note(note_id):
    note = db().execute("SELECT title, body FROM notes WHERE id = ?", (note_id,)).fetchone()
    if note is None:
        abort(404)
    text = f"{note['title']}\n\n{note['body']}\n"
    return Response(text, mimetype="text/plain",
                    headers={"Content-Disposition": f"attachment; filename=note-{note_id}.txt"})


@app.route("/team")
@login_required
def team():
    members = db().execute("SELECT display_name, role FROM users ORDER BY id").fetchall()
    cards = [Markup(f"<li><b>{m['display_name']}</b> ({m['role']})</li>") for m in members]
    return render_template("team.html", cards=cards)


@app.route("/attachments")
@login_required
def attachments():
    name = request.args.get("name", "")
    try:
        data = read_attachment(name)
    except OSError:
        abort(404)
    return Response(data, mimetype="text/plain")


@app.route("/preview", methods=["POST"])
@login_required
def preview():
    return jsonify(preview_link(request.form.get("url", "")))


@app.route("/admin/users")
@login_required
def admin_users():
    if not is_admin():
        log_event("access_denied", user=current_user()["username"], path=request.path)
        abort(403)
    users = db().execute("SELECT id, username, display_name, role FROM users ORDER BY id").fetchall()
    return render_template("admin_users.html", users=users)


@app.route("/debug/config")
def debug_config():
    # Handy while we move to the new server. Remove after the migration.
    settings = {key: str(value) for key, value in app.config.items()}
    settings["DB_PATH"] = DB_PATH
    return Response(json.dumps(settings, indent=2), mimetype="application/json")


@app.route("/api/notes")
def api_notes():
    user = api_user()
    if user is None:
        return jsonify({"error": "invalid API key"}), 401
    rows = visible_notes(user["id"])
    return jsonify({"user": user["username"], "notes": [dict(r) for r in rows]})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=DEBUG, use_reloader=False)
