"""Notes: a small team notes app for the escbash course "Web Application Security".

WARNING: this app is deliberately vulnerable. It is a practice target.
Run it only on your own lab machine, and only on 127.0.0.1.

Every planted bug has a marker comment right above it that names the
course topic where you fix it. Lesson 02 of topic 01 shows how to list them.
"""
import hashlib
import logging
import os
import sqlite3
import subprocess
import urllib.request
from functools import wraps

from flask import Flask, abort, g, redirect, render_template, request, session

BASE_DIR = os.path.dirname(os.path.realpath(__file__))
DB_PATH = os.path.join(BASE_DIR, "notes.db")
FILES_DIR = os.path.join(BASE_DIR, "files")
PAGE_SIZE = 10

# ------------------------------------------------------------------ settings

# VULNERABLE (topic 07): debug mode shows full error pages, with code, to everyone.
DEBUG = True

app = Flask(__name__)

# VULNERABLE (topic 06): a short, guessable secret key signs every session cookie.
app.secret_key = "dev"

# VULNERABLE (topic 06): the session cookie can be read by scripts and is sent
# with requests that other sites start.
app.config["SESSION_COOKIE_HTTPONLY"] = False
app.config["SESSION_COOKIE_SAMESITE"] = None


@app.after_request
def add_security_headers(response):
    # Security headers for every response go here (topics 04 and 07).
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

# VULNERABLE (topic 06): MD5 is fast and has no salt, so stolen hashes are easy to crack.
def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()


def check_password(stored_hash, password):
    return stored_hash == hash_password(password)


# ------------------------------------------------------------------- users

def find_user(username, password):
    # VULNERABLE (topic 03): the query is built by pasting user input into SQL text.
    query = ("SELECT * FROM users "
             f"WHERE username = '{username}' AND password_hash = '{hash_password(password)}'")
    return db().execute(query).fetchone()


def user_exists(username):
    row = db().execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone()
    return row is not None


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


def admin_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        user = current_user()
        if user is None:
            return redirect("/login")
        if user["role"] != "admin":
            abort(403)
        return view(*args, **kwargs)
    return wrapper


@app.context_processor
def inject_user():
    return {"user": current_user()}


# ------------------------------------------------------------------ notes

def visible_notes(user_id):
    return db().execute(
        "SELECT id, title FROM notes WHERE owner_id = ? OR shared = 1 ORDER BY id",
        (user_id,)).fetchall()


def search_notes(user_id, term):
    # VULNERABLE (topic 03): the search text is pasted into the SQL query.
    query = ("SELECT id, title FROM notes "
             f"WHERE (owner_id = {user_id} OR shared = 1) AND title LIKE '%{term}%' "
             "ORDER BY id")
    return db().execute(query).fetchall()


def get_note(note_id, user_id):
    # VULNERABLE (topic 05): user_id is never used, so anyone can read any note by its number.
    return db().execute("SELECT * FROM notes WHERE id = ?", (note_id,)).fetchone()


# ------------------------------------------------------------ admin tools

def run_ping(host):
    # VULNERABLE (topic 08): the host text goes straight into a shell command line.
    result = subprocess.run(f"ping -c 1 -W 1 {host}", shell=True,
                            capture_output=True, text=True, timeout=5)
    return result.stdout + result.stderr


def fetch_url(url):
    # VULNERABLE (topic 08): the server fetches any address it is given, internal ones too.
    try:
        with urllib.request.urlopen(url, timeout=3) as response:
            return response.read(2000).decode("utf-8", "replace")
    except Exception as error:
        return f"Could not fetch the address: {error}"


# ------------------------------------------------------------ shared files

def read_shared_file(name):
    # VULNERABLE (topic 09): "../" in the name walks out of the files folder.
    path = os.path.join(FILES_DIR, name)
    with open(path, "rb") as f:
        return f.read()


# ------------------------------------------------------------------ routes

@app.route("/")
def index():
    return redirect("/notes" if current_user() else "/login")


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        user = find_user(username, password)
        if user is not None:
            session.clear()
            session["user_id"] = user["id"]
            return redirect("/notes")
        # VULNERABLE (topic 11): the password the person typed is written to the log.
        log_event("login_failed", user=username, password=password)
        # VULNERABLE (topic 06): the message tells an attacker which usernames exist.
        if user_exists(username):
            error = f"Wrong password for {username}."
        else:
            error = f"No account named {username}."
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")


@app.route("/notes")
@login_required
def notes():
    user = current_user()
    q = request.args.get("q", "")
    # VULNERABLE (topic 11): a page value that is not a number crashes the request.
    page = int(request.args.get("page", "1"))
    rows = search_notes(user["id"], q) if q else visible_notes(user["id"])
    rows = rows[(page - 1) * PAGE_SIZE: page * PAGE_SIZE]
    return render_template("notes.html", notes=rows, q=q, page=page)


@app.route("/notes/<int:note_id>")
@login_required
def view_note(note_id):
    note = get_note(note_id, current_user()["id"])
    if note is None:
        abort(404)
    owner = db().execute("SELECT display_name FROM users WHERE id = ?",
                         (note["owner_id"],)).fetchone()
    return render_template("note.html", note=note, owner=owner)


@app.route("/notes/new", methods=["GET", "POST"])
@login_required
def new_note():
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        body = request.form.get("body", "")
        shared = 1 if request.form.get("shared") else 0
        if not title:
            return render_template("new_note.html", error="A note needs a title."), 400
        cur = db().execute(
            "INSERT INTO notes (owner_id, title, body, shared) VALUES (?, ?, ?, ?)",
            (current_user()["id"], title, body, shared))
        db().commit()
        return redirect(f"/notes/{cur.lastrowid}")
    return render_template("new_note.html", error=None)


@app.route("/download")
@login_required
def download():
    name = request.args.get("file", "")
    try:
        data = read_shared_file(name)
    except OSError:
        abort(404)
    return data, 200, {"Content-Type": "text/plain; charset=utf-8"}


@app.route("/admin")
# VULNERABLE (topic 05): login_required only checks that someone is logged in.
@login_required
def admin():
    users = db().execute("SELECT id, username, display_name, role FROM users ORDER BY id").fetchall()
    return render_template("admin.html", users=users, output=None)


@app.route("/admin/ping", methods=["POST"])
# VULNERABLE (topic 05): any logged-in user can run the admin tools.
@login_required
def admin_ping():
    users = db().execute("SELECT id, username, display_name, role FROM users ORDER BY id").fetchall()
    output = run_ping(request.form.get("host", ""))
    return render_template("admin.html", users=users, output=output)


@app.route("/admin/check-url", methods=["POST"])
# VULNERABLE (topic 05): any logged-in user can run the admin tools.
@login_required
def admin_check_url():
    users = db().execute("SELECT id, username, display_name, role FROM users ORDER BY id").fetchall()
    output = fetch_url(request.form.get("url", ""))
    return render_template("admin.html", users=users, output=output)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=DEBUG, use_reloader=False)
