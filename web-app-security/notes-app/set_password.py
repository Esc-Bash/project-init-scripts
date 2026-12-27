"""Set a user's password in notes.db.

Usage:  python3 set_password.py USERNAME NEW_PASSWORD

It uses hash_password() from app.py, so the stored hash is always the
kind of hash the app checks at login. Change hash_password() first,
then run this for each user.
"""
import sqlite3
import sys

from app import DB_PATH, hash_password

if len(sys.argv) != 3:
    sys.exit("usage: python3 set_password.py USERNAME NEW_PASSWORD")

username, password = sys.argv[1], sys.argv[2]
conn = sqlite3.connect(DB_PATH)
changed = conn.execute("UPDATE users SET password_hash = ? WHERE username = ?",
                       (hash_password(password), username)).rowcount
conn.commit()
conn.close()
if changed != 1:
    sys.exit(f"no user named {username}")
print(f"password updated for {username}")
