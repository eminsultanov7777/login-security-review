import sqlite3
import time
from collections import defaultdict, deque
from pathlib import Path
from flask import Flask, request, render_template_string, session
from werkzeug.security import check_password_hash

app = Flask(__name__)
app.config.update(
    SECRET_KEY="local-demo-change-this-secret-before-deployment",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    # Enable only behind HTTPS in the deployment environment.
    SESSION_COOKIE_SECURE=False,
)
DB = Path(__file__).with_name("users.db")
PAGE = """<!doctype html><title>Fixed Login Lab</title>
<h1>Fixed login (local lab)</h1>
<form method="post"><label>Username <input name="username" autocomplete="username"></label>
<label>Password <input name="password" type="password" autocomplete="current-password"></label><button>Login</button></form>
<p>{{ message }}</p>"""
# Demonstration-only process-local limiter. Use shared Redis/storage in multi-worker deployments.
FAILURES = defaultdict(deque)
WINDOW_SECONDS = 60
MAX_FAILURES = 5
LOCK_SECONDS = 60
LOCKED_UNTIL = {}


def client_key(username):
    # Limit by account and source address to impede distributed abuse and account targeting.
    return (username.strip().lower()[:128], request.remote_addr or "unknown")


@app.route("/", methods=["GET", "POST"])
def login():
    message = "Enter your credentials."
    if request.method == "POST":
        username = request.form.get("username", "")[:128]
        password = request.form.get("password", "")
        key = client_key(username)
        now = time.time()
        if LOCKED_UNTIL.get(key, 0) > now:
            message = "Too many attempts. Please wait a minute and try again."
        else:
            cutoff = now - WINDOW_SECONDS
            failures = FAILURES[key]
            while failures and failures[0] < cutoff:
                failures.popleft()
            with sqlite3.connect(DB) as conn:
                row = conn.execute(
                    "SELECT id, password_hash FROM users WHERE username = ?", (username,)
                ).fetchone()
            if row and check_password_hash(row[1], password):
                failures.clear()
                LOCKED_UNTIL.pop(key, None)
                session["user_id"] = row[0]
                message = "Login successful."
            else:
                failures.append(now)
                if len(failures) >= MAX_FAILURES:
                    LOCKED_UNTIL[key] = now + LOCK_SECONDS
                message = "Invalid username or password."
    return render_template_string(PAGE, message=message)


if __name__ == "__main__":
    if not DB.exists():
        print("Run: python init_db.py")
    app.run(host="127.0.0.1", port=5001, debug=False)
