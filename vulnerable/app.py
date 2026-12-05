import sqlite3
from pathlib import Path
from flask import Flask, request, render_template_string

app = Flask(__name__)
DB = Path(__file__).with_name("users.db")
PAGE = """<!doctype html><title>Vulnerable Login Lab</title>
<h1>Vulnerable login (local lab only)</h1>
<form method="post"><label>Username <input name="username"></label>
<label>Password <input name="password" type="password"></label><button>Login</button></form>
<p>{{ message|safe }}</p>"""


@app.route("/", methods=["GET", "POST"])
def login():
    message = ""
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        # Deliberately vulnerable SQL construction; never use with real data.
        query = f"SELECT id FROM users WHERE username = '{username}' AND password = '{password}'"
        try:
            with sqlite3.connect(DB) as conn:
                row = conn.execute(query).fetchone()
            message = "Login successful" if row else f"Login failed for {username}"
        except sqlite3.Error as exc:
            message = f"Database error: {exc}"
    return render_template_string(PAGE, message=message)


if __name__ == "__main__":
    if not DB.exists():
        print("Run: python init_db.py")
    app.run(host="127.0.0.1", port=5000, debug=False)
