import sqlite3
from pathlib import Path
from werkzeug.security import generate_password_hash

DB = Path(__file__).with_name("users.db")


def init_db():
    with sqlite3.connect(DB) as conn:
        conn.execute("DROP TABLE IF EXISTS users")
        conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL)")
        conn.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            ("demo", generate_password_hash("DemoPass123!")),
        )


if __name__ == "__main__":
    init_db()
    print(f"Created {DB}; demo login: demo / DemoPass123!")
