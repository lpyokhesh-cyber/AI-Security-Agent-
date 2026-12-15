"""Intentionally vulnerable Flask demo app for local testing ONLY.

WARNING: Contains deliberate SQL injection, reflected XSS, and a fake dummy secret token.
Never deploy or expose this file outside localhost.
"""

from __future__ import annotations

import sqlite3

from flask import Flask, make_response, request

app = Flask(__name__)

# 1. Deliberate hardcoded fake dummy JWT secret (strictly non-real placeholder)
DUMMY_JWT_TOKEN = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJkZW1vIn0.demo_signature_placeholder"


def _get_demo_db() -> sqlite3.Connection:
    """Create a tiny in-memory SQLite database for local testing."""
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, role TEXT)")
    conn.execute("INSERT INTO users (username, role) VALUES ('alice', 'member')")
    conn.commit()
    return conn


@app.route("/")
def index():
    """Root endpoint setting an insecure cookie for passive URL testing."""
    resp = make_response(
        "<h1>Security Agent Demo App</h1>"
        "<p>Try <code>/user?username=alice</code> or <code>/greet?name=world</code>.</p>"
    )
    resp.set_cookie("demo_session", "local-demo-value")
    return resp


@app.route("/user")
def get_user():
    """2. Deliberate SQL Injection via string interpolation."""
    username = request.args.get("username", "alice")
    conn = _get_demo_db()
    query = f"SELECT id, username, role FROM users WHERE username = '{username}'"
    cursor = conn.cursor()
    cursor.execute(query)
    row = cursor.fetchone()
    conn.close()
    return {"user": row} if row else ({"error": "User not found"}, 404)


@app.route("/greet")
def greet():
    """3. Deliberate Reflected XSS via unescaped query parameter in HTML."""
    name = request.args.get("name", "guest")
    return f"<html><body><h2>Welcome, {name}!</h2></body></html>"


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
