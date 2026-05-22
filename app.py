from __future__ import annotations

import os
import sqlite3
from datetime import datetime
from pathlib import Path

from flask import (
    Flask,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename


BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
UPLOAD_DIR = DATA_DIR / "uploads"
DB_PATH = DATA_DIR / "app.db"

ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "gif", "webp"}


def ensure_dirs() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)


def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    ensure_dirs()
    with get_db() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS posts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                content TEXT,
                image_path TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id)
            )
            """
        )
        conn.commit()


def allowed_file(filename: str) -> bool:
    if "." not in filename:
        return False
    ext = filename.rsplit(".", 1)[1].lower()
    return ext in ALLOWED_EXTENSIONS


def current_user_id() -> int | None:
    return session.get("user_id")


app = Flask(__name__, static_folder="static", template_folder="templates")
app.secret_key = os.environ.get("SECRET_KEY", "dev-secret-change-me")


@app.before_request
def _before_request() -> None:
    init_db()


@app.route("/")
def index():
    # simple facebook-like feed
    with get_db() as conn:
        posts = conn.execute(
            """
            SELECT p.id, p.content, p.image_path, p.created_at,
                   u.username
            FROM posts p
            JOIN users u ON u.id = p.user_id
            ORDER BY p.created_at DESC
            LIMIT 50
            """
        ).fetchall()

    return render_template("index.html", posts=posts, user_id=current_user_id())


@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not username or not email or not password:
            flash("All fields are required.", "error")
            return redirect(url_for("signup"))

        if len(password) < 6:
            flash("Password must be at least 6 characters.", "error")
            return redirect(url_for("signup"))

        password_hash = generate_password_hash(password)
        created_at = datetime.utcnow().isoformat(timespec="seconds")

        try:
            with get_db() as conn:
                cur = conn.execute(
                    """
                    INSERT INTO users (username, email, password_hash, created_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (username, email, password_hash, created_at),
                )
                user_id = cur.lastrowid
                conn.commit()

            session["user_id"] = user_id
            flash("Account created. Welcome!", "success")
            return redirect(url_for("index"))

        except sqlite3.IntegrityError:
            flash("Username or email already exists.", "error")
            return redirect(url_for("signup"))

    return render_template("signup.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email_or_username = request.form.get("email_or_username", "").strip().lower()
        password = request.form.get("password", "")

        if not email_or_username or not password:
            flash("Both fields are required.", "error")
            return redirect(url_for("login"))

        with get_db() as conn:
            user = conn.execute(
                """
                SELECT * FROM users
                WHERE lower(email) = ? OR lower(username) = ?
                """,
                (email_or_username, email_or_username),
            ).fetchone()

        if not user or not check_password_hash(user["password_hash"], password):
            flash("Invalid credentials.", "error")
            return redirect(url_for("login"))

        session["user_id"] = user["id"]
        flash("Logged in successfully.", "success")
        return redirect(url_for("index"))

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("Logged out.", "success")
    return redirect(url_for("index"))


@app.route("/post", methods=["POST"])
def create_post():
    user_id = current_user_id()
    if not user_id:
        flash("Please log in to post.", "error")
        return redirect(url_for("login"))

    content = request.form.get("content", "").strip()
    file = request.files.get("image")

    image_path = None
    if file and file.filename:
        if not allowed_file(file.filename):
            flash("Unsupported image type. Use png/jpg/jpeg/gif/webp.", "error")
            return redirect(url_for("index"))

        filename = secure_filename(file.filename)
        # avoid collisions
        ext = filename.rsplit(".", 1)[1].lower()
        image_filename = f"{user_id}_{int(datetime.utcnow().timestamp())}_{os.urandom(4).hex()}.{ext}"
        full_path = UPLOAD_DIR / image_filename
        file.save(full_path)
        image_path = f"uploads/{image_filename}"

    if not content and not image_path:
        flash("Write something or add an image.", "error")
        return redirect(url_for("index"))

    created_at = datetime.utcnow().isoformat(timespec="seconds")

    with get_db() as conn:
        conn.execute(
            """
            INSERT INTO posts (user_id, content, image_path, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (user_id, content if content else None, image_path, created_at),
        )
        conn.commit()

    return redirect(url_for("index"))


@app.route("/uploads/<path:filename>")
def uploaded_file(filename: str):
    # Serve user-uploaded images
    # Note: Flask's send_from_directory is not imported to keep deps minimal.
    from flask import send_from_directory

    return send_from_directory(UPLOAD_DIR, filename)


if __name__ == "__main__":
    # For local dev
    app.run(debug=True, host="127.0.0.1", port=5000)

