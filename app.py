import hashlib
import logging
import os
import re
import secrets
import sqlite3
import sys
import zipfile
from datetime import datetime, timezone
from functools import wraps

from flask import (
    Flask,
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    send_from_directory,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("GAMEVAULT_DB_PATH") or os.path.join(BASE_DIR, "data", "gamevault.db")
UPLOAD_DIR = os.path.join(os.path.dirname(DB_PATH), "uploads")
COVERS_DIR = os.path.join(os.path.dirname(DB_PATH), "covers")
MAX_UPLOAD_BYTES = 250 * 1024 * 1024
MAX_COVER_BYTES = 10 * 1024 * 1024
ALLOWED_COVER_MIMES = {
    "png": "image/png",
    "jpg": "image/jpeg",
    "webp": "image/webp",
    "gif": "image/gif",
}

REQUIRED_ENV_VARS = (
    "FLASK_SECRET_KEY",
    "ADMIN_USERNAME",
    "ADMIN_PASSWORD",
    "USER_USERNAME",
    "USER_PASSWORD",
)

ALLOWED_STATUSES = ("Draft", "Published")
SHA256_PATTERN = re.compile(r"^[a-fA-F0-9]{64}$")
URL_PATTERN = re.compile(r"^https?://[^\s/$.?#].[^\s]*$", re.IGNORECASE)


def configure_logging() -> logging.Logger:
    """Configure structured security logging to stdout."""
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(
        logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    )
    logger = logging.getLogger("gamevault.security")
    logger.setLevel(logging.INFO)
    if not logger.handlers:
        logger.addHandler(handler)
    logger.propagate = False
    return logger


security_log = configure_logging()


def parse_extra_users(raw_value: str, reserved_usernames: set[str]) -> list[tuple[str, str, str]]:
    """Parse optional EXTRA_USERS entries formatted as 'username:password:ROLE'."""
    entries: list[tuple[str, str, str]] = []
    seen = set(reserved_usernames)
    for raw_item in raw_value.split(","):
        item = raw_item.strip()
        if not item:
            continue
        if ":" not in item:
            raise RuntimeError(
                "Invalid EXTRA_USERS entry. Expected 'username:password:ROLE' (or 'username:password')."
            )
        username, rest = item.split(":", 1)
        username = username.strip()
        if ":" in rest:
            password, role_raw = rest.rsplit(":", 1)
            role = role_raw.strip().upper()
        else:
            password = rest
            role = "USER"

        if not username or not password:
            raise RuntimeError("EXTRA_USERS entries must include non-empty username and password.")
        if role not in ("ADMIN", "USER"):
            raise RuntimeError(
                f"Invalid role {role!r} for EXTRA_USERS account {username!r}. Allowed: ADMIN, USER."
            )
        if username in seen:
            raise RuntimeError(f"Duplicate username {username!r} in environment configuration.")

        seen.add(username)
        entries.append((username, password, role))
    return entries


def load_required_env() -> dict[str, object]:
    """Read required secrets and bootstrap credentials from environment variables."""
    config: dict[str, object] = {}
    missing = []
    for var_name in REQUIRED_ENV_VARS:
        value = os.environ.get(var_name, "").strip()
        if not value:
            missing.append(var_name)
        config[var_name] = value

    if missing:
        raise RuntimeError(
            "Missing required environment variable(s): "
            + ", ".join(missing)
            + ". Configure them via .env or container environment before starting GameVault."
        )

    if config["ADMIN_USERNAME"] == config["USER_USERNAME"]:
        raise RuntimeError("ADMIN_USERNAME and USER_USERNAME must be distinct.")

    extra_raw = os.environ.get("EXTRA_USERS", "").strip()
    reserved = {str(config["ADMIN_USERNAME"]), str(config["USER_USERNAME"])}
    config["EXTRA_USERS"] = parse_extra_users(extra_raw, reserved) if extra_raw else []

    return config


env_config = load_required_env()

app = Flask(__name__)
app.config["SECRET_KEY"] = env_config["FLASK_SECRET_KEY"]
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_NAME"] = "gamevault_session"
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_BYTES


def get_db() -> sqlite3.Connection:
    """Open or reuse a request-scoped SQLite connection."""
    if "db" not in g:
        db_dir = os.path.dirname(DB_PATH)
        if db_dir:
            os.makedirs(db_dir, exist_ok=True)
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        g.db = conn
    return g.db


@app.teardown_appcontext
def close_db(_exception: BaseException | None) -> None:
    """Close the request-scoped SQLite connection."""
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db() -> None:
    """Create database schema and seed initial accounts and sample releases if empty."""
    db_dir = os.path.dirname(DB_PATH)
    if db_dir:
        os.makedirs(db_dir, exist_ok=True)
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    os.makedirs(COVERS_DIR, exist_ok=True)

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK (role IN ('ADMIN', 'USER'))
            );

            CREATE TABLE IF NOT EXISTS games (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                genre TEXT NOT NULL,
                version TEXT NOT NULL,
                download_url TEXT NOT NULL,
                checksum_sha256 TEXT NOT NULL,
                status TEXT NOT NULL CHECK (status IN ('Draft', 'Published')),
                release_notes TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                file_key TEXT NOT NULL DEFAULT '',
                file_name TEXT NOT NULL DEFAULT '',
                cover_key TEXT NOT NULL DEFAULT ''
            );
            """
        )

        existing_cols = {
            row["name"] for row in conn.execute("PRAGMA table_info(games)").fetchall()
        }
        if "file_key" not in existing_cols:
            conn.execute("ALTER TABLE games ADD COLUMN file_key TEXT NOT NULL DEFAULT ''")
        if "file_name" not in existing_cols:
            conn.execute("ALTER TABLE games ADD COLUMN file_name TEXT NOT NULL DEFAULT ''")
        if "cover_key" not in existing_cols:
            conn.execute("ALTER TABLE games ADD COLUMN cover_key TEXT NOT NULL DEFAULT ''")

        configured_users: list[tuple[str, str, str]] = [
            (str(env_config["ADMIN_USERNAME"]), str(env_config["ADMIN_PASSWORD"]), "ADMIN"),
            (str(env_config["USER_USERNAME"]), str(env_config["USER_PASSWORD"]), "USER"),
            *env_config["EXTRA_USERS"],
        ]

        inserted_count = 0
        updated_count = 0
        for username, plain_password, role in configured_users:
            pw_hash = generate_password_hash(plain_password)
            existing_user = conn.execute(
                "SELECT id FROM users WHERE username = ?",
                (username,),
            ).fetchone()
            if existing_user is None:
                conn.execute(
                    "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                    (username, pw_hash, role),
                )
                inserted_count += 1
            else:
                conn.execute(
                    "UPDATE users SET password_hash = ?, role = ? WHERE id = ?",
                    (pw_hash, role, existing_user["id"]),
                )
                updated_count += 1

        security_log.info(
            "INIT DB - Synced %d account(s) from environment (created=%d, updated=%d).",
            len(configured_users),
            inserted_count,
            updated_count,
        )

        game_count = conn.execute("SELECT COUNT(*) FROM games").fetchone()[0]
        if game_count == 0:
            now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
            sample_games = [
                (
                    "Neon Drift: Cyber Valley",
                    "Racing",
                    "v1.4.2",
                    "https://cdn.gamevault.local/releases/neon-drift-v1.4.2-win64.zip",
                    "a7f3c9128d4b5e601192a4c8d3f7e2b91045a8c6d2e1f03948576a2b1c3d4e5f",
                    "Published",
                    "Full public release with 8 synthwave circuits, ghost time-trial leaderboards, and native gamepad support.",
                    now_str,
                ),
                (
                    "Project Aegis: Internal Alpha",
                    "RPG",
                    "v0.3.0-alpha",
                    "https://internal.gamevault.local/staging/project-aegis-v0.3.0.zip",
                    "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
                    "Draft",
                    "CONFIDENTIAL STAGING BUILD: Unreleased dungeon combat prototype and QA telemetry. Restricted to ADMIN review.",
                    now_str,
                ),
            ]
            conn.executemany(
                """
                INSERT INTO games (
                    title, genre, version, download_url,
                    checksum_sha256, status, release_notes, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                sample_games,
            )
            security_log.info("INIT DB - Seeded 2 sample game releases (1 Published, 1 Draft).")

        conn.commit()
    finally:
        conn.close()


def ensure_csrf_token() -> str:
    """Return or generate a per-session CSRF token."""
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_hex(32)
        session["csrf_token"] = token
    return token


def verify_csrf_token() -> bool:
    """Validate submitted CSRF token against the session token."""
    expected = session.get("csrf_token", "")
    submitted = request.form.get("csrf_token", "")
    return bool(expected and submitted and secrets.compare_digest(expected, submitted))


@app.context_processor
def inject_template_globals() -> dict[str, object]:
    """Expose session user metadata and CSRF token helper to all templates."""
    return {
        "current_user": session.get("username"),
        "current_role": session.get("role"),
        "csrf_token": ensure_csrf_token,
    }


@app.after_request
def apply_security_headers(response):
    """Attach baseline HTTP security headers to every response."""
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    if request.endpoint != "static":
        response.headers["Cache-Control"] = "no-store"
    return response


def login_required(view_func):
    """Require an authenticated session before accessing a route."""

    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if not session.get("user_id") or not session.get("role"):
            flash("Please log in to access GameVault.", "warning")
            return redirect(url_for("login"))
        return view_func(*args, **kwargs)

    return wrapped


def admin_required(view_func):
    """Enforce ADMIN role authorization (RBAC) and return HTTP 403 on violation."""

    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if session.get("role") != "ADMIN":
            security_log.warning(
                "ACCESS DENIED (403) - user=%s role=%s path=%s method=%s ip=%s",
                session.get("username", "anonymous"),
                session.get("role", "none"),
                request.path,
                request.method,
                request.remote_addr,
            )
            return render_template("403.html", attempted_path=request.path), 403
        return view_func(*args, **kwargs)

    return wrapped


def save_uploaded_zip(file_storage) -> tuple[str, str, str]:
    """Validate an uploaded .zip archive, store it safely, and compute its SHA-256."""
    raw_name = (file_storage.filename or "").strip()
    if not raw_name.lower().endswith(".zip"):
        raise ValueError("Uploaded package must have a .zip extension.")

    safe_name = secure_filename(raw_name)
    if not safe_name or not safe_name.lower().endswith(".zip"):
        safe_name = "game-release.zip"

    file_storage.stream.seek(0)
    if not zipfile.is_zipfile(file_storage.stream):
        raise ValueError("Uploaded file is not a valid ZIP archive.")
    file_storage.stream.seek(0)

    os.makedirs(UPLOAD_DIR, exist_ok=True)
    file_key = f"{secrets.token_hex(16)}.zip"
    dest_path = os.path.join(UPLOAD_DIR, file_key)

    sha256_hash = hashlib.sha256()
    try:
        with open(dest_path, "wb") as dest:
            while True:
                chunk = file_storage.stream.read(65536)
                if not chunk:
                    break
                sha256_hash.update(chunk)
                dest.write(chunk)
    except Exception:
        if os.path.exists(dest_path):
            os.remove(dest_path)
        raise

    return file_key, safe_name, sha256_hash.hexdigest()


def detect_image_extension(header: bytes) -> str | None:
    """Identify safe raster image format strictly from magic bytes (excludes SVG)."""
    if header.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if header.startswith(b"\xff\xd8\xff"):
        return "jpg"
    if header[:6] in (b"GIF87a", b"GIF89a"):
        return "gif"
    if len(header) >= 12 and header[:4] == b"RIFF" and header[8:12] == b"WEBP":
        return "webp"
    return None


def save_cover_image(file_storage) -> str:
    """Validate and safely store a game cover image in COVERS_DIR."""
    raw_name = (file_storage.filename or "").strip().lower()
    allowed_exts = (".png", ".jpg", ".jpeg", ".webp", ".gif")
    if not raw_name.endswith(allowed_exts):
        raise ValueError("Cover image must be a PNG, JPG, WEBP, or GIF file.")

    file_storage.stream.seek(0)
    header = file_storage.stream.read(16)
    detected_ext = detect_image_extension(header)
    if detected_ext is None:
        raise ValueError("Uploaded cover file is not a valid PNG, JPG, WEBP, or GIF image.")
    file_storage.stream.seek(0)

    os.makedirs(COVERS_DIR, exist_ok=True)
    cover_key = f"{secrets.token_hex(16)}.{detected_ext}"
    dest_path = os.path.join(COVERS_DIR, cover_key)

    total_bytes = 0
    try:
        with open(dest_path, "wb") as dest:
            while True:
                chunk = file_storage.stream.read(65536)
                if not chunk:
                    break
                total_bytes += len(chunk)
                if total_bytes > MAX_COVER_BYTES:
                    raise ValueError("Cover image must be 10 MB or smaller.")
                dest.write(chunk)
    except Exception:
        if os.path.exists(dest_path):
            os.remove(dest_path)
        raise

    return cover_key


def remove_uploaded_file(file_key: str, base_dir: str = UPLOAD_DIR) -> None:
    """Safely delete a stored file from UPLOAD_DIR or COVERS_DIR."""
    if not file_key:
        return
    safe_key = os.path.basename(file_key)
    target = os.path.abspath(os.path.join(base_dir, safe_key))
    root = os.path.abspath(base_dir)
    if target.startswith(root + os.sep) and os.path.isfile(target):
        os.remove(target)


def validate_game_form(
    form_data, has_uploaded_zip: bool = False, existing_has_zip: bool = False
) -> tuple[dict[str, str], list[str]]:
    """Validate and normalize game release form fields."""
    cleaned = {
        "title": form_data.get("title", "").strip(),
        "genre": form_data.get("genre", "").strip(),
        "version": form_data.get("version", "").strip(),
        "download_url": form_data.get("download_url", "").strip(),
        "checksum_sha256": form_data.get("checksum_sha256", "").strip().lower(),
        "status": form_data.get("status", "Draft").strip(),
        "release_notes": form_data.get("release_notes", "").strip(),
    }

    errors: list[str] = []
    if not cleaned["title"] or len(cleaned["title"]) > 120:
        errors.append("Title is required (max 120 characters).")
    if not cleaned["genre"] or len(cleaned["genre"]) > 40:
        errors.append("Genre is required (max 40 characters).")
    if not cleaned["version"] or len(cleaned["version"]) > 32:
        errors.append("Version is required (e.g. v1.0.0).")

    if not has_uploaded_zip:
        using_existing_local = existing_has_zip and (
            not cleaned["download_url"] or cleaned["download_url"].startswith("/download/")
        )
        if not using_existing_local:
            if not URL_PATTERN.match(cleaned["download_url"]):
                errors.append("Upload a .zip file or provide a valid http:// or https:// Download URL.")
            if not SHA256_PATTERN.match(cleaned["checksum_sha256"]):
                errors.append("SHA-256 checksum must be exactly 64 hexadecimal characters.")
        elif cleaned["checksum_sha256"] and not SHA256_PATTERN.match(cleaned["checksum_sha256"]):
            errors.append("SHA-256 checksum must be exactly 64 hexadecimal characters.")

    if cleaned["status"] not in ALLOWED_STATUSES:
        errors.append("Status must be either Draft or Published.")
    if not cleaned["release_notes"]:
        errors.append("Release notes are required.")

    return cleaned, errors


@app.route("/")
def index():
    """Redirect to dashboard when signed in, otherwise to login."""
    if session.get("user_id"):
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/health")
def health():
    """Minimal liveness endpoint for container checks."""
    return {"status": "ok"}, 200


@app.route("/login", methods=["GET", "POST"])
def login():
    """Authenticate user credentials and initialize an HttpOnly session."""
    if session.get("user_id"):
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        db = get_db()
        user = db.execute(
            "SELECT id, username, password_hash, role FROM users WHERE username = ?",
            (username,),
        ).fetchone()

        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            session["csrf_token"] = secrets.token_hex(32)

            security_log.info(
                "LOGIN SUCCESS - user=%s role=%s ip=%s",
                user["username"],
                user["role"],
                request.remote_addr,
            )
            flash(f"Welcome back, {user['username']}!", "success")
            return redirect(url_for("dashboard"))

        security_log.warning(
            "LOGIN FAILED - username=%s ip=%s",
            username or "<empty>",
            request.remote_addr,
        )
        return (
            render_template(
                "login.html",
                error="Invalid username or password.",
                submitted_username=username,
            ),
            401,
        )

    return render_template("login.html", error=None, submitted_username="")


@app.route("/logout", methods=["GET", "POST"])
def logout():
    """Terminate the current authenticated session."""
    username = session.get("username")
    if username:
        security_log.info("LOGOUT - user=%s ip=%s", username, request.remote_addr)
    session.clear()
    flash("You have been logged out securely.", "info")
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    """Browse GameVault releases filtered strictly by RBAC Least Privilege."""
    db = get_db()
    role = session.get("role")
    search_query = request.args.get("q", "").strip()
    genre_filter = request.args.get("genre", "").strip()
    status_filter = request.args.get("status", "").strip()

    conditions: list[str] = []
    params: list[str] = []

    if role != "ADMIN":
        conditions.append("status = 'Published'")
        status_filter = "Published"
    elif status_filter in ALLOWED_STATUSES:
        conditions.append("status = ?")
        params.append(status_filter)

    if search_query:
        conditions.append("(title LIKE ? OR genre LIKE ? OR version LIKE ? OR release_notes LIKE ?)")
        like_term = f"%{search_query}%"
        params.extend([like_term, like_term, like_term, like_term])

    if genre_filter:
        conditions.append("genre = ?")
        params.append(genre_filter)

    where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""
    games = db.execute(
        f"SELECT * FROM games {where_clause} ORDER BY id DESC",
        params,
    ).fetchall()

    if role == "ADMIN":
        genres_rows = db.execute("SELECT DISTINCT genre FROM games ORDER BY genre ASC").fetchall()
    else:
        genres_rows = db.execute(
            "SELECT DISTINCT genre FROM games WHERE status = 'Published' ORDER BY genre ASC"
        ).fetchall()
    genres = [row["genre"] for row in genres_rows]

    return render_template(
        "dashboard.html",
        games=games,
        genres=genres,
        search_query=search_query,
        genre_filter=genre_filter,
        status_filter=status_filter,
    )


@app.route("/games/<int:game_id>")
@login_required
def game_detail(game_id: int):
    """Display release details and SHA-256 verification info with RBAC enforcement."""
    db = get_db()
    game = db.execute("SELECT * FROM games WHERE id = ?", (game_id,)).fetchone()
    if game is None:
        abort(404)

    if game["status"] != "Published" and session.get("role") != "ADMIN":
        security_log.warning(
            "ACCESS DENIED (403) - user=%s role=%s attempted draft game_id=%s ip=%s",
            session.get("username"),
            session.get("role"),
            game_id,
            request.remote_addr,
        )
        return render_template("403.html", attempted_path=request.path), 403

    return render_template("game_detail.html", game=game)


@app.route("/download/<int:game_id>")
@login_required
def download_game(game_id: int):
    """Serve an uploaded .zip release package securely with RBAC enforcement."""
    db = get_db()
    game = db.execute("SELECT * FROM games WHERE id = ?", (game_id,)).fetchone()
    if game is None:
        abort(404)

    if game["status"] != "Published" and session.get("role") != "ADMIN":
        security_log.warning(
            "ACCESS DENIED (403) - user=%s role=%s attempted download draft game_id=%s ip=%s",
            session.get("username"),
            session.get("role"),
            game_id,
            request.remote_addr,
        )
        return render_template("403.html", attempted_path=request.path), 403

    if not game["file_key"]:
        if URL_PATTERN.match(game["download_url"]):
            return redirect(game["download_url"])
        abort(404)

    safe_key = os.path.basename(game["file_key"])
    file_path = os.path.abspath(os.path.join(UPLOAD_DIR, safe_key))
    upload_root = os.path.abspath(UPLOAD_DIR)
    if not file_path.startswith(upload_root + os.sep) or not os.path.isfile(file_path):
        abort(404)

    security_log.info(
        "DOWNLOAD - user=%s role=%s game_id=%s file=%r ip=%s",
        session.get("username"),
        session.get("role"),
        game_id,
        game["file_name"] or safe_key,
        request.remote_addr,
    )
    return send_from_directory(
        UPLOAD_DIR,
        safe_key,
        as_attachment=True,
        download_name=game["file_name"] or f"game-{game_id}.zip",
        mimetype="application/zip",
    )


@app.route("/covers/<int:game_id>")
@login_required
def game_cover(game_id: int):
    """Serve uploaded game cover image with RBAC Least Privilege check."""
    db = get_db()
    game = db.execute("SELECT status, cover_key FROM games WHERE id = ?", (game_id,)).fetchone()
    if game is None or not game["cover_key"]:
        abort(404)

    if game["status"] != "Published" and session.get("role") != "ADMIN":
        security_log.warning(
            "ACCESS DENIED (403) - user=%s role=%s attempted draft cover game_id=%s ip=%s",
            session.get("username"),
            session.get("role"),
            game_id,
            request.remote_addr,
        )
        return render_template("403.html", attempted_path=request.path), 403

    safe_key = os.path.basename(game["cover_key"])
    file_path = os.path.abspath(os.path.join(COVERS_DIR, safe_key))
    covers_root = os.path.abspath(COVERS_DIR)
    if not file_path.startswith(covers_root + os.sep) or not os.path.isfile(file_path):
        abort(404)

    ext = safe_key.rsplit(".", 1)[-1].lower()
    mime = ALLOWED_COVER_MIMES.get(ext, "application/octet-stream")
    return send_from_directory(COVERS_DIR, safe_key, mimetype=mime)


@app.route("/admin")
@login_required
@admin_required
def admin_panel():
    """Render the ADMIN Creator Dashboard with full visibility of Draft and Published releases."""
    db = get_db()
    games = db.execute("SELECT * FROM games ORDER BY id DESC").fetchall()
    published_count = sum(1 for game in games if game["status"] == "Published")
    draft_count = sum(1 for game in games if game["status"] == "Draft")

    return render_template(
        "admin.html",
        games=games,
        total_count=len(games),
        published_count=published_count,
        draft_count=draft_count,
    )


@app.route("/admin/add", methods=["GET", "POST"])
@login_required
@admin_required
def admin_add():
    """Create a new game release (ADMIN only)."""
    empty_game = {
        "title": "",
        "genre": "",
        "version": "",
        "download_url": "",
        "checksum_sha256": "",
        "status": "Draft",
        "release_notes": "",
        "file_key": "",
        "file_name": "",
        "cover_key": "",
    }

    if request.method == "POST":
        if not verify_csrf_token():
            abort(403)

        uploaded_file = request.files.get("game_file")
        has_uploaded_zip = bool(uploaded_file and uploaded_file.filename and uploaded_file.filename.strip())

        uploaded_cover = request.files.get("cover_image")
        has_uploaded_cover = bool(uploaded_cover and uploaded_cover.filename and uploaded_cover.filename.strip())

        cleaned, errors = validate_game_form(request.form, has_uploaded_zip=has_uploaded_zip)
        file_key = ""
        file_name = ""
        cover_key = ""

        if has_uploaded_zip and not errors:
            try:
                file_key, file_name, computed_sha256 = save_uploaded_zip(uploaded_file)
                cleaned["checksum_sha256"] = computed_sha256
            except ValueError as exc:
                errors.append(str(exc))

        if has_uploaded_cover and not errors:
            try:
                cover_key = save_cover_image(uploaded_cover)
            except ValueError as exc:
                errors.append(str(exc))
                if file_key:
                    remove_uploaded_file(file_key, UPLOAD_DIR)
                    file_key = ""
                    file_name = ""

        if errors:
            return (
                render_template(
                    "form_game.html",
                    mode="add",
                    game=cleaned,
                    errors=errors,
                ),
                400,
            )

        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        db = get_db()
        cursor = db.execute(
            """
            INSERT INTO games (
                title, genre, version, download_url,
                checksum_sha256, status, release_notes, updated_at,
                file_key, file_name, cover_key
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                cleaned["title"],
                cleaned["genre"],
                cleaned["version"],
                cleaned["download_url"] or "pending",
                cleaned["checksum_sha256"],
                cleaned["status"],
                cleaned["release_notes"],
                now_str,
                file_key,
                file_name,
                cover_key,
            ),
        )
        new_id = cursor.lastrowid
        if file_key:
            local_url = url_for("download_game", game_id=new_id)
            db.execute("UPDATE games SET download_url = ? WHERE id = ?", (local_url, new_id))
        db.commit()

        security_log.info(
            "ADMIN ACTION - CREATE game_id=%s title=%r status=%s file=%r cover=%s by=%s",
            new_id,
            cleaned["title"],
            cleaned["status"],
            file_name or "external-url",
            bool(cover_key),
            session.get("username"),
        )
        flash(f"Release '{cleaned['title']}' created as {cleaned['status']}.", "success")
        return redirect(url_for("admin_panel"))

    return render_template("form_game.html", mode="add", game=empty_game, errors=[])


@app.route("/admin/edit/<int:game_id>", methods=["GET", "POST"])
@login_required
@admin_required
def admin_edit(game_id: int):
    """Update an existing game release (ADMIN only)."""
    db = get_db()
    existing = db.execute("SELECT * FROM games WHERE id = ?", (game_id,)).fetchone()
    if existing is None:
        abort(404)

    if request.method == "POST":
        if not verify_csrf_token():
            abort(403)

        uploaded_file = request.files.get("game_file")
        has_uploaded_zip = bool(uploaded_file and uploaded_file.filename and uploaded_file.filename.strip())
        existing_has_zip = bool(existing["file_key"])

        uploaded_cover = request.files.get("cover_image")
        has_uploaded_cover = bool(uploaded_cover and uploaded_cover.filename and uploaded_cover.filename.strip())
        remove_cover_requested = request.form.get("remove_cover") == "1"

        cleaned, errors = validate_game_form(
            request.form,
            has_uploaded_zip=has_uploaded_zip,
            existing_has_zip=existing_has_zip,
        )

        new_file_key = existing["file_key"]
        new_file_name = existing["file_name"]
        old_file_to_delete = ""

        new_cover_key = existing["cover_key"]
        old_cover_to_delete = ""

        if has_uploaded_zip and not errors:
            try:
                new_file_key, new_file_name, computed_sha256 = save_uploaded_zip(uploaded_file)
                cleaned["checksum_sha256"] = computed_sha256
                cleaned["download_url"] = url_for("download_game", game_id=game_id)
                if existing["file_key"]:
                    old_file_to_delete = existing["file_key"]
            except ValueError as exc:
                errors.append(str(exc))
        elif existing_has_zip and not errors:
            if URL_PATTERN.match(cleaned["download_url"]):
                # Admin switched from uploaded .zip to an external URL
                old_file_to_delete = existing["file_key"]
                new_file_key = ""
                new_file_name = ""
            else:
                cleaned["download_url"] = url_for("download_game", game_id=game_id)
                if not cleaned["checksum_sha256"]:
                    cleaned["checksum_sha256"] = existing["checksum_sha256"]

        if has_uploaded_cover and not errors:
            try:
                new_cover_key = save_cover_image(uploaded_cover)
                if existing["cover_key"]:
                    old_cover_to_delete = existing["cover_key"]
            except ValueError as exc:
                errors.append(str(exc))
                if has_uploaded_zip and new_file_key and new_file_key != existing["file_key"]:
                    remove_uploaded_file(new_file_key, UPLOAD_DIR)
        elif remove_cover_requested and existing["cover_key"] and not errors:
            old_cover_to_delete = existing["cover_key"]
            new_cover_key = ""

        if errors:
            cleaned["id"] = game_id
            cleaned["file_key"] = existing["file_key"]
            cleaned["file_name"] = existing["file_name"]
            cleaned["cover_key"] = existing["cover_key"]
            return (
                render_template(
                    "form_game.html",
                    mode="edit",
                    game=cleaned,
                    errors=errors,
                ),
                400,
            )

        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        db.execute(
            """
            UPDATE games
            SET title = ?, genre = ?, version = ?, download_url = ?,
                checksum_sha256 = ?, status = ?, release_notes = ?, updated_at = ?,
                file_key = ?, file_name = ?, cover_key = ?
            WHERE id = ?
            """,
            (
                cleaned["title"],
                cleaned["genre"],
                cleaned["version"],
                cleaned["download_url"],
                cleaned["checksum_sha256"],
                cleaned["status"],
                cleaned["release_notes"],
                now_str,
                new_file_key,
                new_file_name,
                new_cover_key,
                game_id,
            ),
        )
        db.commit()
        if old_file_to_delete:
            remove_uploaded_file(old_file_to_delete, UPLOAD_DIR)
        if old_cover_to_delete:
            remove_uploaded_file(old_cover_to_delete, COVERS_DIR)

        security_log.info(
            "ADMIN ACTION - UPDATE game_id=%s title=%r status=%s by=%s",
            game_id,
            cleaned["title"],
            cleaned["status"],
            session.get("username"),
        )
        flash(f"Release '{cleaned['title']}' updated successfully.", "success")
        return redirect(url_for("admin_panel"))

    return render_template("form_game.html", mode="edit", game=dict(existing), errors=[])


@app.route("/admin/delete/<int:game_id>", methods=["GET", "POST"])
@login_required
@admin_required
def admin_delete(game_id: int):
    """Delete a game release (ADMIN only on POST; non-ADMIN receives 403)."""
    if request.method == "GET":
        return redirect(url_for("admin_panel"))

    if not verify_csrf_token():
        abort(403)

    db = get_db()
    existing = db.execute(
        "SELECT id, title, file_key, cover_key FROM games WHERE id = ?",
        (game_id,),
    ).fetchone()
    if existing is None:
        abort(404)

    db.execute("DELETE FROM games WHERE id = ?", (game_id,))
    db.commit()
    if existing["file_key"]:
        remove_uploaded_file(existing["file_key"], UPLOAD_DIR)
    if existing["cover_key"]:
        remove_uploaded_file(existing["cover_key"], COVERS_DIR)

    security_log.info(
        "ADMIN ACTION - DELETE game_id=%s title=%r by=%s",
        game_id,
        existing["title"],
        session.get("username"),
    )
    flash(f"Release '{existing['title']}' deleted.", "info")
    return redirect(url_for("admin_panel"))


@app.errorhandler(403)
def handle_forbidden(_error):
    """Render custom itch.io-styled 403 Access Denied page."""
    return render_template("403.html", attempted_path=request.path), 403


@app.errorhandler(413)
def handle_file_too_large(_error):
    """Handle uploaded archives exceeding MAX_UPLOAD_BYTES cleanly."""
    flash("Uploaded .zip file exceeds the 250 MB maximum limit.", "error")
    return redirect(request.referrer or url_for("admin_panel"))


init_db()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="0.0.0.0", port=port, debug=False)
