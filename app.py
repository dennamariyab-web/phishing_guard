"""
PhishGuard — Local Flask Backend & SQLite Storage
-----------------------------------------------------------------
Stores ONLY non-sensitive training simulation metadata:
  - participant_id  (generated anonymous ID, e.g., PG-A1B2C3)
  - dummy_email     (fictional email entered during the demo)
  - submitted_at    (server date & time of submission)
  - form_submitted  (1 = Yes, 0 = No)

ADMIN-ONLY ACCESS:
  - Only the signed-in administrator can view (/results) or clear
    (/results/clear) recorded simulation details.
  - Set your own credentials with environment variables:
      PHISHGUARD_ADMIN_USER          (default: "admin")
      PHISHGUARD_ADMIN_PASSWORD      (hashed in memory on startup)
      PHISHGUARD_ADMIN_PASSWORD_HASH (optional pre-hashed value)
      PHISHGUARD_SECRET_KEY          (optional Flask session secret)
  - If no admin password env var is set, a strong random password is
    generated at startup and printed once in this server console.

SECURITY RULES ENFORCED HERE:
  - There is NO password column in the database.
  - Any unexpected "password" field sent to /api/submissions is ignored.
  - No participant emails or form inputs are printed or logged.
  - All SQL queries use "?" placeholders to prevent SQL injection.
  - Jinja2 auto-escaping is enabled to prevent XSS.
  - CSRF tokens protect all admin POST actions.
  - Failed admin logins are rate-limited in memory.
  - Admin pages send Cache-Control: no-store to prevent back-button leaks.
  - Runs strictly on 127.0.0.1 (local machine only).
"""

from datetime import datetime, timedelta
from functools import wraps
import hmac
import os
from pathlib import Path
import re
import secrets
import sqlite3
import time

from flask import (
    Flask,
    abort,
    jsonify,
    redirect,
    render_template,
    request,
    send_from_directory,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

# Resolve paths relative to this file so it runs cleanly from any folder
BASE_DIR = Path(__file__).resolve().parent


def resolve_db_path():
    """Pick a writable SQLite path (local folder locally, /tmp on Vercel)."""
    env_path = os.environ.get("PHISHGUARD_DB_PATH", "").strip()
    if env_path:
        return Path(env_path)
    if os.environ.get("VERCEL"):
        # Vercel serverless deployment filesystem is read-only; /tmp is writable (ephemeral)
        return Path("/tmp") / "phishguard.db"
    return BASE_DIR / "phishguard.db"


DB_PATH = resolve_db_path()

app = Flask(__name__, template_folder=str(BASE_DIR / "templates"))

# Session security configuration
app.config["SECRET_KEY"] = os.environ.get("PHISHGUARD_SECRET_KEY") or secrets.token_hex(32)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = bool(os.environ.get("VERCEL"))
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=30)

# Admin credentials (never hardcoded in source control)
ADMIN_USERNAME = os.environ.get("PHISHGUARD_ADMIN_USER", "admin").strip() or "admin"
_env_hash = os.environ.get("PHISHGUARD_ADMIN_PASSWORD_HASH", "").strip()
_env_password = os.environ.get("PHISHGUARD_ADMIN_PASSWORD", "")
_GENERATED_STARTUP_PASSWORD = None

if _env_hash:
    ADMIN_PASSWORD_HASH = _env_hash
elif _env_password:
    ADMIN_PASSWORD_HASH = generate_password_hash(_env_password)
else:
    _GENERATED_STARTUP_PASSWORD = secrets.token_urlsafe(12)
    ADMIN_PASSWORD_HASH = generate_password_hash(_GENERATED_STARTUP_PASSWORD)

# Simple in-memory rate limit for admin login (5 failed attempts / 5 minutes / IP)
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_SECONDS = 300
_failed_logins = {}

# Match HTML5 <input type="email"> so local dummy addresses like "demo@campus" also save cleanly
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+$")


def get_db_connection():
    """Open a connection to the SQLite database (ensuring the table exists)."""
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row  # Lets us access columns by name
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS submissions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            participant_id TEXT NOT NULL UNIQUE,
            dummy_email TEXT NOT NULL,
            submitted_at TEXT NOT NULL,
            form_submitted INTEGER NOT NULL DEFAULT 1
        )
        """
    )
    return conn


def init_db():
    """Create the submissions table if it does not exist yet."""
    with get_db_connection() as conn:
        conn.commit()


def generate_participant_id():
    """Generate a short, anonymous participant ID like 'PG-4F9A1C'."""
    return f"PG-{secrets.token_hex(3).upper()}"


def get_csrf_token():
    """Get or create a per-session CSRF token."""
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_hex(32)
        session["csrf_token"] = token
    return token


def verify_csrf_token():
    """Verify the submitted CSRF token using constant-time comparison."""
    expected = session.get("csrf_token", "")
    provided = request.form.get("csrf_token", "")
    if not expected or not provided or not hmac.compare_digest(expected, provided):
        abort(403, description="Invalid or missing CSRF token.")


def is_rate_limited(client_ip):
    """Return True if this IP has too many recent failed admin login attempts."""
    now = time.time()
    recent = [ts for ts in _failed_logins.get(client_ip, []) if now - ts < LOCKOUT_SECONDS]
    _failed_logins[client_ip] = recent
    return len(recent) >= MAX_FAILED_ATTEMPTS


def record_failed_login(client_ip):
    """Track a failed admin login attempt."""
    now = time.time()
    recent = [ts for ts in _failed_logins.get(client_ip, []) if now - ts < LOCKOUT_SECONDS]
    recent.append(now)
    _failed_logins[client_ip] = recent


def clear_failed_logins(client_ip):
    """Reset failed login counter after a successful login."""
    _failed_logins.pop(client_ip, None)


def is_admin_authenticated():
    """Return True when the current session belongs to the administrator."""
    return session.get("is_admin") is True


def admin_required(view_func):
    """Decorator that restricts a route to the signed-in administrator."""
    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if not is_admin_authenticated():
            return redirect(url_for("admin_login"))
        return view_func(*args, **kwargs)

    return wrapped


@app.after_request
def add_security_headers(response):
    """Add basic HTTP security headers for good cybersecurity hygiene."""
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


# -----------------------------------------------------------------
# Public Simulation Page Routes
# -----------------------------------------------------------------

@app.route("/")
def index():
    """Serve the existing Campus Portal phishing simulation page."""
    return send_from_directory(BASE_DIR, "index.html")


@app.route("/style.css")
def stylesheet():
    """Serve the stylesheet."""
    return send_from_directory(BASE_DIR, "style.css")


@app.route("/script.js")
def javascript():
    """Serve the frontend JavaScript file."""
    return send_from_directory(BASE_DIR, "script.js")


@app.route("/favicon.ico")
def favicon():
    """Return 204 so browsers do not log 404s for favicon.ico."""
    return ("", 204)


# -----------------------------------------------------------------
# API Endpoint: Save Non-Sensitive Simulation Submission
# -----------------------------------------------------------------

@app.route("/api/submissions", methods=["POST"])
def create_submission():
    """
    Record a completed demo submission.
    Expects JSON: { "email": "demo.student@campus-portal.example" }
    Passwords are never accepted, read, stored, logged, or returned.
    """
    payload = request.get_json(silent=True) or {}

    # Read ONLY the email field — ignore everything else (including any password key)
    raw_email = payload.get("email", "")
    if not isinstance(raw_email, str):
        return jsonify({"ok": False, "error": "Invalid email value."}), 400

    dummy_email = raw_email.strip()
    if not dummy_email or len(dummy_email) > 254 or not EMAIL_PATTERN.match(dummy_email):
        return jsonify({"ok": False, "error": "Please enter a valid dummy email address."}), 400

    participant_id = generate_participant_id()
    submitted_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    form_submitted = 1

    # Save with parameterized SQL query (prevents SQL injection)
    with get_db_connection() as conn:
        conn.execute(
            """
            INSERT INTO submissions (participant_id, dummy_email, submitted_at, form_submitted)
            VALUES (?, ?, ?, ?)
            """,
            (participant_id, dummy_email, submitted_at, form_submitted),
        )
        conn.commit()

    return jsonify(
        {
            "ok": True,
            "participant_id": participant_id,
            "submitted_at": submitted_at,
            "form_submitted": True,
            "password_status": "Not captured",
        }
    ), 201


# -----------------------------------------------------------------
# Admin Authentication Routes
# -----------------------------------------------------------------

@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    """Administrator login page required before viewing simulation details."""
    if is_admin_authenticated():
        return redirect(url_for("results"))

    error = None
    status_code = 200
    client_ip = (
        request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
        or request.remote_addr
        or "local"
    )

    if request.method == "POST":
        verify_csrf_token()

        if is_rate_limited(client_ip):
            error = "Too many failed attempts. Please wait 5 minutes and try again."
            status_code = 429
        else:
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")

            username_ok = hmac.compare_digest(username, ADMIN_USERNAME)
            password_ok = check_password_hash(ADMIN_PASSWORD_HASH, password)

            if username_ok and password_ok:
                clear_failed_logins(client_ip)
                session.clear()  # Regenerate session state on login
                session.permanent = True
                session["is_admin"] = True
                session["admin_user"] = ADMIN_USERNAME
                session["csrf_token"] = secrets.token_hex(32)
                return redirect(url_for("results"))

            record_failed_login(client_ip)
            error = "Invalid administrator username or password."
            status_code = 401

    response = app.make_response(
        render_template("admin_login.html", error=error, csrf_token=get_csrf_token())
    )
    response.headers["Cache-Control"] = "no-store"
    return response, status_code


@app.route("/admin/logout", methods=["POST"])
@admin_required
def admin_logout():
    """Log out the administrator and clear the session."""
    verify_csrf_token()
    session.clear()
    return redirect(url_for("admin_login"))


# -----------------------------------------------------------------
# Admin-Only Simulation Results Routes
# -----------------------------------------------------------------

@app.route("/results")
@admin_required
def results():
    """Render the Simulation Results table from SQLite (admin only)."""
    with get_db_connection() as conn:
        rows = conn.execute(
            """
            SELECT participant_id, dummy_email, submitted_at, form_submitted
            FROM submissions
            ORDER BY id DESC
            """
        ).fetchall()

    total_count = len(rows)
    submitted_count = sum(1 for row in rows if row["form_submitted"] == 1)

    response = app.make_response(
        render_template(
            "results.html",
            submissions=rows,
            total_count=total_count,
            submitted_count=submitted_count,
            admin_user=session.get("admin_user", ADMIN_USERNAME),
            csrf_token=get_csrf_token(),
        )
    )
    # Prevent browsers from caching sensitive admin views after logout
    response.headers["Cache-Control"] = "no-store"
    return response


@app.route("/results/clear", methods=["POST"])
@admin_required
def clear_results():
    """Delete all stored training records (admin only)."""
    verify_csrf_token()
    with get_db_connection() as conn:
        conn.execute("DELETE FROM submissions")
        conn.commit()

    return redirect(url_for("results"))


# Create the database table on startup (also works when imported by Vercel/WSGI)
try:
    init_db()
except sqlite3.OperationalError:
    # Avoid crashing static page routes if a serverless filesystem is temporarily read-only
    pass


if __name__ == "__main__":
    print("PhishGuard running at http://127.0.0.1:8080")
    print("Admin Results Login at http://127.0.0.1:8080/admin/login")
    if _GENERATED_STARTUP_PASSWORD:
        print(f"Generated Admin Username: {ADMIN_USERNAME}")
        print(f"Generated Admin Password (this session only): {_GENERATED_STARTUP_PASSWORD}")
        print("Tip: Set PHISHGUARD_ADMIN_PASSWORD in your environment to choose your own.")
    app.run(host="127.0.0.1", port=8080, debug=False)
