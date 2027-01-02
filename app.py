"""
CYBER NOVA — Flask Backend API & SQLite Store.

Tech stack (aligned with CYBER NOVA Mid-Term Review Slide 6):
- Frontend: HTML, CSS, JavaScript (served from ./static)
- Backend: Python + Flask APIs
- Database: SQLite (cyber_nova.db — scan history & community Scam Link Database)
- Analysis: Rule-based engine + static APK inspection + optional Gemini API
            (gemini-decision-2 + gemini-helium)
"""

from __future__ import annotations

import json
import os
import re
import secrets
import sqlite3
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from flask import Flask, jsonify, request, send_from_directory
from werkzeug.security import check_password_hash, generate_password_hash

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

from analyzer import (
    analyze_apk_bytes,
    analyze_message,
    analyze_qr_payload,
    analyze_url,
    extract_urls,
    normalize_url_key,
)
from gemini_service import (
    analyze_image_with_gemini,
    chat_with_assistant,
    enhance_with_gemini,
    get_gemini_status,
)

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "cyber_nova.db"
DOWNLOADS_DIR = BASE_DIR / "downloads"
DOWNLOADS_DIR.mkdir(exist_ok=True)
MAX_APK_BYTES = 20 * 1024 * 1024  # 20 MB cap for safe in-memory static inspection
MAX_IMAGE_BYTES = 6 * 1024 * 1024  # 6 MB cap for in-memory screenshot inspection
ALLOWED_IMAGE_TYPES = {
    "image/png": b"\x89PNG",
    "image/jpeg": b"\xff\xd8\xff",
    "image/webp": b"RIFF",
}

app = Flask(__name__, static_folder="static", static_url_path="")
app.config["MAX_CONTENT_LENGTH"] = MAX_APK_BYTES

SESSION_TTL_DAYS = 30
MAX_ANALYZE_CHARS = 10_000

ALLOWED_ORIGINS = {
    "https://cybernova-37el.onrender.com",
    "https://localhost",
    "http://localhost:5000",
    "http://127.0.0.1:5000",
    "capacitor://localhost",
    "ionic://localhost",
}

COMMON_WEAK_PASSWORDS = {
    "password", "password1", "password123", "123456", "1234567", "12345678",
    "123456789", "qwerty", "qwerty123", "admin123", "letmein", "welcome",
}

# Lightweight in-memory sliding-window rate limiter (per client IP + bucket)
_RATE_LOCK = threading.Lock()
_RATE_BUCKETS: dict[tuple[str, str], deque[float]] = defaultdict(deque)


def _client_ip() -> str:
    fwd = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
    return fwd or (request.remote_addr or "unknown")


def _check_rate_limit(bucket: str, limit: int, window_sec: int = 60) -> bool:
    now = time.monotonic()
    key = (_client_ip(), bucket)
    with _RATE_LOCK:
        q = _RATE_BUCKETS[key]
        while q and now - q[0] > window_sec:
            q.popleft()
        if len(q) >= limit:
            return False
        q.append(now)
        return True


def _rate_limited_response():
    return jsonify({"error": "Too many requests. Please wait a minute and try again."}), 429


@app.after_request
def add_security_and_cors_headers(response):
    # Hardened HTTP security headers
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(self), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' https://accounts.google.com 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline' https://accounts.google.com; "
        "img-src 'self' data: blob:; "
        "media-src 'self' blob:; "
        "connect-src 'self' https://cybernova-37el.onrender.com https://accounts.google.com https://www.googleapis.com; "
        "frame-src https://accounts.google.com; "
        "object-src 'none'; "
        "base-uri 'self';"
    )
    if request.is_secure or request.headers.get("X-Forwarded-Proto") == "https":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"

    # Strict CORS allowlist for mobile Capacitor & official web origins
    if request.path.startswith("/api/"):
        origin = request.headers.get("Origin", "")
        if origin in ALLOWED_ORIGINS:
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Vary"] = "Origin"
            response.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization"
            response.headers["Access-Control-Allow-Methods"] = "GET, POST, DELETE, OPTIONS"
    return response


@app.route("/api/<path:_any>", methods=["OPTIONS"])
def api_options(_any: str):
    return ("", 204)

DEMO_SCAM_SEED = [
    (
        "wedding-invite-apk.xyz",
        "url",
        "High Risk",
        "Sample demo entry: Fake wedding-invite domain used to spread malicious APKs.",
        "Demo Seed",
    ),
    (
        "sbi-kyc-verify-now.top",
        "url",
        "High Risk",
        "Sample demo entry: Impersonates SBI KYC update to steal OTPs and banking logins.",
        "Demo Seed",
    ),
    (
        "upi-refund-claim.click",
        "qr",
        "High Risk",
        "Sample demo entry: Fake refund/cashback link hidden inside forwarded QR codes.",
        "Demo Seed",
    ),
    (
        "india-post-parcel-fee.online",
        "url",
        "Suspicious",
        "Sample demo entry: Lookalike parcel-delivery redelivery fee page.",
        "Demo Seed",
    ),
]


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with get_db() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                scan_type TEXT NOT NULL,
                target_preview TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                score INTEGER NOT NULL,
                summary TEXT NOT NULL,
                analysis_mode TEXT NOT NULL,
                details_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        # Safe migration for existing databases created before per-account history
        scan_cols = {r[1] for r in conn.execute("PRAGMA table_info(scans)").fetchall()}
        if "user_id" not in scan_cols:
            conn.execute("ALTER TABLE scans ADD COLUMN user_id INTEGER")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scam_db (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                indicator TEXT NOT NULL,
                normalized_key TEXT NOT NULL UNIQUE,
                category TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                reason TEXT NOT NULL,
                source TEXT NOT NULL,
                reports_count INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
            )
            """
        )
        conn.execute("PRAGMA foreign_keys = ON")
        count = conn.execute("SELECT COUNT(*) FROM scam_db").fetchone()[0]
        if count == 0:
            now = _now_iso()
            for indicator, category, risk_level, reason, source in DEMO_SCAM_SEED:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO scam_db
                    (indicator, normalized_key, category, risk_level, reason, source, reports_count, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, 1, ?)
                    """,
                    (indicator, normalize_url_key(indicator), category, risk_level, reason, source, now),
                )
        conn.commit()


def lookup_scam_db(raw_input: str) -> dict[str, Any] | None:
    candidates = [raw_input] + extract_urls(raw_input)
    keys = []
    for c in candidates:
        k = normalize_url_key(c)
        if k and len(k) >= 4:
            keys.append(k)
            host_only = k.split("/")[0]
            if host_only and host_only != k:
                keys.append(host_only)

    if not keys:
        return None

    with get_db() as conn:
        for key in dict.fromkeys(keys):
            row = conn.execute(
                """
                SELECT id, indicator, category, risk_level, reason, source, reports_count, created_at
                FROM scam_db
                WHERE normalized_key = ? OR ? LIKE '%' || normalized_key || '%'
                LIMIT 1
                """,
                (key, key),
            ).fetchone()
            if row:
                return dict(row)
    return None


def save_scan(
    scan_type: str,
    target_preview: str,
    result: dict[str, Any],
    ai_info: dict[str, Any],
    user_id: int | None = None,
) -> int:
    with get_db() as conn:
        cur = conn.execute(
            """
            INSERT INTO scans
            (user_id, scan_type, target_preview, risk_level, score, summary, analysis_mode, details_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user_id,
                scan_type,
                (target_preview or "")[:180],
                result["risk_level"],
                int(result["score"]),
                result["summary"],
                ai_info.get("mode", "rules_only"),
                json.dumps({"result": result, "ai": ai_info}, ensure_ascii=False),
                _now_iso(),
            ),
        )
        conn.commit()
        return int(cur.lastrowid)


@app.route("/")
def serve_index():
    return send_from_directory(app.static_folder, "index.html")


EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _get_bearer_token() -> str:
    auth = request.headers.get("Authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return ""


def _current_user() -> dict[str, Any] | None:
    token = _get_bearer_token()
    if not token or len(token) < 16 or len(token) > 256:
        return None
    cutoff = (datetime.now(timezone.utc) - timedelta(days=SESSION_TTL_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
    with get_db() as conn:
        row = conn.execute(
            """
            SELECT u.id, u.full_name, u.email, u.created_at, s.created_at AS session_created_at
            FROM sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.token = ?
            """,
            (token,),
        ).fetchone()
        if not row:
            return None
        if row["session_created_at"] < cutoff:
            conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
            conn.commit()
            return None
        return {
            "id": row["id"],
            "full_name": row["full_name"],
            "email": row["email"],
            "created_at": row["created_at"],
        }


def _issue_session(conn: sqlite3.Connection, user_id: int) -> str:
    cutoff = (datetime.now(timezone.utc) - timedelta(days=SESSION_TTL_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
    conn.execute("DELETE FROM sessions WHERE created_at < ?", (cutoff,))
    token = secrets.token_urlsafe(32)
    conn.execute(
        "INSERT INTO sessions (token, user_id, created_at) VALUES (?, ?, ?)",
        (token, user_id, _now_iso()),
    )
    return token


@app.route("/api/auth/register", methods=["POST"])
def api_auth_register():
    if not _check_rate_limit("auth_register", limit=10, window_sec=60):
        return _rate_limited_response()
    payload = request.get_json(silent=True) or {}
    full_name = str(payload.get("full_name", "")).strip()
    email = str(payload.get("email", "")).strip().lower()
    password = str(payload.get("password", ""))

    if len(full_name) < 2:
        return jsonify({"error": "Please enter your name (at least 2 characters)."}), 400
    if not EMAIL_RE.match(email):
        return jsonify({"error": "Please enter a valid email address."}), 400
    if len(password) < 8:
        return jsonify({"error": "Password must be at least 8 characters."}), 400
    if password.lower() in COMMON_WEAK_PASSWORDS:
        return jsonify({"error": "That password is too common. Please choose a stronger one."}), 400

    pw_hash = generate_password_hash(password)
    now = _now_iso()
    try:
        with get_db() as conn:
            cur = conn.execute(
                "INSERT INTO users (full_name, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
                (full_name[:80], email[:120], pw_hash, now),
            )
            user_id = int(cur.lastrowid)
            token = _issue_session(conn, user_id)
            conn.commit()
    except sqlite3.IntegrityError:
        return jsonify({"error": "An account with this email already exists. Please sign in."}), 409

    return (
        jsonify(
            {
                "token": token,
                "user": {
                    "id": user_id,
                    "full_name": full_name[:80],
                    "email": email[:120],
                    "created_at": now,
                },
            }
        ),
        201,
    )


@app.route("/api/auth/login", methods=["POST"])
def api_auth_login():
    if not _check_rate_limit("auth_login", limit=15, window_sec=60):
        return _rate_limited_response()
    payload = request.get_json(silent=True) or {}
    email = str(payload.get("email", "")).strip().lower()
    password = str(payload.get("password", ""))

    if not email or not password:
        return jsonify({"error": "Please enter both email and password."}), 400

    with get_db() as conn:
        row = conn.execute(
            "SELECT id, full_name, email, password_hash, created_at FROM users WHERE email = ?",
            (email,),
        ).fetchone()
        if not row or not check_password_hash(row["password_hash"], password):
            return jsonify({"error": "Invalid email or password."}), 401
        token = _issue_session(conn, row["id"])
        conn.commit()

    return jsonify(
        {
            "token": token,
            "user": {
                "id": row["id"],
                "full_name": row["full_name"],
                "email": row["email"],
                "created_at": row["created_at"],
            },
        }
    )


@app.route("/api/auth/me", methods=["GET"])
def api_auth_me():
    user = _current_user()
    if not user:
        return jsonify({"error": "Not signed in."}), 401
    return jsonify({"user": user})


@app.route("/api/auth/logout", methods=["POST"])
def api_auth_logout():
    token = _get_bearer_token()
    if token:
        with get_db() as conn:
            conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
            conn.commit()
    return jsonify({"status": "signed_out"})


@app.route("/api/auth/providers", methods=["GET"])
def api_auth_providers():
    """Report Google OAuth readiness (public client ID only, never secrets)."""
    google_id = os.getenv("GOOGLE_CLIENT_ID", "").strip()
    return jsonify(
        {
            "google": bool(google_id),
            "google_client_id": google_id or None,
        }
    )


@app.route("/api/auth/google/access-token", methods=["POST"])
def api_auth_google_access_token():
    """Verify a Google OAuth2 access token returned by a popup window via Google's userinfo endpoint."""
    import urllib.request

    google_client_id = os.getenv("GOOGLE_CLIENT_ID", "").strip()
    if not google_client_id:
        return jsonify({"error": "GOOGLE_CLIENT_ID is not configured on the server yet."}), 503

    payload = request.get_json(silent=True) or {}
    access_token = str(payload.get("access_token", "")).strip()
    if not access_token:
        return jsonify({"error": "Missing Google access token."}), 400

    try:
        # Verify token audience matches our client ID first
        ti_req = urllib.request.Request(
            f"https://oauth2.googleapis.com/tokeninfo?access_token={access_token}"
        )
        with urllib.request.urlopen(ti_req, timeout=10) as ti_resp:
            token_info = json.loads(ti_resp.read().decode("utf-8"))
        if token_info.get("aud") != google_client_id:
            return jsonify({"error": "Google token audience mismatch."}), 401

        ui_req = urllib.request.Request(
            "https://www.googleapis.com/oauth2/v3/userinfo",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        with urllib.request.urlopen(ui_req, timeout=10) as ui_resp:
            info = json.loads(ui_resp.read().decode("utf-8"))
    except Exception as exc:
        return jsonify({"error": f"Could not verify Google account: {str(exc)[:120]}"}), 401

    email = str(info.get("email", "")).strip().lower()
    email_verified = bool(info.get("email_verified", False))
    full_name = str(info.get("name") or email.split("@")[0] or "Google User").strip()[:80]
    if not email or not email_verified:
        return jsonify({"error": "Google email is missing or unverified."}), 401

    now = _now_iso()
    with get_db() as conn:
        row = conn.execute(
            "SELECT id, full_name, email, created_at FROM users WHERE email = ?",
            (email,),
        ).fetchone()
        if row:
            user = dict(row)
        else:
            random_pw = generate_password_hash(secrets.token_urlsafe(32))
            cur = conn.execute(
                "INSERT INTO users (full_name, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
                (full_name, email, random_pw, now),
            )
            user = {
                "id": int(cur.lastrowid),
                "full_name": full_name,
                "email": email,
                "created_at": now,
            }
        token = _issue_session(conn, user["id"])
        conn.commit()

    return jsonify({"token": token, "user": user, "provider": "google"})


@app.route("/api/auth/google", methods=["POST"])
def api_auth_google():
    """Verify a real Google Identity Services ID token and issue a CYBER NOVA session."""
    google_client_id = os.getenv("GOOGLE_CLIENT_ID", "").strip()
    if not google_client_id:
        return jsonify({"error": "GOOGLE_CLIENT_ID is not configured on the server yet."}), 503

    payload = request.get_json(silent=True) or {}
    credential = str(payload.get("credential", "")).strip()
    if not credential:
        return jsonify({"error": "Missing Google ID token credential."}), 400

    try:
        from google.auth.transport import requests as google_requests
        from google.oauth2 import id_token

        id_info = id_token.verify_oauth2_token(
            credential,
            google_requests.Request(),
            google_client_id,
        )
    except Exception as exc:
        return jsonify({"error": f"Google token verification failed: {str(exc)[:120]}"}), 401

    email = str(id_info.get("email", "")).strip().lower()
    email_verified = bool(id_info.get("email_verified", False))
    full_name = str(id_info.get("name") or email.split("@")[0] or "Google User").strip()[:80]
    if not email or not email_verified:
        return jsonify({"error": "Google account email is missing or unverified."}), 401

    now = _now_iso()
    with get_db() as conn:
        row = conn.execute(
            "SELECT id, full_name, email, created_at FROM users WHERE email = ?",
            (email,),
        ).fetchone()
        if row:
            user = dict(row)
        else:
            # Random unusable password hash because this account signs in via Google
            random_pw = generate_password_hash(secrets.token_urlsafe(32))
            cur = conn.execute(
                "INSERT INTO users (full_name, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
                (full_name, email, random_pw, now),
            )
            user = {
                "id": int(cur.lastrowid),
                "full_name": full_name,
                "email": email,
                "created_at": now,
            }
        token = _issue_session(conn, user["id"])
        conn.commit()

    return jsonify({"token": token, "user": user, "provider": "google"})


@app.route("/api/auth/me", methods=["DELETE"])
def api_auth_delete_me():
    """Play Store-compliant account deletion endpoint."""
    user = _current_user()
    if not user:
        return jsonify({"error": "Not signed in."}), 401
    with get_db() as conn:
        conn.execute("DELETE FROM scans WHERE user_id = ?", (user["id"],))
        conn.execute("DELETE FROM sessions WHERE user_id = ?", (user["id"],))
        conn.execute("DELETE FROM users WHERE id = ?", (user["id"],))
        conn.commit()
    return jsonify({"status": "deleted"})


@app.route("/api/downloads", methods=["GET"])
def api_downloads():
    apk_path = DOWNLOADS_DIR / "cyber-nova.apk"
    available = apk_path.exists() and apk_path.is_file()
    return jsonify(
        {
            "apk_available": available,
            "apk_url": "/downloads/cyber-nova.apk" if available else None,
            "apk_size_mb": round(apk_path.stat().st_size / (1024 * 1024), 2) if available else None,
        }
    )


@app.route("/downloads/<path:filename>", methods=["GET"])
def serve_download(filename: str):
    return send_from_directory(DOWNLOADS_DIR, filename, as_attachment=True)


@app.route("/api/health", methods=["GET"])
def api_health():
    user = _current_user()
    with get_db() as conn:
        if user:
            scan_count = conn.execute(
                "SELECT COUNT(*) FROM scans WHERE user_id = ?", (user["id"],)
            ).fetchone()[0]
            high_risk_count = conn.execute(
                "SELECT COUNT(*) FROM scans WHERE user_id = ? AND risk_level = 'High Risk'",
                (user["id"],),
            ).fetchone()[0]
        else:
            scan_count = 0
            high_risk_count = 0
        scam_count = conn.execute("SELECT COUNT(*) FROM scam_db").fetchone()[0]
    return jsonify(
        {
            "status": "ok",
            "app": "CYBER NOVA",
            "version": "1.0.0",
            "gemini": get_gemini_status(),
            "stats": {
                "total_scans": scan_count,
                "high_risk_scans": high_risk_count,
                "scam_db_entries": scam_count,
                "scoped_to_user": bool(user),
            },
        }
    )


@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    if not _check_rate_limit("analyze", limit=30, window_sec=60):
        return _rate_limited_response()
    payload = request.get_json(silent=True) or {}
    scan_type = str(payload.get("type", "url")).strip().lower()
    raw_content = str(payload.get("content", "")).strip()
    use_ai = bool(payload.get("use_ai", True))
    lang = str(payload.get("lang", "en")).strip().lower()[:2]

    if scan_type not in ("qr", "url", "website", "message"):
        return jsonify({"error": "Invalid scan type. Use qr, url, website, or message."}), 400
    if not raw_content:
        return jsonify({"error": "Please enter content to analyze."}), 400
    if len(raw_content) > MAX_ANALYZE_CHARS:
        return jsonify({"error": f"Input exceeds the {MAX_ANALYZE_CHARS:,}-character safety limit."}), 400

    # Step 1: Rule-based analysis
    if scan_type == "qr":
        result = analyze_qr_payload(raw_content)
    elif scan_type == "message":
        result = analyze_message(raw_content)
    else:
        result = analyze_url(raw_content, scan_type=scan_type)

    # Step 2: Check Scam Link Database (Feature 06)
    db_match = lookup_scam_db(raw_content)
    if db_match:
        result["score"] = max(result["score"], 88 if db_match["risk_level"] == "High Risk" else 55)
        result["risk_level"] = (
            "High Risk" if db_match["risk_level"] == "High Risk" else max(result["risk_level"], "Suspicious", key=lambda x: {"Unknown": 0, "Safe": 1, "Suspicious": 2, "High Risk": 3}.get(x, 0))
        )
        result.setdefault("flags", []).insert(
            0,
            {
                "severity": "High",
                "title": f"Match in Scam Link Database ({db_match['reports_count']} report(s))",
                "detail": f"Matched '{db_match['indicator']}': {db_match['reason']} (Source: {db_match['source']}).",
            },
        )
        result["summary"] = (
            f"Warning: this matches a previously reported item in the CYBER NOVA Scam Link Database "
            f"({db_match['indicator']}). {db_match['reason']}"
        )

    # Step 3: Optional Gemini API enrichment
    if use_ai:
        ai_info = enhance_with_gemini(scan_type, raw_content, result, db_match=db_match, lang=lang)
    else:
        ai_info = {
            "ai_used": False,
            "mode": "rules_only",
            "note": "AI check turned off for this scan (local rules only).",
        }

    # Step 4: Save to SQLite history scoped to the signed-in account
    user = _current_user()
    scan_id = save_scan(scan_type, raw_content, result, ai_info, user_id=user["id"] if user else None)

    return jsonify(
        {
            "id": scan_id,
            "type": scan_type,
            "result": result,
            "scam_db_match": db_match,
            "ai": ai_info,
            "disclaimer": "CYBER NOVA is a decision-support tool, not a guarantee. 'Safe' does not mean guaranteed harmless.",
        }
    )


@app.route("/api/analyze/apk", methods=["POST"])
def api_analyze_apk():
    if not _check_rate_limit("analyze_apk", limit=15, window_sec=60):
        return _rate_limited_response()
    if "file" not in request.files:
        return jsonify({"error": "No APK file uploaded."}), 400
    uploaded = request.files["file"]
    filename = os.path.basename((uploaded.filename or "upload.apk").replace("\\", "/")) or "upload.apk"
    data = uploaded.read()
    use_ai = request.form.get("use_ai", "true").lower() == "true"

    result = analyze_apk_bytes(filename, data)
    embedded = result.get("extracted", {}).get("embedded_urls", [])
    db_match = None
    for u in embedded:
        db_match = lookup_scam_db(u)
        if db_match:
            result["score"] = max(result["score"], 85)
            result["risk_level"] = "High Risk"
            result.setdefault("flags", []).insert(
                0,
                {
                    "severity": "High",
                    "title": "APK manifest links to reported scam URL",
                    "detail": f"Matched '{db_match['indicator']}': {db_match['reason']}",
                },
            )
            break

    if use_ai:
        summary_for_ai = (
            f"Filename: {filename}\n"
            f"Size: {result['extracted'].get('size_kb')} KB\n"
            f"Permissions: {', '.join(result['extracted'].get('permissions_detected', [])) or 'None detected'}\n"
            f"Embedded URLs: {', '.join(embedded) or 'None'}\n"
            f"Nested APKs: {', '.join(result['extracted'].get('nested_apks', [])) or 'None'}"
        )
        ai_info = enhance_with_gemini("apk", summary_for_ai, result, db_match=db_match)
    else:
        ai_info = {"ai_used": False, "mode": "rules_only", "note": "Local static APK inspection only."}

    user = _current_user()
    scan_id = save_scan(
        "apk",
        f"{filename} ({result['extracted'].get('size_kb', 0)} KB)",
        result,
        ai_info,
        user_id=user["id"] if user else None,
    )

    return jsonify(
        {
            "id": scan_id,
            "type": "apk",
            "result": result,
            "scam_db_match": db_match,
            "ai": ai_info,
            "disclaimer": "Static metadata & permission inspection only — CYBER NOVA never executes uploaded APK files.",
        }
    )


@app.route("/api/analyze/image", methods=["POST"])
def api_analyze_image():
    if not _check_rate_limit("analyze_image", limit=15, window_sec=60):
        return _rate_limited_response()
    if "file" not in request.files:
        return jsonify({"error": "No screenshot or image uploaded."}), 400
    uploaded = request.files["file"]
    filename = os.path.basename((uploaded.filename or "screenshot.png").replace("\\", "/")) or "screenshot.png"
    mime_type = (uploaded.mimetype or "image/png").strip().lower()
    if mime_type == "image/jpg":
        mime_type = "image/jpeg"
    if mime_type not in ALLOWED_IMAGE_TYPES:
        return jsonify({"error": "Unsupported image type. Upload a PNG, JPG, or WebP screenshot."}), 400

    data = uploaded.read(MAX_IMAGE_BYTES + 1)
    if not data:
        return jsonify({"error": "Uploaded image is empty."}), 400
    if len(data) > MAX_IMAGE_BYTES:
        return jsonify({"error": "Image exceeds the 6 MB safety limit."}), 413
    magic = ALLOWED_IMAGE_TYPES[mime_type]
    if not data.startswith(magic):
        return jsonify({"error": "File contents do not match a valid PNG, JPG, or WebP image."}), 400

    note = str(request.form.get("note", "")).strip()[:600]
    lang = str(request.form.get("lang", "en")).strip().lower()[:2]
    result, ai_info = analyze_image_with_gemini(data, mime_type, filename=filename, user_note=note, lang=lang)

    user = _current_user()
    scan_id = save_scan(
        "image",
        f"{filename} ({round(len(data) / 1024, 1)} KB)",
        result,
        ai_info,
        user_id=user["id"] if user else None,
    )
    return jsonify(
        {
            "id": scan_id,
            "type": "image",
            "result": result,
            "scam_db_match": None,
            "ai": ai_info,
            "disclaimer": "Visual AI check only — CYBER NOVA does not save uploaded screenshots and 'Safe' does not guarantee harmless.",
        }
    )


@app.route("/api/history", methods=["GET"])
def api_history():
    user = _current_user()
    if not user:
        return jsonify({"error": "Sign in required to view your scan history.", "items": []}), 401
    limit = min(int(request.args.get("limit", 50)), 200)
    with get_db() as conn:
        rows = conn.execute(
            """
            SELECT id, scan_type, target_preview, risk_level, score, summary, analysis_mode, created_at
            FROM scans
            WHERE user_id = ?
            ORDER BY id DESC
            LIMIT ?
            """,
            (user["id"], limit),
        ).fetchall()
    return jsonify({"items": [dict(r) for r in rows]})


@app.route("/api/history", methods=["DELETE"])
def api_clear_history():
    user = _current_user()
    if not user:
        return jsonify({"error": "Sign in required to clear scan history."}), 401
    with get_db() as conn:
        conn.execute("DELETE FROM scans WHERE user_id = ?", (user["id"],))
        conn.commit()
    return jsonify({"status": "cleared"})


@app.route("/api/assistant/chat", methods=["POST"])
def api_assistant_chat():
    if not _check_rate_limit("assistant_chat", limit=25, window_sec=60):
        return _rate_limited_response()
    payload = request.get_json(silent=True) or {}
    message = str(payload.get("message", "")).strip()
    history = payload.get("history") if isinstance(payload.get("history"), list) else []
    lang = str(payload.get("lang", "en")).strip().lower()[:2]
    last_scan = payload.get("last_scan") if isinstance(payload.get("last_scan"), dict) else None
    if not message:
        return jsonify({"error": "Please type a question for the AI assistant."}), 400
    if len(message) > 2000:
        return jsonify({"error": "Message is too long (max 2,000 characters)."}), 400
    resp = chat_with_assistant(message, history=history, lang=lang, last_scan=last_scan)
    return jsonify(resp)


@app.route("/api/assistant/ping", methods=["GET"])
def api_assistant_ping():
    """Diagnostic check verifying live Gemini AI latency and any sanitized error."""
    if not _check_rate_limit("assistant_ping", limit=6, window_sec=60):
        return _rate_limited_response()
    t0 = time.monotonic()
    resp = chat_with_assistant("Say hi in 3 words.", history=[], lang="en")
    ms = int((time.monotonic() - t0) * 1000)
    return jsonify(
        {
            "ok": bool(resp.get("ai_used")),
            "model": resp.get("model"),
            "latency_ms": ms,
            "error_detail": resp.get("error_detail"),
        }
    )


@app.route("/api/scam-db", methods=["GET"])
def api_scam_db_list():
    q = (request.args.get("q") or "").strip().lower()
    with get_db() as conn:
        if q:
            rows = conn.execute(
                """
                SELECT id, indicator, category, risk_level, reason, source, reports_count, created_at
                FROM scam_db
                WHERE LOWER(indicator) LIKE ? OR LOWER(reason) LIKE ? OR LOWER(category) LIKE ?
                ORDER BY reports_count DESC, id DESC
                """,
                (f"%{q}%", f"%{q}%", f"%{q}%"),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT id, indicator, category, risk_level, reason, source, reports_count, created_at
                FROM scam_db
                ORDER BY reports_count DESC, id DESC
                """
            ).fetchall()
    return jsonify({"items": [dict(r) for r in rows]})


@app.route("/api/scam-db", methods=["POST"])
def api_scam_db_add():
    if not _check_rate_limit("scam_db_add", limit=20, window_sec=60):
        return _rate_limited_response()
    payload = request.get_json(silent=True) or {}
    indicator = str(payload.get("indicator", "")).strip()
    category = str(payload.get("category", "url")).strip().lower()
    risk_level = str(payload.get("risk_level", "Suspicious")).strip()
    reason = str(payload.get("reason", "")).strip() or "User-reported suspicious indicator."
    source = str(payload.get("source", "Community Report")).strip()[:60]

    if not indicator or len(indicator) < 4:
        return jsonify({"error": "Please enter a valid URL, domain, or QR destination."}), 400
    if category not in ("url", "qr", "website", "message", "apk"):
        category = "url"
    if risk_level not in ("Suspicious", "High Risk"):
        risk_level = "Suspicious"

    key = normalize_url_key(indicator)
    with get_db() as conn:
        existing = conn.execute(
            "SELECT id, reports_count FROM scam_db WHERE normalized_key = ?", (key,)
        ).fetchone()
        if existing:
            conn.execute(
                "UPDATE scam_db SET reports_count = reports_count + 1, risk_level = ? WHERE id = ?",
                (risk_level, existing["id"]),
            )
            conn.commit()
            return jsonify({"id": existing["id"], "updated": True, "reports_count": existing["reports_count"] + 1})

        cur = conn.execute(
            """
            INSERT INTO scam_db
            (indicator, normalized_key, category, risk_level, reason, source, reports_count, created_at)
            VALUES (?, ?, ?, ?, ?, ?, 1, ?)
            """,
            (indicator[:200], key, category, risk_level, reason[:400], source, _now_iso()),
        )
        conn.commit()
        return jsonify({"id": int(cur.lastrowid), "created": True}), 201


@app.route("/api/scam-db/<int:entry_id>", methods=["DELETE"])
def api_scam_db_delete(entry_id: int):
    if not _current_user():
        return jsonify({"error": "Sign in required to remove Scam DB entries."}), 401
    with get_db() as conn:
        conn.execute("DELETE FROM scam_db WHERE id = ?", (entry_id,))
        conn.commit()
    return jsonify({"deleted": entry_id})


@app.route("/api/security/status", methods=["GET"])
def api_security_status():
    return jsonify(
        {
            "rate_limiting": True,
            "security_headers": True,
            "hsts_on_https": True,
            "cors_allowlist": True,
            "session_expiry_days": SESSION_TTL_DAYS,
            "apk_static_only": True,
            "zip_bomb_guard": True,
            "ai_pii_redaction": True,
            "ai_store_disabled": True,
        }
    )


@app.errorhandler(413)
def handle_large_file(_err):
    return jsonify({"error": "APK file is larger than the 20 MB static-inspection limit."}), 413


@app.errorhandler(Exception)
def handle_unexpected_error(err):
    # Ensure /api/* ALWAYS returns valid JSON (never an HTML 500 page)
    if request.path.startswith("/api/"):
        code = getattr(err, "code", 500)
        if not isinstance(code, int):
            code = 500
        return jsonify({"error": "Server encountered an unexpected error. Please try again."}), code
    return err


init_db()

if __name__ == "__main__":
    port = int(os.getenv("PORT", "5000"))
    debug = os.getenv("FLASK_DEBUG", "0") == "1"
    print(f"\n  CYBER NOVA running at http://localhost:{port}")
    status = get_gemini_status()
    if status["configured"]:
        print(f"  Gemini API: ENABLED ({status['decision_model']} + {status['explanation_model']})")
    else:
        print("  Gemini API: NOT CONFIGURED (running local rule-based checks; add GEMINI_API_KEY to .env)")
    app.run(host="127.0.0.1", port=port, debug=debug)
