"""
api.py  -  the platform server.

  * serves the professional web dashboard at  http://127.0.0.1:5000
  * gives the browser extension its /analyze endpoint
  * gives the dashboard its /api/... endpoints

Run:  python -m backend.api
"""
import csv
import io
import hashlib
import ipaddress
import json
import os
import re
import secrets
import smtplib
import ssl
import time
import zipfile
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from urllib.error import URLError
from urllib.parse import quote
from urllib.request import Request, urlopen
from dotenv import load_dotenv

load_dotenv()

from flask import Flask, Response, g, jsonify, request, send_from_directory, session
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.middleware.proxy_fix import ProxyFix

from database import db
from . import engine, findings
from . import ai_service

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WEB = os.path.join(BASE, "frontend", "web")
app = Flask(__name__, static_folder=os.path.join(WEB, "static"), static_url_path="/static")
APP_ENV = os.getenv("APP_ENV", "development").lower()
if APP_ENV == "production" and not os.getenv("SECRET_KEY"):
    raise RuntimeError("Set a strong SECRET_KEY environment variable before public deployment.")
if APP_ENV == "production" and (len(os.getenv("SECRET_KEY", "")) < 32 or os.getenv("SECRET_KEY", "").lower().startswith("generate-")):
    raise RuntimeError("SECRET_KEY must be a unique random value of at least 32 characters.")
if APP_ENV == "production" and not os.getenv("PUBLIC_BASE_URL", "").startswith("https://"):
    raise RuntimeError("Set PUBLIC_BASE_URL to the deployed HTTPS website URL.")
if APP_ENV == "production" and not db.IS_POSTGRES:
    raise RuntimeError("Production mode requires DATABASE_URL pointing to PostgreSQL.")
if APP_ENV == "production" and not os.getenv("SMTP_HOST"):
    raise RuntimeError("Production mode requires SMTP_HOST for account verification and password recovery.")
if APP_ENV == "production" and os.getenv("RATELIMIT_STORAGE_URI", "memory://").startswith("memory://"):
    raise RuntimeError("Production mode requires shared rate-limit storage, such as Redis.")
app.secret_key = os.getenv("SECRET_KEY") or secrets.token_urlsafe(32)
app.config.update(
    MAX_CONTENT_LENGTH=10 * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=APP_ENV == "production",
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
)
if APP_ENV == "production":
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
def _rate_limit_identity():
    return f"account:{g.user_id}" if getattr(g, "user_id", None) else get_remote_address()


limiter = Limiter(key_func=_rate_limit_identity, app=app,
                  default_limits=["300 per day", "60 per hour"],
                  storage_uri=os.getenv("RATELIMIT_STORAGE_URI", "memory://"))
DUMMY_PASSWORD_HASH = generate_password_hash("SignalTrace-invalid-login-dummy", method="scrypt")
REQUIRE_EMAIL_VERIFICATION = os.getenv("REQUIRE_EMAIL_VERIFICATION", "true" if APP_ENV == "production" else "false").lower() == "true"
if APP_ENV == "production":
    REQUIRE_EMAIL_VERIFICATION = True
db.init_db()


@app.after_request
def add_cors(resp):
    origin = request.headers.get("Origin", "")
    allowed = {x.strip().rstrip("/") for x in os.getenv("CORS_ALLOWED_ORIGINS", "").split(",") if x.strip()}
    public_url = os.getenv("PUBLIC_BASE_URL", "").rstrip("/")
    if public_url:
        allowed.add(public_url)
    extension_origin = os.getenv("EXTENSION_ORIGIN", "").rstrip("/")
    if extension_origin:
        allowed.add(extension_origin)
    if origin.rstrip("/") in allowed:
        resp.headers["Access-Control-Allow-Origin"] = origin
        resp.headers["Vary"] = "Origin"
        resp.headers["Access-Control-Allow-Headers"] = "Authorization, Content-Type, X-CSRF-Token"
        resp.headers["Access-Control-Allow-Methods"] = "GET, POST, DELETE, OPTIONS"
    return resp


@app.after_request
def security_headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    resp.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    resp.headers.setdefault("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'")
    if request.path.startswith("/api/") or request.path in {"/", "/privacy", "/terms"}:
        resp.headers["Cache-Control"] = "no-store"
    if APP_ENV == "production":
        resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
    return resp


@app.errorhandler(413)
def request_too_large(_error):
    return jsonify({"error": "The request is too large. Keep uploads under 10 MB."}), 413


@app.errorhandler(429)
def request_rate_limited(_error):
    return jsonify({"error": "Too many requests. Wait a little and try again."}), 429


PUBLIC_ENDPOINTS = {"home", "privacy_page", "health", "csrf_token", "auth_register", "auth_verify", "auth_login", "auth_forgot", "auth_reset", "auth_resend_verification"}


@app.before_request
def authenticate_and_check_csrf():
    g.user_id = None
    g.auth_method = None
    session_id = session.get("user_id")
    if session_id:
        user = db.get_user(session_id)
        if user and user["verified"] and int(session.get("session_version", -1)) == int(user["session_version"]):
            g.user_id, g.auth_method = int(user["id"]), "session"
        else:
            session.clear()
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        token = auth[7:].strip()
        token_user = db.extension_user(hashlib.sha256(token.encode()).hexdigest()) if token else None
        if token_user:
            g.user_id, g.auth_method = token_user, "extension"
    if request.method == "OPTIONS":
        return ("", 204)
    if g.auth_method == "extension" and request.path not in {
        "/analyze", "/api/analyze/text", "/api/auth/extension/check", "/health", "/api/health"
    }:
        return jsonify({"error": "This extension key can only submit email analysis."}), 403
    if request.endpoint and request.endpoint not in PUBLIC_ENDPOINTS and request.path.startswith(("/api/", "/analyze", "/analyze_eml", "/scan", "/scans")) and not g.user_id:
        return jsonify({"error": "Sign in is required."}), 401
    if request.method in {"POST", "PUT", "PATCH", "DELETE"} and g.auth_method != "extension":
        expected = session.get("csrf_token", "")
        supplied = request.headers.get("X-CSRF-Token", "")
        if not expected or not supplied or not secrets.compare_digest(expected, supplied):
            return jsonify({"error": "Your session expired. Refresh the page and try again."}), 403


def _token_hash(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _json_object():
    value = request.get_json(silent=True)
    return value if isinstance(value, dict) else {}


def _send_auth_email(address, subject, link):
    host = os.getenv("SMTP_HOST")
    if not host:
        if APP_ENV == "production":
            return False
        app.logger.warning("Development-only account link for %s: %s", address, link)
        return True
    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = os.getenv("SMTP_FROM", os.getenv("SMTP_USERNAME", "signaltrace@localhost"))
    message["To"] = address
    message.set_content("Use this one-time SignalTrace link. It expires soon:\n\n" + link + "\n\nIf you did not request this, ignore this email.")
    try:
        port = int(os.getenv("SMTP_PORT", "587"))
        if port == 465:
            server_context = smtplib.SMTP_SSL(host, port, timeout=10, context=ssl.create_default_context())
        else:
            server_context = smtplib.SMTP(host, port, timeout=10)
        with server_context as server:
            if port != 465:
                server.starttls(context=ssl.create_default_context())
            username, password = os.getenv("SMTP_USERNAME"), os.getenv("SMTP_PASSWORD")
            if username and password:
                server.login(username, password)
            server.send_message(message)
        return True
    except (OSError, smtplib.SMTPException):
        app.logger.exception("Unable to send account email")
        return False


def _new_auth_link(user_id, purpose, minutes):
    token = secrets.token_urlsafe(32)
    expires = (datetime.now(timezone.utc) + timedelta(minutes=minutes)).isoformat()
    db.create_auth_token(user_id, _token_hash(token), purpose, expires)
    base = os.getenv("PUBLIC_BASE_URL", request.url_root.rstrip("/"))
    return base.rstrip("/") + "/?" + ("verify" if purpose == "verify" else "reset") + "=" + quote(token)


def _save(result):
    result["db_id"] = db.save_result(result, g.user_id)
    result["status"], result["notes"] = "New", ""
    result["review"] = findings.review(result)
    return result


# ------------------------------------------------------------------ web pages
@app.route("/")
def home():
    build = os.path.join(WEB, "build")
    if os.path.isfile(os.path.join(build, "index.html")):
        return send_from_directory(build, "index.html")
    return jsonify({"error": "React dashboard has not been built. Run npm run build in frontend/."}), 503


@app.route("/assets/<path:filename>")
def react_assets(filename):
    return send_from_directory(os.path.join(WEB, "build", "assets"), filename)


@app.route("/manifest.webmanifest")
def pwa_manifest():
    return send_from_directory(os.path.join(WEB, "build"), "manifest.webmanifest")


@app.route("/sw.js")
def pwa_service_worker():
    response = send_from_directory(os.path.join(WEB, "build"), "sw.js")
    response.headers["Cache-Control"] = "no-cache"
    return response


@app.route("/icon.svg")
def pwa_icon():
    return send_from_directory(os.path.join(WEB, "build"), "icon.svg")


@app.route("/privacy")
def privacy_page():
    return send_from_directory(os.path.join(WEB, "build"), "index.html")


@app.route("/terms")
def terms_page():
    return send_from_directory(os.path.join(WEB, "build"), "index.html")


@app.route("/downloads")
def downloads_page():
    return send_from_directory(WEB, "downloads.html")


@app.route("/downloads/signaltrace-extension.zip")
def download_extension():
    """Build a deployment-configured extension archive for manual installation."""
    extension_dir = os.path.join(BASE, "extension")
    public_url = os.getenv("PUBLIC_BASE_URL", "http://127.0.0.1:5000").rstrip("/")
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as bundle:
        for name in ("background.js", "banner.css", "content.js", "popup.html", "popup.js"):
            with open(os.path.join(extension_dir, name), "rb") as source:
                contents = source.read()
            if name in {"background.js", "content.js", "popup.js"}:
                contents = contents.replace(b"http://127.0.0.1:5000", public_url.encode("utf-8"))
            bundle.writestr(f"signaltrace-extension/{name}", contents)
        manifest_path = os.path.join(extension_dir, "manifest.json")
        with open(manifest_path, "r", encoding="utf-8") as source:
            manifest = json.load(source)
        from urllib.parse import urlparse
        parsed = urlparse(public_url)
        api_origin = f"{parsed.scheme}://{parsed.netloc}/*"
        manifest["host_permissions"] = [permission for permission in manifest.get("host_permissions", [])
                                         if not permission.startswith(("http://localhost:", "http://127.0.0.1:"))]
        if api_origin not in manifest["host_permissions"]:
            manifest["host_permissions"].append(api_origin)
        bundle.writestr("signaltrace-extension/manifest.json", json.dumps(manifest, indent=2) + "\n")
        bundle.writestr("signaltrace-extension/INSTALL.txt", "SignalTrace Email Forensics — manual installation\n\n1. Extract this ZIP file.\n2. Open chrome://extensions (or edge://extensions).\n3. Turn on Developer mode and choose Load unpacked.\n4. Select the signaltrace-extension folder.\n5. Sign in to SignalTrace, open Settings, create an extension key, then connect it in the extension popup.\n\nOnly scan messages you are authorised to analyse. This extension sends message text to the configured SignalTrace server after you click Scan.\n")
    archive.seek(0)
    response = Response(archive.getvalue(), mimetype="application/zip")
    response.headers["Content-Disposition"] = 'attachment; filename="signaltrace-extension.zip"'
    response.headers["Cache-Control"] = "no-store"
    return response


@app.route("/api/csrf")
def csrf_token():
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return jsonify({"csrf_token": token})


@app.route("/api/auth/me")
def auth_me():
    user = db.get_user(g.user_id) if g.user_id else None
    if not user:
        return jsonify({"error": "Sign in is required."}), 401
    return jsonify({"id": user["id"], "email": user["email"], "display_name": user["display_name"], "created_at": user["created_at"]})


@app.route("/api/auth/profile", methods=["GET", "PATCH"])
def auth_profile():
    if g.auth_method != "session":
        return jsonify({"error": "Sign in to manage your profile."}), 403
    if request.method == "GET":
        return auth_me()
    data = _json_object()
    display_name = data.get("display_name", "")
    if not isinstance(display_name, str):
        return jsonify({"error": "Your display name must be text."}), 400
    display_name = " ".join(display_name.split())
    if not 2 <= len(display_name) <= 60:
        return jsonify({"error": "Enter a display name between 2 and 60 characters."}), 400
    updated = db.update_user_profile(g.user_id, display_name)
    return jsonify({"id": updated["id"], "email": updated["email"], "display_name": updated["display_name"], "created_at": updated["created_at"]})


@app.route("/api/auth/password", methods=["POST"])
@limiter.limit("5 per hour")
def change_password():
    if g.auth_method != "session":
        return jsonify({"error": "Sign in to change your password."}), 403
    data = _json_object()
    current, new = data.get("current_password", ""), data.get("new_password", "")
    if not isinstance(current, str) or not isinstance(new, str) or len(current) > 128 or not 12 <= len(new) <= 128:
        return jsonify({"error": "Enter your current password and a new password of at least 12 characters."}), 400
    user = db.get_user_by_email(db.get_user(g.user_id)["email"])
    if not user or not check_password_hash(user["password_hash"], current):
        return jsonify({"error": "Your current password is incorrect."}), 403
    db.set_user_password(g.user_id, generate_password_hash(new, method="scrypt"))
    session.clear()
    return jsonify({"message": "Password changed. Your active sessions and extension keys were revoked; sign in again."})


@app.route("/api/auth/export")
@limiter.limit("3 per hour")
def export_account_data():
    if g.auth_method != "session":
        return jsonify({"error": "Sign in to export your account data."}), 403
    user = db.get_user(g.user_id)
    rows = db.list_scans(user_id=g.user_id, limit=100000)
    cases = [db.get_result(row["id"], g.user_id) for row in rows]
    response = jsonify({"account": {"email": user["email"], "display_name": user["display_name"], "created_at": user["created_at"]}, "cases": cases})
    response.headers["Content-Disposition"] = "attachment; filename=signaltrace-account-export.json"
    return response


@app.route("/api/auth/register", methods=["POST"])
@limiter.limit("5 per hour")
def auth_register():
    data = _json_object()
    email_value, password_value = data.get("email", ""), data.get("password", "")
    display_value = data.get("display_name", "")
    if not isinstance(email_value, str) or not isinstance(password_value, str) or not isinstance(display_value, str):
        return jsonify({"error": "Name, email, and password must be text."}), 400
    email = email_value.strip().lower()
    password = password_value
    display_name = " ".join(display_value.split())
    if not 2 <= len(display_name) <= 60:
        return jsonify({"error": "Enter a name between 2 and 60 characters."}), 400
    if len(email) > 254 or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
        return jsonify({"error": "Enter a valid email address."}), 400
    if len(password) < 12 or len(password) > 128:
        return jsonify({"error": "Use a password between 12 and 128 characters."}), 400
    if REQUIRE_EMAIL_VERIFICATION and not os.getenv("SMTP_HOST"):
        return jsonify({"error": "Account email delivery is not configured yet. Contact the site administrator."}), 503
    user_id = db.create_user(email, generate_password_hash(password, method="scrypt"), verified=not REQUIRE_EMAIL_VERIFICATION, display_name=display_name)
    if not user_id:
        return jsonify({"message": "If the address is available, check your inbox for the next step."}), 202
    if REQUIRE_EMAIL_VERIFICATION:
        link = _new_auth_link(user_id, "verify", 24 * 60)
        _send_auth_email(email, "Verify your SignalTrace account", link)
        return jsonify({"message": "If the address is available, check your inbox for the next step."}), 202
    session.clear()
    session["user_id"], session["session_version"], session["csrf_token"], session.permanent = user_id, 0, secrets.token_urlsafe(32), True
    return jsonify({"message": "Account created.", "user": {"id": user_id, "email": email, "display_name": display_name}}), 201


@app.route("/api/auth/verify", methods=["POST"])
@limiter.limit("10 per hour")
def auth_verify():
    token = str(_json_object().get("token", ""))
    user_id = db.consume_auth_token(_token_hash(token), "verify") if token else None
    if not user_id:
        return jsonify({"error": "This verification link is invalid or expired."}), 400
    db.set_user_verified(user_id)
    return jsonify({"message": "Email verified. You can now sign in."})


@app.route("/api/auth/resend-verification", methods=["POST"])
@limiter.limit("3 per hour")
def auth_resend_verification():
    email_value = _json_object().get("email", "")
    email = email_value.strip().lower() if isinstance(email_value, str) else ""
    user = db.get_user_by_email(email) if email and len(email) <= 254 else None
    if user and not user["verified"]:
        token = _new_auth_link(user["id"], "verify", 24 * 60)
        _send_auth_email(email, "Verify your SignalTrace account", token)
    return jsonify({"message": "If the account needs verification, a new link will be sent."})


@app.route("/api/auth/login", methods=["POST"])
@limiter.limit("10 per minute")
def auth_login():
    data = _json_object()
    email_value, password_value = data.get("email", ""), data.get("password", "")
    if not isinstance(email_value, str) or not isinstance(password_value, str) or len(email_value) > 254 or len(password_value) > 128:
        return jsonify({"error": "Email or password is incorrect."}), 401
    email, password = email_value.strip().lower(), password_value
    user = db.get_user_by_email(email)
    password_ok = check_password_hash(user["password_hash"] if user else DUMMY_PASSWORD_HASH, password)
    if not user or not password_ok:
        return jsonify({"error": "Email or password is incorrect."}), 401
    if not user["verified"]:
        return jsonify({"error": "Email or password is incorrect."}), 401
    session.clear()
    session["user_id"], session["session_version"], session["csrf_token"], session.permanent = user["id"], user["session_version"], secrets.token_urlsafe(32), True
    return jsonify({"message": "Signed in.", "user": {"id": user["id"], "email": user["email"]}})


@app.route("/api/auth/logout", methods=["POST"])
def auth_logout():
    session.clear()
    return jsonify({"message": "Signed out."})


@app.route("/api/auth/forgot", methods=["POST"])
@limiter.limit("5 per hour")
def auth_forgot():
    email_value = _json_object().get("email", "")
    email = email_value.strip().lower() if isinstance(email_value, str) else ""
    user = db.get_user_by_email(email) if email and len(email) <= 254 else None
    if user and user["verified"]:
        link = _new_auth_link(user["id"], "reset", 30)
        _send_auth_email(email, "Reset your SignalTrace password", link)
    return jsonify({"message": "If the account exists, password-reset instructions have been sent."})


@app.route("/api/auth/reset", methods=["POST"])
@limiter.limit("10 per hour")
def auth_reset():
    data = _json_object()
    token_value, password_value = data.get("token", ""), data.get("password", "")
    if not isinstance(token_value, str) or not isinstance(password_value, str):
        return jsonify({"error": "The reset link or password is invalid."}), 400
    token, password = token_value, password_value
    if len(password) < 12 or len(password) > 128:
        return jsonify({"error": "Use a password between 12 and 128 characters."}), 400
    user_id = db.consume_auth_token(_token_hash(token), "reset") if token else None
    if not user_id:
        return jsonify({"error": "This reset link is invalid or expired."}), 400
    db.set_user_password(user_id, generate_password_hash(password, method="scrypt"))
    return jsonify({"message": "Password changed. Sign in with your new password."})


@app.route("/api/auth/extension-token", methods=["GET", "POST"])
def extension_token():
    if g.auth_method != "session":
        return jsonify({"error": "Use the signed-in website to manage extension access."}), 403
    if request.method == "GET":
        return jsonify(db.list_extension_tokens(g.user_id))
    active = db.list_extension_tokens(g.user_id)
    if len(active) >= 5:
        return jsonify({"error": "Revoke an unused extension key before creating another."}), 400
    token = "stx_" + secrets.token_urlsafe(36)
    db.create_extension_token(g.user_id, _token_hash(token), token[:12])
    return jsonify({"token": token, "message": "Copy this key now. It will not be shown again."}), 201


@app.route("/api/auth/extension/check")
def extension_check():
    if g.auth_method != "extension":
        return jsonify({"error": "Extension key is invalid or revoked."}), 401
    user = db.get_user(g.user_id)
    return jsonify({"ok": True, "email": user["email"] if user else ""})


@app.route("/api/auth/extension-token/<int:token_id>", methods=["DELETE"])
def revoke_extension_token(token_id):
    if g.auth_method != "session":
        return jsonify({"error": "Use the signed-in website to manage extension access."}), 403
    if not db.revoke_extension_token(token_id, g.user_id):
        return jsonify({"error": "Extension key not found."}), 404
    return jsonify({"message": "Extension key revoked."})


@app.route("/api/auth/account", methods=["DELETE"])
def delete_account():
    if g.auth_method != "session":
        return jsonify({"error": "Sign in to the website to delete this account."}), 403
    data = _json_object()
    email, password = data.get("email", ""), data.get("password", "")
    if not isinstance(email, str) or not isinstance(password, str) or len(email) > 254 or len(password) > 128:
        return jsonify({"error": "Confirm your account email and password to delete the account."}), 403
    user = db.get_user_by_email(email.strip().lower())
    if not user or user["id"] != g.user_id or not check_password_hash(user["password_hash"], password):
        return jsonify({"error": "Confirm your account email and password to delete the account."}), 403
    db.delete_user(g.user_id)
    session.clear()
    return jsonify({"message": "Account and its cases were deleted."})


@app.route("/health")
@app.route("/api/health")
def health():
    return jsonify({"status": "ok", "ai": ai_service.status(),
                    "scans": len(db.list_scans(user_id=g.user_id, limit=100000)) if g.user_id else None})


@app.route("/api/ai/status")
def ai_status():
    return jsonify(ai_service.status())


@app.route("/health/live")
def health_live():
    return jsonify({"status": "alive"})


@app.route("/health/ready")
def health_ready():
    try:
        db.check_connection()
    except Exception:
        app.logger.exception("Readiness check failed")
        return jsonify({"status": "not_ready", "database": "unavailable"}), 503
    return jsonify({"status": "ready", "database": "connected", "ai": ai_service.status()})


# --------------------------------------------------- analysis (extension + web)
@app.route("/analyze", methods=["POST", "OPTIONS"])
@app.route("/api/analyze/text", methods=["POST", "OPTIONS"])
@limiter.limit("30 per minute")
def analyze_text():
    """JSON in: sender_name, sender_email, subject, body, links[{text,href}]"""
    if request.method == "OPTIONS":
        return ("", 204)
    d = request.get_json(silent=True)
    if not isinstance(d, dict):
        return jsonify({"error": "Send a JSON object with the email fields."}), 400
    for key, maximum in (("sender_name", 300), ("sender_email", 320), ("subject", 500), ("body", 100_000)):
        if d.get(key) is not None and not isinstance(d.get(key), str):
            return jsonify({"error": f"The {key.replace('_', ' ')} field must be text."}), 400
        if len(d.get(key, "")) > maximum:
            return jsonify({"error": f"The {key.replace('_', ' ')} field is too long."}), 400
    links = d.get("links", [])
    if isinstance(links, str):
        links = [l.strip() for l in links.splitlines() if l.strip()]
    if not isinstance(links, list) or len(links) > 100:
        return jsonify({"error": "Include no more than 100 links."}), 400
    clean_links = []
    for link in links:
        if isinstance(link, str):
            link = {"href": link, "text": ""}
        if not isinstance(link, dict) or len(str(link.get("href", ""))) > 2048 or len(str(link.get("text", ""))) > 500:
            return jsonify({"error": "One of the supplied links is invalid or too long."}), 400
        clean_links.append({"href": str(link.get("href", "")), "text": str(link.get("text", ""))})
    if d.get("ai_consent") is not True:
        return jsonify({"error": "Confirm that this email may be processed by the local AI model."}), 400
    try:
        result = engine.analyze_fields(
        sender_name=d.get("sender_name", ""), sender_email=d.get("sender_email", ""),
        subject=d.get("subject", ""), body=d.get("body", ""),
        links=clean_links, source=str(d.get("client", "manual entry"))[:80], ai_consent=True)
    except RuntimeError as exc:
        return jsonify({"error": str(exc)}), 503
    return jsonify(_save(result))


@app.route("/analyze_eml", methods=["POST"])
@app.route("/api/analyze/eml", methods=["POST"])
@limiter.limit("20 per minute")
def analyze_eml():
    """Upload one or more .eml files (form field name: file)."""
    files = request.files.getlist("file")
    if not files:
        return jsonify({"error": "No file received"}), 400
    if len(files) > 10:
        return jsonify({"error": "Upload no more than 10 email files per request."}), 400
    if any(not f.filename or not f.filename.lower().endswith(".eml") for f in files):
        return jsonify({"error": "Upload email files with the .eml extension."}), 400
    if request.form.get("ai_consent") != "on":
        return jsonify({"error": "Confirm local AI processing before uploading email files."}), 400
    try:
        out = []
        for f in files:
            raw_email = f.read()
            if not raw_email.strip():
                return jsonify({"error": "The selected .eml file is empty."}), 400
            source = f"upload: {os.path.basename(f.filename)}"
            out.append(_save(engine.analyze_eml_bytes(raw_email, source, ai_consent=True)))
    except RuntimeError as exc:
        return jsonify({"error": str(exc)}), 503
    return jsonify(out if len(out) > 1 else out[0])


@app.route("/api/analyze/raw", methods=["POST"])
@limiter.limit("20 per minute")
def analyze_raw():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Send the email source in a JSON object."}), 400
    raw = str(payload.get("raw", ""))
    if not raw.strip():
        return jsonify({"error": "Paste the raw email source first"}), 400
    if len(raw) > 5_000_000:
        return jsonify({"error": "The pasted email source is too large."}), 400
    if payload.get("ai_consent") is not True:
        return jsonify({"error": "Confirm local AI processing before submitting email source."}), 400
    try:
        return jsonify(_save(engine.analyze_eml_bytes(raw.encode("utf-8", "ignore"), "pasted raw source", ai_consent=True)))
    except RuntimeError as exc:
        return jsonify({"error": str(exc)}), 503


@app.route("/api/samples/scan", methods=["POST"])
def scan_samples():
    folder = os.path.join(BASE, "samples")
    if not os.path.isdir(folder) or not any(f.endswith(".eml") for f in os.listdir(folder)):
        from . import make_samples  # noqa: F401  (creates the demo emails when imported)
    ids = []
    for fn in sorted(os.listdir(folder)):
        if fn.endswith(".eml"):
            with open(os.path.join(folder, fn), "rb") as f:
                ids.append(_save(engine.analyze_eml_bytes(f.read(), f"sample: {fn}", ai_consent=True))["db_id"])
    return jsonify({"scanned": len(ids), "ids": ids})


@app.route("/api/demo/seed", methods=["POST"])
def demo_seed():
    from . import demo_seed
    return jsonify({"added": demo_seed.seed(user_id=g.user_id)})


@app.route("/api/demo/clear", methods=["POST"])
def demo_clear():
    db.clear_demo(g.user_id)
    return jsonify({"ok": True})


# ------------------------------------------------------------------- dashboard
@app.route("/api/stats")
def stats():
    return jsonify(db.stats(g.user_id))


@app.route("/api/scans")
@app.route("/scans")
def scans():
    try:
        limit = max(1, min(int(request.args.get("limit", 500)), 500))
    except (TypeError, ValueError):
        limit = 500
    level = request.args.get("level") or None
    status = request.args.get("status") or None
    if level not in {None, "High", "Medium", "Low", "Info"}:
        level = None
    if status not in {None, *db.STATUSES}:
        status = None
    search = (request.args.get("q") or "")[:200] or None
    return jsonify(db.list_scans(user_id=g.user_id, level=level, q=search,
                                 status=status,
                                 limit=limit))


@app.route("/api/scan/<int:db_id>")
@app.route("/scan/<int:db_id>")
def scan(db_id):
    r = db.get_result(db_id, g.user_id)
    if r:
        r["review"] = findings.review(r)
    return (jsonify(r), 200) if r else (jsonify({"error": "Case not found"}), 404)


@app.route("/api/scan/<int:db_id>/related")
def related(db_id):
    if not db.get_result(db_id, g.user_id):
        return jsonify({"error": "Case not found"}), 404
    return jsonify(db.related_cases(db_id, g.user_id))


@app.route("/api/geoip", methods=["POST"])
def geoip_lookup():
    """Optional analyst-triggered approximate geolocation for a public origin IP."""
    value = (request.get_json(force=True, silent=True) or {}).get("ip", "")
    try:
        address = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return jsonify({"error": "Enter a valid IP address."}), 400
    if not address.is_global:
        return jsonify({"error": "Only public IP addresses can be looked up."}), 400
    req = Request("https://ipwho.is/" + quote(str(address)), headers={"User-Agent": "SignalTrace-EmailForensics/1.1"})
    try:
        with urlopen(req, timeout=5) as response:
            data = json.loads(response.read(256_000).decode("utf-8"))
    except (URLError, TimeoutError, OSError, json.JSONDecodeError):
        return jsonify({"error": "The location service could not be reached. Try again later."}), 502
    if not data.get("success"):
        return jsonify({"error": data.get("message", "No location result was returned for this IP.")}), 404
    connection = data.get("connection") or {}
    return jsonify({"ip": str(address), "city": data.get("city"), "region": data.get("region"),
                    "country": data.get("country"), "latitude": data.get("latitude"),
                    "longitude": data.get("longitude"), "isp": connection.get("isp"),
                    "asn": connection.get("asn"), "source": "ipwho.is"})


@app.route("/api/scan/<int:db_id>/update", methods=["POST"])
def update_scan(db_id):
    d = request.get_json(silent=True)
    if not isinstance(d, dict):
        return jsonify({"error": "Send case updates as a JSON object."}), 400
    if "status" in d and d["status"] not in db.STATUSES:
        return jsonify({"error": "Choose a valid case status."}), 400
    if "notes" in d and (not isinstance(d["notes"], str) or len(d["notes"]) > 2000):
        return jsonify({"error": "Case notes must be text and are limited to 2,000 characters."}), 400
    if not db.get_result(db_id, g.user_id):
        return jsonify({"error": "Case not found"}), 404
    db.update_case(db_id, g.user_id, status=d.get("status"), notes=d.get("notes"))
    return jsonify({"ok": True})


@app.route("/api/scan/<int:db_id>/report.pdf")
def report_pdf(db_id):
    r = db.get_result(db_id, g.user_id)
    if not r:
        return jsonify({"error": "Case not found"}), 404
    try:
        from . import report
        pdf = report.build_pdf(r)
    except ImportError:
        return jsonify({"error": "Install fpdf2 first:  pip install fpdf2"}), 501
    return Response(pdf, mimetype="application/pdf",
                    headers={"Content-Disposition": f"attachment; filename={r['case_id']}.pdf"})


@app.route("/api/scan/<int:db_id>/evidence.json")
def evidence_json(db_id):
    r = db.get_result(db_id, g.user_id)
    if not r:
        return jsonify({"error": "Case not found"}), 404
    resp = jsonify(r)
    resp.headers["Content-Disposition"] = f"attachment; filename={r['case_id']}.json"
    return resp


@app.route("/api/iocs")
def iocs():
    return jsonify(db.iocs(g.user_id))


@app.route("/api/iocs.csv")
def iocs_csv():
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["type", "indicator", "times_seen", "context"])
    for kind, items in db.iocs(g.user_id).items():
        for e in items:
            w.writerow([kind, e["value"], e["count"], e["info"]])
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=iocs.csv"})


@app.route("/api/clear", methods=["POST"])
def clear():
    db.clear_all(g.user_id)
    return jsonify({"ok": True})


if __name__ == "__main__":
    print("\n  Platform running  ->  open http://127.0.0.1:5000 in your browser\n")
    app.run(host="127.0.0.1", port=5000, debug=False)
