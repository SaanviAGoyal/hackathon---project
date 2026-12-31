import json
import os
import re
import secrets
import time
from collections import defaultdict
from functools import wraps
from pathlib import Path
from flask import jsonify, request, send_from_directory, session

from app import app, BASE, DEMO_WEBSITE_ID
from keys import hash_api_key, register_website, verify_api_key

try:
    import api as security_api
except Exception:
    security_api = None

secret = os.environ.get("FLASK_SECRET_KEY")
if not secret:
    raise RuntimeError("Set FLASK_SECRET_KEY before starting main.py.")
app.secret_key = secret

app.config.update(
    MAX_CONTENT_LENGTH=1 * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
)

SETTINGS_FILE = Path(BASE) / "siteshield_settings.json"
DEFAULT_SETTINGS = {
    "site_name": DEMO_WEBSITE_ID,
    "mode": "enforce",  # "enforce" | "monitor"
    "block_sqli": True,
    "block_xss": True,
    "block_path_traversal": True,
    "ml_threshold": 6.0,
}

_RATE = defaultdict(list)
_SITE_META = {DEMO_WEBSITE_ID: DEMO_WEBSITE_ID}

PAGES = {
    "/register.html": "register.html",
    "/login.html": "login.html",
    "/dashboard.html": "dashboard.html",
}


def _limited(key: str, limit: int, window: int = 60) -> bool:
    now = time.time()
    hits = [t for t in _RATE[key] if now - t < window]
    _RATE[key] = hits
    if len(hits) >= limit:
        return True
    hits.append(now)
    return False


def _load_all_settings() -> dict:
    if not SETTINGS_FILE.is_file():
        return {}
    try:
        data = json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_all_settings(data: dict) -> None:
    tmp = SETTINGS_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    tmp.replace(SETTINGS_FILE)


def _get_site_settings(website_id: str) -> dict:
    all_cfg = _load_all_settings()
    merged = dict(DEFAULT_SETTINGS)
    merged["site_name"] = _SITE_META.get(website_id, website_id)
    if isinstance(all_cfg.get(website_id), dict):
        merged.update(all_cfg[website_id])
    return merged


# Give the analyser access to each website's saved settings
if security_api:
    security_api.SETTINGS_PROVIDER = _get_site_settings


def _sync_ml_threshold(website_id: str, threshold: float) -> None:
    if security_api and hasattr(security_api, "set_ml_threshold"):
        try:
            security_api.set_ml_threshold(website_id, float(threshold))
        except Exception:
            pass


def _add_route_if_missing(rule: str, endpoint: str, fn, methods=("GET",)):
    # The same address can have separate GET and POST routes
    if not any(r.rule == rule and set(methods) & r.methods
               for r in app.url_map.iter_rules()):
        app.add_url_rule(rule, endpoint=endpoint, view_func=fn, methods=list(methods))


def _require_auth(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("website_id"):
            return jsonify({"error": "Authentication required."}), 401
        return fn(*args, **kwargs)

    return wrapper


@app.before_request
def main_guard():
    ip = request.remote_addr or "unknown"
    if request.path in ("/api/login", "/api/register") and request.method == "POST":
        if _limited(f"auth:{ip}", 10):
            return jsonify({"detail": "Too many attempts. Try again shortly."}), 429
    elif request.path.startswith("/api/") and _limited(f"api:{ip}", 120):
        return jsonify({"error": "Rate limit exceeded."}), 429


@app.after_request
def security_headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    return resp


def serve_page():
    filename = PAGES[request.path]
    path = Path(BASE) / filename
    if not path.is_file():
        return jsonify({"error": f"{filename} not found."}), 404
    return send_from_directory(BASE, filename)


def api_register():
    data = request.get_json(silent=True) or {}
    website_id = str(data.get("website_id") or "").strip().lower()
    site_name = str(data.get("site_name") or website_id).strip()

    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{1,62}", website_id):
        return jsonify({"error": "Website ID must use lowercase letters, numbers, - or _."}), 400
    if not site_name or len(site_name) > 100:
        return jsonify({"error": "Website name is required (max 100 chars)."}), 400

    raw_key = f"ss_live_{secrets.token_urlsafe(24)}"
    try:
        register_website(website_id, hash_api_key(raw_key))
    except Exception:
        return jsonify({"error": "Could not register website."}), 400

    _SITE_META[website_id] = site_name
    all_cfg = _load_all_settings()
    cfg = dict(DEFAULT_SETTINGS)
    cfg["site_name"] = site_name
    all_cfg[website_id] = cfg
    _save_all_settings(all_cfg)

    return jsonify({
        "ok": True,
        "website_id": website_id,
        "site_name": site_name,
        "api_key": raw_key,
    }), 201


def api_login():
    data = request.get_json(silent=True) or {}
    website_id = str(data.get("website_id") or DEMO_WEBSITE_ID).strip()
    requested_name = str(data.get("site_name") or "").strip()
    api_key = str(
        request.headers.get("X-SiteShield-Key")
        or request.headers.get("X-API-Key")
        or data.get("api_key")
        or ""
    ).strip()

    if not website_id or not api_key:
        return jsonify({"detail": "Website ID and API key are required."}), 401

    try:
        valid = bool(verify_api_key(website_id, api_key))
    except Exception:
        valid = False

    if not valid:
        return jsonify({"detail": "Wrong API key or website ID."}), 401

    cfg = _get_site_settings(website_id)
    site_name = requested_name or cfg.get("site_name") or website_id

    if requested_name:
        all_cfg = _load_all_settings()
        cfg["site_name"] = site_name
        all_cfg[website_id] = cfg
        _save_all_settings(all_cfg)

    session.clear()
    session["website_id"] = website_id
    session["site_name"] = site_name

    return jsonify({"ok": True, "website_id": website_id, "site_name": site_name}), 200


def api_logout():
    session.clear()
    return jsonify({"ok": True}), 200


def api_session():
    website_id = session.get("website_id")
    if not website_id:
        return jsonify({"authenticated": False}), 401
    cfg = _get_site_settings(website_id)
    return jsonify({
        "authenticated": True,
        "website_id": website_id,
        "site_name": session.get("site_name") or cfg.get("site_name") or website_id,
    }), 200


@_require_auth
def api_settings_get():
    website_id = session["website_id"]
    return jsonify({"website_id": website_id, "settings": _get_site_settings(website_id)}), 200


@_require_auth
def api_settings_save():
    website_id = session["website_id"]
    data = request.get_json(silent=True) or {}
    current = _get_site_settings(website_id)

    mode = str(data.get("mode", current["mode"])).strip().lower()
    if mode not in ("enforce", "monitor"):
        return jsonify({"error": "Mode must be enforce or monitor."}), 400

    try:
        threshold = float(data.get("ml_threshold", current["ml_threshold"]))
    except (TypeError, ValueError):
        return jsonify({"error": "ML threshold must be a number."}), 400
    if not (0.0 <= threshold <= 10.0):
        return jsonify({"error": "ML threshold must be between 0 and 10."}), 400

    site_name = str(data.get("site_name", current["site_name"])).strip() or website_id
    updated = {
        "site_name": site_name[:100],
        "mode": mode,
        "block_sqli": bool(data.get("block_sqli", current["block_sqli"])),
        "block_xss": bool(data.get("block_xss", current["block_xss"])),
        "block_path_traversal": bool(data.get("block_path_traversal", current["block_path_traversal"])),
        "ml_threshold": round(threshold, 1),
    }

    all_cfg = _load_all_settings()
    all_cfg[website_id] = updated
    _save_all_settings(all_cfg)
    session["site_name"] = updated["site_name"]
    _sync_ml_threshold(website_id, updated["ml_threshold"])

    return jsonify({"ok": True, "website_id": website_id, "settings": updated}), 200


_add_route_if_missing("/register.html", "register_page", serve_page)
_add_route_if_missing("/login.html", "login_page", serve_page)
_add_route_if_missing("/dashboard.html", "dashboard_page", serve_page)
_add_route_if_missing("/api/register", "api_register", api_register, methods=("POST",))
_add_route_if_missing("/api/login", "api_login", api_login, methods=("POST",))
_add_route_if_missing("/api/logout", "api_logout", api_logout, methods=("POST",))
_add_route_if_missing("/api/session", "api_session", api_session, methods=("GET",))
_add_route_if_missing("/api/settings", "api_settings_get", api_settings_get, methods=("GET",))
_add_route_if_missing("/api/settings", "api_settings_save", api_settings_save, methods=("POST",))


@app.errorhandler(413)
def handle_413(_err):
    return jsonify({"error": "Request too large."}), 413


@app.errorhandler(404)
def handle_404(_err):
    return (jsonify({"error": "Not found."}), 404) if request.path.startswith("/api/") else ("Not found", 404)


@app.errorhandler(500)
def handle_500(_err):
    return (jsonify({"error": "Internal server error."}), 500) if request.path.startswith("/api/") else ("Server error", 500)


if __name__ == "__main__":
    if not os.environ.get("SITESHIELD_DEMO_KEY"):
        raise RuntimeError("Set SITESHIELD_DEMO_KEY before starting main.py.")
    app.run(
        host=os.environ.get("HOST", "127.0.0.1"),
        port=int(os.environ.get("PORT", "5000")),
        debug=os.environ.get("FLASK_DEBUG", "0") == "1",
    )