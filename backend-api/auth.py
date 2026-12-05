import time
import threading
from collections import deque
from functools import wraps
from datetime import datetime, timezone

import jwt
from flask import request, jsonify, current_app, g
from werkzeug.security import generate_password_hash, check_password_hash

from models import User


# A pre-computed hash used to keep login timing similar when the account does
# not exist, preventing username enumeration through response-time analysis.
_DUMMY_PASSWORD_HASH = generate_password_hash("timing-neutral-placeholder")


def create_access_token(user: User) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user.id),
        "role": user.role,
        "username": user.username,
        "iat": now,
        "nbf": now,
        "exp": now + current_app.config["JWT_EXPIRATION"],
    }
    return jwt.encode(payload, current_app.config["JWT_SECRET_KEY"], algorithm="HS256")


def _extract_bearer_token() -> str | None:
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        return auth_header[7:].strip()

    # Allow the token in the query string ONLY for media/PDF endpoints that are
    # consumed by <video> / <a> tags which cannot attach an Authorization
    # header. Never accept it for normal JSON API calls (it would end up in
    # proxy logs, browser history, and Referer headers).
    if request.method == "GET" and request.path.startswith("/api/student/lessons/"):
        return request.args.get("token")
    return None


def token_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        token = _extract_bearer_token()
        if not token:
            return jsonify({"error": "رمز المصادقة مفقود"}), 401
        try:
            payload = jwt.decode(
                token,
                current_app.config["JWT_SECRET_KEY"],
                algorithms=["HS256"],
            )
            user_id = int(payload["sub"])
        except jwt.ExpiredSignatureError:
            return jsonify({"error": "انتهت صلاحية الجلسة، يرجى تسجيل الدخول مجدداً"}), 401
        except (jwt.InvalidTokenError, ValueError, KeyError):
            return jsonify({"error": "رمز مصادقة غير صالح"}), 401

        user = User.query.get(user_id)
        if not user or not user.is_active:
            return jsonify({"error": "الحساب غير موجود أو معطل"}), 401

        g.current_user = user
        return fn(*args, **kwargs)

    return wrapper


def admin_required(fn):
    @wraps(fn)
    @token_required
    def wrapper(*args, **kwargs):
        if g.current_user.role != "admin":
            return jsonify({"error": "غير مصرح لك بالوصول إلى لوحة الإدارة"}), 403
        return fn(*args, **kwargs)

    return wrapper


def student_required(fn):
    @wraps(fn)
    @token_required
    def wrapper(*args, **kwargs):
        user = g.current_user
        if user.role != "student":
            return jsonify({"error": "هذه الخدمة مخصصة للطلاب فقط"}), 403

        # Enforce strict HWID verification on every student API call
        req_hwid = (request.headers.get("X-Device-HWID") or request.args.get("hwid") or "").strip()
        if not req_hwid or not user.hwid or not _constant_time_equal(req_hwid, user.hwid):
            return jsonify({
                "error": "هذا الحساب مرتبط بجهاز آخر، تواصل مع الإدارة لإعادة التعيين",
                "code": "HWID_MISMATCH",
            }), 403

        return fn(*args, **kwargs)

    return wrapper


def _constant_time_equal(left: str, right: str) -> bool:
    import hmac
    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))


def check_login_credentials(user: User | None, password: str) -> bool:
    """Verify a password in constant-ish time even for unknown accounts."""
    if user is None:
        check_password_hash(_DUMMY_PASSWORD_HASH, password)
        return False
    return user.check_password(password)


# ==================== SIMPLE IN-MEMORY RATE LIMITING ====================
# Per-process and intentionally lightweight: enough to stop online password
# guessing / mass registration. For a clustered deployment, replace with a
# shared store (Redis) if stronger guarantees are needed.

_rate_lock = threading.Lock()
_rate_buckets: dict[str, deque] = {}
_RATE_CLEANUP_THRESHOLD = 5000


def _client_ip() -> str:
    if current_app.config.get("TRUST_PROXY", True):
        forwarded = request.headers.get("X-Forwarded-For", "")
        if forwarded:
            return forwarded.split(",")[0].strip()
    return request.remote_addr or "unknown"


def rate_limit_ok(key: str, limit: int, window_seconds: int) -> bool:
    """Return True when the call is allowed, False when the limit is hit."""
    now = time.monotonic()
    with _rate_lock:
        if len(_rate_buckets) > _RATE_CLEANUP_THRESHOLD:
            for bucket_key in list(_rate_buckets.keys()):
                bucket = _rate_buckets[bucket_key]
                if not bucket or now - bucket[-1] > window_seconds:
                    _rate_buckets.pop(bucket_key, None)

        bucket = _rate_buckets.setdefault(key, deque())
        while bucket and now - bucket[0] > window_seconds:
            bucket.popleft()
        if len(bucket) >= limit:
            return False
        bucket.append(now)
        return True


def rate_limited(scope: str, limit: int, window_seconds: int, key_func=None):
    """Decorator applying a per-key rate limit to an endpoint."""
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            extra = ""
            if key_func is not None:
                try:
                    extra = key_func()
                except Exception:
                    extra = ""
            key = f"{scope}:{_client_ip()}:{extra}"
            if not rate_limit_ok(key, limit, window_seconds):
                return jsonify({
                    "error": "عدد المحاولات كبير جداً، يرجى الانتظار قليلاً ثم المحاولة مرة أخرى",
                    "code": "RATE_LIMITED",
                }), 429
            return fn(*args, **kwargs)
        return wrapper
    return decorator


def auth_identifier_key() -> str:
    """Rate-limit key derived from the submitted login identifier."""
    data = request.get_json(silent=True) or {}
    identifier = (data.get("identifier") or data.get("username") or "")
    return str(identifier).strip().lower()[:150]


def register_identity_key() -> str:
    """Rate-limit key derived from registration username/phone."""
    data = request.get_json(silent=True) or {}
    return (str(data.get("username") or "").strip().lower()
            + "|" + str(data.get("phone") or "").strip())[:180]
