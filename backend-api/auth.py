from functools import wraps
from datetime import datetime, timezone
import jwt
from flask import request, jsonify, current_app, g
from models import User


def create_access_token(user: User) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user.id),
        "role": user.role,
        "username": user.username,
        "iat": now,
        "exp": now + current_app.config["JWT_EXPIRATION"],
    }
    return jwt.encode(payload, current_app.config["JWT_SECRET_KEY"], algorithm="HS256")


def _extract_bearer_token() -> str | None:
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        return auth_header[7:].strip()
    # Allow token query param for HTML5 <video> streaming if needed
    return request.args.get("token")


def token_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        token = _extract_bearer_token()
        if not token:
            return jsonify({"error": "رمز المصادقة مفقود"}), 401
        try:
            payload = jwt.decode(token, current_app.config["JWT_SECRET_KEY"], algorithms=["HS256"])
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
        req_hwid = request.headers.get("X-Device-HWID") or request.args.get("hwid")
        if not req_hwid or not user.hwid or req_hwid.strip() != user.hwid:
            return jsonify({
                "error": "هذا الحساب مرتبط بجهاز آخر، تواصل مع الإدارة لإعادة التعيين",
                "code": "HWID_MISMATCH",
            }), 403

        return fn(*args, **kwargs)

    return wrapper
