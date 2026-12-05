import os
import re
import hmac
import hashlib
import secrets
import uuid
import mimetypes
from datetime import datetime, timezone
from flask import Flask, request, jsonify, g, send_file, current_app
from flask_cors import CORS
from sqlalchemy import func
from werkzeug.exceptions import HTTPException
from werkzeug.utils import secure_filename

from config import Config, SECRETS_DIR
from models import db, User, Course, Lesson, PurchaseRequest, Enrollment
from auth import (
    create_access_token,
    token_required,
    admin_required,
    student_required,
    rate_limited,
    auth_identifier_key,
    register_identity_key,
    check_login_credentials,
)


EMAIL_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*"
    r"\.[A-Za-z]{2,}$"
)
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,80}$")
HWID_RE = re.compile(r"^[A-Za-z0-9_-]{8,128}$")
# One component of a person's name: Arabic or Latin letters only, 2+ letters.
NAME_PART_RE = re.compile(r"^[\u0600-\u06FF\u0750-\u077FA-Za-z]{2,}$")
# Egyptian mobile numbers: 01[0125]xxxxxxxx, +201..., 00201..., 201...
EG_MOBILE_RE = re.compile(r"^(?:(?:\+|00)?20|0)?(1[0125]\d{8})$")
# Generic, deliberately vague message for any device-trust failure.
DEVICE_GENERIC_ERROR = "حدث خطأ"
MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_LENGTH = 128


def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)
    Config.init_dirs()

    CORS(app, resources={r"/api/*": {"origins": Config.CORS_ORIGINS}})
    db.init_app(app)

    with app.app_context():
        db.create_all()
        _ensure_sqlite_columns()
        seed_initial_data()

    register_error_handlers(app)
    register_security_headers(app)
    register_routes(app)
    return app


def register_security_headers(app: Flask):
    @app.after_request
    def _add_security_headers(resp):
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        resp.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        if request.path.startswith("/api/"):
            resp.headers.setdefault("Cache-Control", "no-store")
        return resp


def register_error_handlers(app: Flask):
    @app.errorhandler(413)
    def _payload_too_large(_err):
        return jsonify({"error": "حجم الملف أكبر من الحد المسموح به (2GB)"}), 413

    @app.errorhandler(HTTPException)
    def _http_error(err: HTTPException):
        # Keep API responses JSON instead of HTML error pages.
        if request.path.startswith("/api/"):
            return jsonify({"error": err.description, "status": err.code}), err.code
        return err


def _clean_text(value, max_length: int, required: bool = False):
    if value is None:
        return None if not required else ""
    text = str(value).strip()
    # Strip control characters that could break logs / headers.
    text = "".join(ch for ch in text if ch == "\t" or ch == "\n" or ord(ch) >= 32)
    return text[:max_length]


def _normalize_full_name(value):
    """Return a cleaned 4+ word Arabic/Latin name, or None when invalid."""
    cleaned = _clean_text(value, 150) or ""
    parts = cleaned.split()
    if len(parts) < 4:
        return None
    if not all(NAME_PART_RE.match(part) for part in parts):
        return None
    return " ".join(parts)


def _normalize_egypt_phone(value):
    """Normalize an Egyptian mobile number to 01xxxxxxxxx, or None."""
    digits = re.sub(r"[\s\-()]", "", str(value or ""))
    match = EG_MOBILE_RE.match(digits)
    if not match:
        return None
    return "0" + match.group(1)


def _password_fingerprint(raw_password: str) -> str:
    # Keyed hash so the fingerprint cannot be used as a cheap dictionary
    # oracle if the database ever leaks.
    return hmac.new(
        current_app.config["DEVICE_ATTESTATION_SECRET"].encode("utf-8"),
        raw_password.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _expected_device_signature(hwid: str) -> str:
    return hmac.new(
        current_app.config["DEVICE_ATTESTATION_SECRET"].encode("utf-8"),
        hwid.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _device_attested(hwid: str) -> bool:
    """True only when the HWID is signed by the packaged desktop app.

    A plain browser cannot produce this HMAC because the signing key lives
    inside the Rust binary, not in the web assets.
    """
    presented = (request.headers.get("X-Device-Attestation") or "").strip()
    if not presented or not hwid:
        return False
    return hmac.compare_digest(presented.lower(), _expected_device_signature(hwid).lower())


def _validate_new_password(password: str) -> str | None:
    if len(password) < MIN_PASSWORD_LENGTH or len(password) > MAX_PASSWORD_LENGTH:
        return (f"كلمة المرور يجب أن تكون بين {MIN_PASSWORD_LENGTH} "
                f"و{MAX_PASSWORD_LENGTH} حرفاً")
    return None


def _safe_storage_path(folder: str, filename: str | None) -> str | None:
    """Resolve a stored file name safely inside `folder` (blocks traversal)."""
    if not filename:
        return None
    base = os.path.realpath(folder)
    candidate = os.path.realpath(os.path.join(base, os.path.basename(filename)))
    if not candidate.startswith(base + os.sep):
        return None
    return candidate if os.path.isfile(candidate) else None


def _as_int(value, default=None):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _as_float(value, default=None):
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _delete_lesson_files(lessons):
    for lesson in lessons:
        for folder, filename in (
            (Config.VIDEOS_FOLDER, lesson.video_filename),
            (Config.PDFS_FOLDER, lesson.pdf_filename),
        ):
            path = _safe_storage_path(folder, filename)
            if path:
                try:
                    os.remove(path)
                except OSError:
                    pass


def _ensure_sqlite_columns():
    """Safely adds new columns if upgrading an existing SQLite DB.

    Each ALTER runs in its own guarded transaction so two Gunicorn workers
    starting at the same time cannot crash startup with "duplicate column".
    """
    from sqlalchemy import text, inspect

    try:
        inspector = inspect(db.engine)
        user_cols = {c["name"] for c in inspector.get_columns("users")}
        lesson_cols = {c["name"] for c in inspector.get_columns("lessons")}
    except Exception as exc:  # pragma: no cover - defensive
        print(f"[WARN] Could not inspect database schema: {exc}")
        return

    statements = []
    if "ban_reason" not in user_cols:
        statements.append("ALTER TABLE users ADD COLUMN ban_reason TEXT")
    if "password_fingerprint" not in user_cols:
        statements.append("ALTER TABLE users ADD COLUMN password_fingerprint VARCHAR(64)")
    for col in ("video_url", "download_url", "pdf_url"):
        if col not in lesson_cols:
            statements.append(f"ALTER TABLE lessons ADD COLUMN {col} VARCHAR(500)")

    for statement in statements:
        try:
            db.session.execute(text(statement))
            db.session.commit()
        except Exception as exc:  # pragma: no cover - race / already exists
            db.session.rollback()
            print(f"[WARN] Schema update skipped ({statement}): {exc}")

    # NULL values are allowed to repeat (legacy accounts have no fingerprint),
    # but two real fingerprints must be unique.
    try:
        db.session.execute(text(
            "CREATE UNIQUE INDEX IF NOT EXISTS ix_users_password_fingerprint "
            "ON users (password_fingerprint)"
        ))
        db.session.commit()
    except Exception as exc:  # pragma: no cover - defensive
        db.session.rollback()
        print(f"[WARN] Could not create password fingerprint index: {exc}")


def _bootstrap_admin_password() -> str:
    """Return the initial admin password, never falling back to a public one.

    In production set ADMIN_DEFAULT_PASSWORD explicitly. If it is missing we
    generate a strong random password, persist it with restricted permissions,
    and print the file location so the operator can read it once.
    """
    env_password = os.environ.get("ADMIN_DEFAULT_PASSWORD")
    if env_password:
        return env_password

    generated = secrets.token_urlsafe(18)
    try:
        os.makedirs(SECRETS_DIR, exist_ok=True)
        path = os.path.join(SECRETS_DIR, "admin_initial_password.txt")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(generated + "\n")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        print(
            "[SECURITY] No ADMIN_DEFAULT_PASSWORD provided. "
            f"A random initial admin password was written to: {path}. "
            "Sign in and change it immediately, then delete the file."
        )
    except OSError as exc:
        print(
            "[SECURITY] No ADMIN_DEFAULT_PASSWORD provided and the password "
            f"file could not be written ({exc}). Generated password: {generated}"
        )
    return generated


def seed_initial_data():
    if not User.query.filter_by(role="admin").first():
        admin = User(
            full_name="مدير المنصة",
            username="Future Center01",
            phone="01000000000",
            email="admin@future-center.edu",
            role="admin",
        )
        admin.set_password(_bootstrap_admin_password())
        db.session.add(admin)

    if not Config.SEED_DEMO_DATA:
        db.session.commit()
        return

    if not User.query.filter_by(role="teacher").first():
        t1 = User(
            full_name="د. أحمد المنصور",
            username="dr_ahmed",
            phone="01011111111",
            role="teacher",
            subject="الفيزياء والرياضيات الهندسية",
            bio="أستاذ دكتور متخصص في تبسيط الفيزياء الجامعية والرياضيات التطبيقية بخبرة 15 عاماً.",
        )
        t1.set_password("Teacher@123")
        t2 = User(
            full_name="د. سارة عبد الرحمن",
            username="dr_sara",
            phone="01022222222",
            role="teacher",
            subject="علوم الحاسب والبرمجة",
            bio="محاضرة في هندسة البرمجيات وهياكل البيانات والذكاء الاصطناعي.",
        )
        t2.set_password("Teacher@123")
        db.session.add_all([t1, t2])
        db.session.flush()

        c1 = Course(
            teacher_id=t1.id,
            title="أساسيات الفيزياء الكهربائية والمغناطيسية",
            description="شرح شامل لقوانين كولوم، جاوس، الدوائر الكهربائية، والمجالات المغناطيسية مع حل مسائل الامتحانات.",
            price=450.0,
        )
        c2 = Course(
            teacher_id=t2.id,
            title="هياكل البيانات والخوارزميات المتقدمة",
            description="تغطية عملية للأشجار، الرسوم البيانية، البرمجة الديناميكية وتحليل التعقيد الزمني.",
            price=600.0,
        )
        db.session.add_all([c1, c2])

    if not User.query.filter_by(role="student").first():
        s1 = User(
            full_name="محمد علي محمود",
            username="student1",
            phone="01123456789",
            email="student1@future.edu",
            role="student",
            student_code="FUT-1001",
        )
        s1.set_password("123456")
        s1.password_fingerprint = _password_fingerprint("123456")
        db.session.add(s1)

    db.session.commit()


def _generate_student_code() -> str:
    last_student = User.query.filter_by(role="student").order_by(User.id.desc()).first()
    next_num = 1001 + (last_student.id if last_student else 0)
    candidate = f"FUT-{next_num}"
    while User.query.filter_by(student_code=candidate).first():
        next_num += 1
        candidate = f"FUT-{next_num}"
    return candidate


def register_routes(app: Flask):
    @app.route("/api/health", methods=["GET"])
    def health():
        return jsonify({"status": "ok", "platform": "Future Educational Platform"})

    # ==================== AUTHENTICATION ====================
    @app.route("/api/auth/register", methods=["POST"])
    @rate_limited("register-ip", 10, 3600)
    @rate_limited("register-id", 5, 3600, register_identity_key)
    def register_student():
        data = request.get_json(silent=True) or {}
        raw_name = data.get("full_name")
        username = _clean_text(data.get("username"), 80) or ""
        raw_phone = data.get("phone")
        email = (_clean_text(data.get("email"), 150) or "").lower() or None
        password = str(data.get("password") or "")
        hwid = _clean_text(data.get("hwid"), 128) or ""

        # Device-trust gate. The message is deliberately vague: a browser (or
        # any client without the packaged app's signing key) must not learn
        # why it was rejected.
        if not hwid or not HWID_RE.match(hwid) or not _device_attested(hwid):
            return jsonify({"error": DEVICE_GENERIC_ERROR}), 400

        full_name = _normalize_full_name(raw_name)
        if not full_name:
            return jsonify({
                "error": "يرجى إدخال الاسم الرباعي على الأقل (أربع كلمات، حروف فقط)"
            }), 400

        if not username or not USERNAME_RE.match(username):
            return jsonify({
                "error": "اسم المستخدم يجب أن يكون 3-80 حرفاً (حروف إنجليزية وأرقام و . _ - فقط)"
            }), 400

        phone = _normalize_egypt_phone(raw_phone)
        if not phone:
            return jsonify({"error": "يرجى إدخال رقم هاتف مصري صحيح (مثال: 01012345678)"}), 400

        if not email:
            return jsonify({"error": "يرجى إدخال البريد الإلكتروني"}), 400
        if len(email) > 150 or not EMAIL_RE.match(email):
            return jsonify({"error": "البريد الإلكتروني غير صالح"}), 400

        password_error = _validate_new_password(password)
        if password_error:
            return jsonify({"error": password_error}), 400

        # 1 Device = 1 Student Account strictly
        existing_device_owner = User.query.filter_by(role="student", hwid=hwid).first()
        if existing_device_owner:
            return jsonify({
                "error": "هذا الجهاز مرتبط بحساب طالب آخر بالفعل، لا يمكن إنشاء أكثر من حساب على نفس الجهاز"
            }), 403

        if User.query.filter(func.lower(User.username) == username.lower()).first():
            return jsonify({"error": "اسم المستخدم مستخدم بالفعل، اختر اسماً آخر"}), 409

        if User.query.filter(User.phone == phone).first():
            return jsonify({"error": "رقم الهاتف مسجل مسبقاً"}), 409

        if User.query.filter(func.lower(User.email) == email.lower()).first():
            return jsonify({"error": "البريد الإلكتروني مسجل مسبقاً"}), 409

        fingerprint = _password_fingerprint(password)
        if User.query.filter(User.password_fingerprint == fingerprint).first():
            return jsonify({"error": "كلمة المرور مستخدمة بالفعل، اختر كلمة مرور أخرى"}), 409

        student = User(
            full_name=full_name,
            username=username,
            phone=phone,
            email=email,
            role="student",
            student_code=_generate_student_code(),
            hwid=hwid,
            hwid_bound_at=datetime.now(timezone.utc),
            password_fingerprint=fingerprint,
        )
        student.set_password(password)
        db.session.add(student)
        db.session.commit()

        token = create_access_token(student)
        return jsonify({"token": token, "user": student.to_dict()}), 201

    @app.route("/api/auth/login", methods=["POST"])
    @rate_limited("login-ip", 40, 300)
    @rate_limited("login-id", 10, 300, auth_identifier_key)
    def login():
        data = request.get_json(silent=True) or {}
        identifier = _clean_text(data.get("identifier") or data.get("username"), 150) or ""
        password = str(data.get("password") or "")
        hwid = _clean_text(data.get("hwid"), 128) or ""

        if not identifier or not password:
            return jsonify({"error": "يرجى إدخال اسم المستخدم/الهاتف وكلمة المرور"}), 400
        if len(password) > 256:
            return jsonify({"error": "بيانات الدخول غير صحيحة"}), 401

        # A supplied hardware id must be signed by the packaged desktop app.
        # Admin/teacher logins from the admin app do not send a HWID.
        if hwid and (not HWID_RE.match(hwid) or not _device_attested(hwid)):
            return jsonify({"error": DEVICE_GENERIC_ERROR}), 400

        user = User.query.filter(
            (User.username == identifier) | (User.phone == identifier) | (User.email == identifier)
        ).first()

        # Constant-ish time verification even for unknown accounts.
        if not check_login_credentials(user, password):
            return jsonify({"error": "بيانات الدخول غير صحيحة"}), 401

        if not user.is_active:
            return jsonify({"error": "تم إيقاف هذا الحساب، تواصل مع الإدارة"}), 403

        # Strict 1-to-1 HWID Lock for Students
        if user.role == "student":
            if not hwid or not HWID_RE.match(hwid) or not _device_attested(hwid):
                return jsonify({"error": DEVICE_GENERIC_ERROR}), 400

            # Ensure this device is not already bound to a DIFFERENT student account
            other_owner = User.query.filter(
                User.role == "student", User.hwid == hwid, User.id != user.id
            ).first()
            if other_owner:
                return jsonify({
                    "error": "هذا الجهاز مرتبط بحساب آخر بالفعل، لا يمكن تسجيل الدخول بأكثر من حساب على نفس الجهاز",
                    "code": "DEVICE_BOUND_TO_OTHER",
                }), 403

            if not user.hwid:
                # First-time login: permanently bind HWID
                user.hwid = hwid
                user.hwid_bound_at = datetime.now(timezone.utc)
                db.session.commit()
            elif user.hwid != hwid:
                return jsonify({
                    "error": "هذا الحساب مرتبط بجهاز آخر، تواصل مع الإدارة لإعادة التعيين",
                    "code": "HWID_MISMATCH",
                }), 403

        token = create_access_token(user)
        return jsonify({"token": token, "user": user.to_dict()})

    @app.route("/api/auth/me", methods=["GET"])
    @token_required
    def me():
        return jsonify({"user": g.current_user.to_dict()})

    @app.route("/api/student/change-password", methods=["POST"])
    @student_required
    def student_change_password():
        data = request.get_json(silent=True) or {}
        old_pw = str(data.get("old_password") or "")
        new_pw = str(data.get("new_password") or "")
        if not g.current_user.check_password(old_pw):
            return jsonify({"error": "كلمة المرور الحالية غير صحيحة"}), 400
        password_error = _validate_new_password(new_pw)
        if password_error:
            return jsonify({"error": password_error}), 400
        if old_pw == new_pw:
            return jsonify({"error": "كلمة المرور الجديدة يجب أن تختلف عن الحالية"}), 400
        fingerprint = _password_fingerprint(new_pw)
        duplicate = User.query.filter(
            User.password_fingerprint == fingerprint,
            User.id != g.current_user.id,
        ).first()
        if duplicate:
            return jsonify({"error": "كلمة المرور مستخدمة بالفعل، اختر كلمة مرور أخرى"}), 409
        g.current_user.set_password(new_pw)
        g.current_user.password_fingerprint = fingerprint
        db.session.commit()
        return jsonify({"message": "تم تحديث كلمة المرور بنجاح"})

    # ==================== STUDENT ENDPOINTS ====================
    @app.route("/api/student/teachers", methods=["GET"])
    @student_required
    def list_teachers_for_student():
        teachers = User.query.filter_by(role="teacher", is_active=True).order_by(User.id.asc()).all()
        result = []
        for t in teachers:
            d = t.to_dict()
            d["courses_count"] = Course.query.filter_by(teacher_id=t.id, is_published=True).count()
            result.append(d)
        return jsonify({"teachers": result})

    @app.route("/api/student/teachers/<int:teacher_id>/courses", methods=["GET"])
    @student_required
    def list_teacher_courses_for_student(teacher_id: int):
        teacher = User.query.filter_by(id=teacher_id, role="teacher", is_active=True).first_or_404()
        courses = Course.query.filter_by(teacher_id=teacher.id, is_published=True).order_by(Course.id.desc()).all()

        student_id = g.current_user.id
        enrolled_ids = {
            e.course_id for e in Enrollment.query.filter_by(student_id=student_id).all()
        }
        requests_map = {}
        for req in PurchaseRequest.query.filter_by(student_id=student_id).order_by(PurchaseRequest.created_at.desc()).all():
            if req.course_id not in requests_map:
                requests_map[req.course_id] = req

        courses_out = []
        for c in courses:
            cd = c.to_dict()
            if c.id in enrolled_ids:
                cd["access_status"] = "enrolled"
            elif c.id in requests_map:
                req = requests_map[c.id]
                cd["access_status"] = req.status  # pending | approved | rejected
                cd["rejection_reason"] = req.rejection_reason
            else:
                cd["access_status"] = "available"
            courses_out.append(cd)

        return jsonify({"teacher": teacher.to_dict(), "courses": courses_out})

    @app.route("/api/student/purchase-requests", methods=["POST"])
    @rate_limited("purchase-ip", 30, 3600)
    @student_required
    def create_purchase_request():
        data = request.get_json(silent=True) or {}
        course_id = _as_int(data.get("course_id"))
        notes = _clean_text(data.get("notes"), 2000) or None

        if not course_id:
            return jsonify({"error": "معرف الكورس مطلوب"}), 400

        course = Course.query.filter_by(id=course_id, is_published=True).first()
        if not course:
            return jsonify({"error": "الكورس غير موجود"}), 404

        student_id = g.current_user.id
        if Enrollment.query.filter_by(student_id=student_id, course_id=course.id).first():
            return jsonify({"error": "أنت مشترك بالفعل في هذا الكورس"}), 409

        existing_pending = PurchaseRequest.query.filter_by(
            student_id=student_id, course_id=course.id, status="pending"
        ).first()
        if existing_pending:
            return jsonify({"error": "يوجد طلب شراء قيد المراجعة بالفعل لهذا الكورس"}), 409

        req = PurchaseRequest(student_id=student_id, course_id=course.id, status="pending", notes=notes)
        db.session.add(req)
        db.session.commit()

        return jsonify({
            "message": "تم إرسال طلب شراء الكورس بنجاح، حالته الآن قيد المراجعة من الإدارة",
            "request": req.to_dict(),
        }), 201

    @app.route("/api/student/my-courses", methods=["GET"])
    @student_required
    def my_courses():
        student_id = g.current_user.id
        enrollments = Enrollment.query.filter_by(student_id=student_id).order_by(Enrollment.enrolled_at.desc()).all()
        courses_out = []
        for enr in enrollments:
            c = enr.course
            if not c:
                continue
            cd = c.to_dict()
            cd["enrolled_at"] = enr.enrolled_at.isoformat()
            cd["lessons"] = [l.to_dict() for l in c.lessons]
            courses_out.append(cd)
        return jsonify({"courses": courses_out})

    @app.route("/api/student/lessons/<int:lesson_id>/stream", methods=["GET"])
    @student_required
    def stream_lesson_video(lesson_id: int):
        lesson = Lesson.query.get_or_404(lesson_id)
        enrolled = Enrollment.query.filter_by(
            student_id=g.current_user.id, course_id=lesson.course_id
        ).first()
        if not enrolled:
            return jsonify({"error": "غير مصرح لك بمشاهدة هذه المحاضرة"}), 403

        if not lesson.video_filename:
            return jsonify({"error": "لا يوجد ملف فيديو لهذه المحاضرة"}), 404

        file_path = _safe_storage_path(app.config["VIDEOS_FOLDER"], lesson.video_filename)
        if not file_path:
            return jsonify({"error": "ملف الفيديو غير موجود على السيرفر"}), 404

        mime_type = mimetypes.guess_type(file_path)[0] or "video/mp4"
        # Flask/Werkzeug handle HTTP Range requests internally (206 Partial
        # Content) and stream from disk instead of loading the whole file into
        # memory, which also prevents memory-exhaustion abuse.
        resp = send_file(
            file_path,
            mimetype=mime_type,
            as_attachment=False,
            conditional=True,
            max_age=0,
        )
        resp.headers.setdefault("Accept-Ranges", "bytes")
        return resp

    @app.route("/api/student/lessons/<int:lesson_id>/pdf", methods=["GET"])
    @student_required
    def download_lesson_pdf(lesson_id: int):
        lesson = Lesson.query.get_or_404(lesson_id)
        enrolled = Enrollment.query.filter_by(
            student_id=g.current_user.id, course_id=lesson.course_id
        ).first()
        if not enrolled:
            return jsonify({"error": "غير مصرح لك بتحميل ملفات هذه المحاضرة"}), 403

        if not lesson.pdf_filename:
            return jsonify({"error": "لا يوجد ملف PDF مرفق"}), 404

        file_path = _safe_storage_path(app.config["PDFS_FOLDER"], lesson.pdf_filename)
        if not file_path:
            return jsonify({"error": "ملف PDF غير موجود على السيرفر"}), 404

        return send_file(
            file_path,
            mimetype="application/pdf",
            as_attachment=True,
            download_name=f"lesson-{lesson.id}.pdf",
            conditional=True,
            max_age=0,
        )

    # ==================== ADMIN ENDPOINTS ====================
    @app.route("/api/admin/stats", methods=["GET"])
    @admin_required
    def admin_stats():
        return jsonify({
            "students_count": User.query.filter_by(role="student").count(),
            "teachers_count": User.query.filter_by(role="teacher").count(),
            "courses_count": Course.query.count(),
            "pending_requests_count": PurchaseRequest.query.filter_by(status="pending").count(),
            "enrollments_count": Enrollment.query.count(),
        })

    # --- Teachers CRUD ---
    @app.route("/api/admin/teachers", methods=["GET"])
    @admin_required
    def admin_list_teachers():
        teachers = User.query.filter_by(role="teacher").order_by(User.id.desc()).all()
        out = []
        for t in teachers:
            d = t.to_dict()
            d["courses"] = [c.to_dict() for c in t.courses]
            out.append(d)
        return jsonify({"teachers": out})

    @app.route("/api/admin/teachers", methods=["POST"])
    @admin_required
    def admin_create_teacher():
        data = request.get_json(silent=True) or {}
        full_name = _clean_text(data.get("full_name"), 150)
        subject = _clean_text(data.get("subject"), 120)
        bio = _clean_text(data.get("bio"), 2000)
        avatar_url = _clean_text(data.get("avatar_url"), 255) or None
        username = _clean_text(data.get("username"), 80) or f"teacher_{uuid.uuid4().hex[:6]}"
        phone = _clean_text(data.get("phone"), 30) or None
        password = str(data.get("password") or "") or secrets.token_urlsafe(12)

        if not full_name or not subject:
            return jsonify({"error": "اسم المدرس والتخصص مطلوبان"}), 400
        if not USERNAME_RE.match(username):
            return jsonify({"error": "اسم المستخدم غير صالح"}), 400
        if avatar_url and not re.match(r"^https?://", avatar_url, re.I):
            return jsonify({"error": "رابط صورة المدرس غير صالح"}), 400

        if User.query.filter_by(username=username).first():
            return jsonify({"error": "اسم المستخدم موجود مسبقاً"}), 409
        if phone and User.query.filter_by(phone=phone).first():
            return jsonify({"error": "رقم الهاتف مسجل مسبقاً"}), 409

        teacher = User(
            full_name=full_name,
            username=username,
            phone=phone,
            role="teacher",
            subject=subject,
            bio=bio,
            avatar_url=avatar_url,
        )
        teacher.set_password(password)
        db.session.add(teacher)
        db.session.commit()
        return jsonify({"teacher": teacher.to_dict()}), 201

    @app.route("/api/admin/teachers/<int:teacher_id>", methods=["PUT"])
    @admin_required
    def admin_update_teacher(teacher_id: int):
        teacher = User.query.filter_by(id=teacher_id, role="teacher").first_or_404()
        data = request.get_json(silent=True) or {}
        text_fields = {
            "full_name": 150,
            "subject": 120,
            "bio": 2000,
            "avatar_url": 255,
            "phone": 30,
        }
        for field, max_len in text_fields.items():
            if field in data:
                setattr(teacher, field, _clean_text(data[field], max_len))
        if "is_active" in data:
            teacher.is_active = bool(data["is_active"])
        db.session.commit()
        return jsonify({"teacher": teacher.to_dict()})

    @app.route("/api/admin/teachers/<int:teacher_id>", methods=["DELETE"])
    @admin_required
    def admin_delete_teacher(teacher_id: int):
        teacher = User.query.filter_by(id=teacher_id, role="teacher").first_or_404()
        # Remove uploaded files belonging to the teacher's courses before the
        # ORM cascade deletes the rows, otherwise files leak on disk forever.
        for course in list(teacher.courses):
            _delete_lesson_files(list(course.lessons))
        db.session.delete(teacher)
        db.session.commit()
        return jsonify({"message": "تم حذف المدرس وجميع كورساته بنجاح"})

    # --- Courses & Lessons CRUD ---
    @app.route("/api/admin/courses", methods=["GET"])
    @admin_required
    def admin_list_courses():
        courses = Course.query.order_by(Course.id.desc()).all()
        out = []
        for c in courses:
            d = c.to_dict()
            d["lessons"] = [l.to_dict() for l in c.lessons]
            out.append(d)
        return jsonify({"courses": out})

    @app.route("/api/admin/courses", methods=["POST"])
    @admin_required
    def admin_create_course():
        data = request.get_json(silent=True) or {}
        teacher_id = _as_int(data.get("teacher_id"))
        title = _clean_text(data.get("title"), 200)
        description = _clean_text(data.get("description"), 5000)
        price = _as_float(data.get("price"), 0.0)
        if price is None or price < 0:
            price = 0.0

        teacher = User.query.filter_by(id=teacher_id, role="teacher").first()
        if not teacher or not title:
            return jsonify({"error": "المدرس وعنوان الكورس مطلوبان"}), 400

        course = Course(
            teacher_id=teacher.id,
            title=title,
            description=description,
            price=price,
        )
        db.session.add(course)
        db.session.commit()
        return jsonify({"course": course.to_dict()}), 201

    @app.route("/api/admin/courses/<int:course_id>", methods=["DELETE"])
    @admin_required
    def admin_delete_course(course_id: int):
        course = Course.query.get_or_404(course_id)
        _delete_lesson_files(list(course.lessons))
        db.session.delete(course)
        db.session.commit()
        return jsonify({"message": "تم حذف الكورس بنجاح"})

    @app.route("/api/admin/courses/<int:course_id>/details", methods=["GET"])
    @admin_required
    def admin_course_details(course_id: int):
        course = Course.query.get_or_404(course_id)
        lessons = [l.to_dict() for l in course.lessons]

        enrollments = Enrollment.query.filter_by(course_id=course.id).order_by(Enrollment.enrolled_at.desc()).all()
        enrolled_students = []
        banned_students = []
        for enr in enrollments:
            st = enr.student
            if not st:
                continue
            sd = st.to_dict(include_sensitive=False)
            sd["enrolled_at"] = enr.enrolled_at.isoformat() if enr.enrolled_at else None
            if st.is_active:
                enrolled_students.append(sd)
            else:
                banned_students.append(sd)

        # Also include any globally banned students who requested this course
        seen_banned = {s["id"] for s in banned_students}
        reqs = PurchaseRequest.query.filter_by(course_id=course.id).order_by(PurchaseRequest.created_at.desc()).all()
        for r in reqs:
            if r.student and not r.student.is_active and r.student.id not in seen_banned:
                seen_banned.add(r.student.id)
                banned_students.append(r.student.to_dict(include_sensitive=False))

        return jsonify({
            "course": course.to_dict(),
            "lessons": lessons,
            "enrolled_students": enrolled_students,
            "requests": [r.to_dict() for r in reqs],
            "banned_students": banned_students,
        })

    @app.route("/api/admin/courses/<int:course_id>/lessons", methods=["POST"])
    @admin_required
    def admin_add_lesson(course_id: int):
        course = Course.query.get_or_404(course_id)
        json_data = request.get_json(silent=True) or {}
        title = _clean_text(request.form.get("title") or json_data.get("title"), 200)
        description = _clean_text(request.form.get("description") or json_data.get("description"), 5000)
        order_raw = request.form.get("order_index") or json_data.get("order_index") or (len(course.lessons) + 1)
        order_index = _as_int(order_raw, len(course.lessons) + 1)
        if order_index is None or order_index < 1:
            order_index = len(course.lessons) + 1
        is_encrypted_upload = str(
            request.form.get("is_encrypted_upload") or json_data.get("is_encrypted_upload") or "false"
        ).lower() == "true"

        video_url = _clean_text(request.form.get("video_url") or json_data.get("video_url"), 500) or None
        download_url = _clean_text(request.form.get("download_url") or json_data.get("download_url"), 500) or None
        pdf_url = _clean_text(request.form.get("pdf_url") or json_data.get("pdf_url"), 500) or None

        if not title:
            return jsonify({"error": "عنوان المحاضرة مطلوب"}), 400

        # Only allow explicit http(s) URLs; blocks javascript:/data: URLs that
        # would otherwise be rendered into the student UI.
        for label, url in (("رابط المشاهدة", video_url),
                           ("رابط التحميل", download_url),
                           ("رابط PDF", pdf_url)):
            if url and not re.match(r"^https?://", url, re.I):
                return jsonify({"error": f"{label} يجب أن يبدأ بـ http:// أو https://"}), 400

        video_filename = None
        pdf_filename = None

        video_file = request.files.get("video")
        if video_file and video_file.filename:
            ext = os.path.splitext(secure_filename(video_file.filename))[1].lower() or ".mp4"
            if ext not in Config.ALLOWED_VIDEO_EXTENSIONS:
                return jsonify({
                    "error": "امتداد ملف الفيديو غير مدعوم. المسموح: "
                             + ", ".join(sorted(Config.ALLOWED_VIDEO_EXTENSIONS))
                }), 400
            video_filename = f"lesson_{course.id}_{uuid.uuid4().hex[:10]}{ext}"
            video_file.save(os.path.join(app.config["VIDEOS_FOLDER"], video_filename))

        pdf_file = request.files.get("pdf")
        if pdf_file and pdf_file.filename:
            head = pdf_file.stream.read(5)
            pdf_file.stream.seek(0)
            if head != b"%PDF-":
                return jsonify({"error": "الملف المرفوع ليس ملف PDF صالحاً"}), 400
            pdf_filename = f"doc_{course.id}_{uuid.uuid4().hex[:10]}.pdf"
            pdf_file.save(os.path.join(app.config["PDFS_FOLDER"], pdf_filename))

        lesson = Lesson(
            course_id=course.id,
            title=title,
            description=description,
            order_index=order_index,
            video_filename=video_filename,
            video_url=video_url,
            download_url=download_url,
            pdf_filename=pdf_filename,
            pdf_url=pdf_url,
            is_encrypted_upload=is_encrypted_upload,
        )
        db.session.add(lesson)
        db.session.commit()
        return jsonify({"lesson": lesson.to_dict()}), 201

    @app.route("/api/admin/lessons/<int:lesson_id>", methods=["DELETE"])
    @admin_required
    def admin_delete_lesson(lesson_id: int):
        lesson = Lesson.query.get_or_404(lesson_id)
        _delete_lesson_files([lesson])
        db.session.delete(lesson)
        db.session.commit()
        return jsonify({"message": "تم حذف المحاضرة بنجاح"})

    # --- Purchase Requests (Orders & Approvals) ---
    @app.route("/api/admin/purchase-requests", methods=["GET"])
    @admin_required
    def admin_list_purchase_requests():
        status_filter = request.args.get("status")
        query = PurchaseRequest.query
        if status_filter in ("pending", "approved", "rejected"):
            query = query.filter_by(status=status_filter)
        requests_list = query.order_by(PurchaseRequest.created_at.desc()).all()
        return jsonify({"requests": [r.to_dict() for r in requests_list]})

    @app.route("/api/admin/purchase-requests/<int:req_id>/approve", methods=["POST"])
    @admin_required
    def admin_approve_purchase_request(req_id: int):
        req = PurchaseRequest.query.get_or_404(req_id)
        if req.status == "approved":
            return jsonify({"message": "الطلب مقبول بالفعل"}), 200

        req.status = "approved"
        req.reviewed_at = datetime.now(timezone.utc)
        req.reviewed_by = g.current_user.id

        existing_enrollment = Enrollment.query.filter_by(
            student_id=req.student_id, course_id=req.course_id
        ).first()
        if not existing_enrollment:
            enrollment = Enrollment(
                student_id=req.student_id,
                course_id=req.course_id,
                granted_by=g.current_user.id,
            )
            db.session.add(enrollment)

        db.session.commit()
        return jsonify({"message": "تم قبول الطلب وتفعيل اشتراك الطالب بنجاح", "request": req.to_dict()})

    @app.route("/api/admin/purchase-requests/<int:req_id>/reject", methods=["POST"])
    @admin_required
    def admin_reject_purchase_request(req_id: int):
        req = PurchaseRequest.query.get_or_404(req_id)
        data = request.get_json(silent=True) or {}
        reason = _clean_text(data.get("reason"), 500) or "لم يتم تأكيد الدفع"

        req.status = "rejected"
        req.rejection_reason = reason
        req.reviewed_at = datetime.now(timezone.utc)
        req.reviewed_by = g.current_user.id
        db.session.commit()
        return jsonify({"message": "تم رفض الطلب", "request": req.to_dict()})

    # --- Students Management & Troubleshooting Panel ---
    @app.route("/api/admin/students", methods=["GET"])
    @admin_required
    def admin_list_students():
        q = _clean_text(request.args.get("q"), 100) or ""
        query = User.query.filter_by(role="student")
        if q:
            like = f"%{q}%"
            query = query.filter(
                (User.full_name.ilike(like))
                | (User.phone.ilike(like))
                | (User.student_code.ilike(like))
                | (User.username.ilike(like))
            )
        students = query.order_by(User.id.desc()).limit(500).all()
        out = []
        for s in students:
            d = s.to_dict(include_sensitive=True)
            d["enrollments"] = [e.to_dict() for e in s.enrollments]
            out.append(d)
        return jsonify({"students": out})

    @app.route("/api/admin/students/<int:student_id>", methods=["GET"])
    @admin_required
    def admin_get_student(student_id: int):
        student = User.query.filter_by(id=student_id, role="student").first_or_404()
        d = student.to_dict(include_sensitive=True)
        d["enrollments"] = [e.to_dict() for e in student.enrollments]
        return jsonify({"student": d})

    @app.route("/api/admin/students/<int:student_id>/enrollments/<int:course_id>", methods=["DELETE"])
    @admin_required
    def admin_remove_student_enrollment(student_id: int, course_id: int):
        enrollment = Enrollment.query.filter_by(student_id=student_id, course_id=course_id).first_or_404()
        db.session.delete(enrollment)
        db.session.commit()
        return jsonify({"message": "تم إلغاء اشتراك الطالب في هذه المادة بنجاح"})

    @app.route("/api/admin/students/<int:student_id>", methods=["DELETE"])
    @admin_required
    def admin_delete_student(student_id: int):
        student = User.query.filter_by(id=student_id, role="student").first_or_404()
        db.session.delete(student)
        db.session.commit()
        return jsonify({"message": "تم حذف حساب الطالب وجميع بياناته نهائياً"})

    @app.route("/api/admin/students/<int:student_id>/reset-password", methods=["POST"])
    @admin_required
    def admin_reset_student_password(student_id: int):
        student = User.query.filter_by(id=student_id, role="student").first_or_404()
        data = request.get_json(silent=True) or {}
        new_password = str(data.get("new_password") or "")
        password_error = _validate_new_password(new_password)
        if password_error:
            return jsonify({"error": password_error}), 400

        fingerprint = _password_fingerprint(new_password)
        duplicate = User.query.filter(
            User.password_fingerprint == fingerprint,
            User.id != student.id,
        ).first()
        if duplicate:
            return jsonify({"error": "كلمة المرور مستخدمة بالفعل لطالب آخر"}), 409

        student.set_password(new_password)
        student.password_fingerprint = fingerprint
        db.session.commit()
        return jsonify({"message": "تم تعيين كلمة المرور الجديدة بنجاح"})

    @app.route("/api/admin/students/<int:student_id>/reset-hwid", methods=["POST"])
    @admin_required
    def admin_reset_student_hwid(student_id: int):
        student = User.query.filter_by(id=student_id, role="student").first_or_404()
        student.hwid = None
        student.hwid_bound_at = None
        db.session.commit()
        return jsonify({
            "message": "تم فك ارتباط الجهاز بنجاح، يمكن للطالب الآن تسجيل الدخول من جهازه الجديد"
        })

    @app.route("/api/admin/students/<int:student_id>/ban", methods=["POST"])
    @admin_required
    def admin_ban_student(student_id: int):
        student = User.query.filter_by(id=student_id, role="student").first_or_404()
        data = request.get_json(silent=True) or {}
        reason = _clean_text(data.get("reason"), 500) or "مخالفة سياسات المنصة"
        student.is_active = False
        student.ban_reason = reason
        db.session.commit()
        return jsonify({"message": "تم حظر الطالب بنجاح", "student": student.to_dict()})

    @app.route("/api/admin/students/<int:student_id>/unban", methods=["POST"])
    @admin_required
    def admin_unban_student(student_id: int):
        student = User.query.filter_by(id=student_id, role="student").first_or_404()
        student.is_active = True
        student.ban_reason = None
        db.session.commit()
        return jsonify({"message": "تم رفع الحظر عن الطالب بنجاح", "student": student.to_dict()})


app = create_app()

if __name__ == "__main__":
    debug = os.environ.get("FLASK_DEBUG", "").lower() in ("1", "true", "yes")
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")), debug=debug)
