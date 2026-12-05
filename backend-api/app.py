import os
import re
import uuid
import mimetypes
from datetime import datetime, timezone
from flask import Flask, request, jsonify, g, send_from_directory, Response, send_file
from flask_cors import CORS
from werkzeug.utils import secure_filename

from config import Config
from models import db, User, Course, Lesson, PurchaseRequest, Enrollment
from auth import create_access_token, token_required, admin_required, student_required


def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)
    Config.init_dirs()

    CORS(app, resources={r"/api/*": {"origins": "*"}})
    db.init_app(app)

    with app.app_context():
        db.create_all()
        _ensure_sqlite_columns()
        seed_initial_data()

    register_routes(app)
    return app


def _ensure_sqlite_columns():
    """Safely adds new columns if upgrading an existing SQLite DB."""
    from sqlalchemy import text, inspect

    inspector = inspect(db.engine)
    user_cols = {c["name"] for c in inspector.get_columns("users")}
    if "ban_reason" not in user_cols:
        db.session.execute(text("ALTER TABLE users ADD COLUMN ban_reason TEXT"))

    lesson_cols = {c["name"] for c in inspector.get_columns("lessons")}
    for col in ("video_url", "download_url", "pdf_url"):
        if col not in lesson_cols:
            db.session.execute(text(f"ALTER TABLE lessons ADD COLUMN {col} VARCHAR(500)"))
    db.session.commit()


def seed_initial_data():
    if not User.query.filter_by(role="admin").first():
        admin = User(
            full_name="مدير المنصة",
            username="Future Center01",
            phone="01000000000",
            email="admin@future-center.edu",
            role="admin",
        )
        admin.set_password("future2455center$$@##&@@")
        db.session.add(admin)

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
        db.session.add(s1)

    db.session.commit()


def _generate_student_code() -> str:
    last_student = User.query.filter_by(role="student").order_by(User.id.desc()).first()
    next_num = 1001 + (last_student.id if last_student else 0)
    return f"FUT-{next_num}"


def register_routes(app: Flask):
    @app.route("/api/health", methods=["GET"])
    def health():
        return jsonify({"status": "ok", "platform": "Future Educational Platform"})

    # ==================== AUTHENTICATION ====================
    @app.route("/api/auth/register", methods=["POST"])
    def register_student():
        data = request.get_json(silent=True) or {}
        full_name = (data.get("full_name") or "").strip()
        username = (data.get("username") or "").strip()
        phone = (data.get("phone") or "").strip()
        email = (data.get("email") or "").strip() or None
        password = data.get("password") or ""
        hwid = (data.get("hwid") or "").strip()

        if not full_name or not username or not phone or len(password) < 6:
            return jsonify({"error": "يرجى إدخال الاسم الكامل واسم المستخدم ورقم الهاتف وكلمة مرور لا تقل عن 6 أحرف"}), 400

        if not hwid:
            return jsonify({"error": "لم يتم التعرف على بصمة الجهاز"}), 400

        # 1 Device = 1 Student Account strictly
        existing_device_owner = User.query.filter_by(role="student", hwid=hwid).first()
        if existing_device_owner:
            return jsonify({
                "error": "هذا الجهاز مرتبط بحساب طالب آخر بالفعل، لا يمكن إنشاء أكثر من حساب على نفس الجهاز"
            }), 403

        if User.query.filter((User.username == username) | (User.phone == phone)).first():
            return jsonify({"error": "اسم المستخدم أو رقم الهاتف مسجل مسبقاً"}), 409

        if email and User.query.filter_by(email=email).first():
            return jsonify({"error": "البريد الإلكتروني مسجل مسبقاً"}), 409

        student = User(
            full_name=full_name,
            username=username,
            phone=phone,
            email=email,
            role="student",
            student_code=_generate_student_code(),
            hwid=hwid,
            hwid_bound_at=datetime.now(timezone.utc),
        )
        student.set_password(password)
        db.session.add(student)
        db.session.commit()

        token = create_access_token(student)
        return jsonify({"token": token, "user": student.to_dict()}), 201

    @app.route("/api/auth/login", methods=["POST"])
    def login():
        data = request.get_json(silent=True) or {}
        identifier = (data.get("identifier") or data.get("username") or "").strip()
        password = data.get("password") or ""
        hwid = (data.get("hwid") or "").strip()

        if not identifier or not password:
            return jsonify({"error": "يرجى إدخال اسم المستخدم/الهاتف وكلمة المرور"}), 400

        user = User.query.filter(
            (User.username == identifier) | (User.phone == identifier) | (User.email == identifier)
        ).first()

        if not user or not user.check_password(password):
            return jsonify({"error": "بيانات الدخول غير صحيحة"}), 401

        if not user.is_active:
            return jsonify({"error": "تم إيقاف هذا الحساب، تواصل مع الإدارة"}), 403

        # Strict 1-to-1 HWID Lock for Students
        if user.role == "student":
            if not hwid:
                return jsonify({"error": "لم يتم التعرف على بصمة الجهاز"}), 400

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
        old_pw = data.get("old_password") or ""
        new_pw = data.get("new_password") or ""
        if not g.current_user.check_password(old_pw):
            return jsonify({"error": "كلمة المرور الحالية غير صحيحة"}), 400
        if len(new_pw) < 6:
            return jsonify({"error": "كلمة المرور الجديدة يجب أن تكون 6 أحرف على الأقل"}), 400
        g.current_user.set_password(new_pw)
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
    @student_required
    def create_purchase_request():
        data = request.get_json(silent=True) or {}
        course_id = data.get("course_id")
        notes = (data.get("notes") or "").strip() or None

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

        file_path = os.path.join(app.config["VIDEOS_FOLDER"], lesson.video_filename)
        if not os.path.exists(file_path):
            return jsonify({"error": "ملف الفيديو غير موجود على السيرفر"}), 404

        file_size = os.path.getsize(file_path)
        range_header = request.headers.get("Range")
        mime_type = mimetypes.guess_type(file_path)[0] or "video/mp4"

        if not range_header:
            return send_file(file_path, mimetype=mime_type, as_attachment=False)

        match = re.match(r"bytes=(\d+)-(\d*)", range_header)
        if not match:
            return Response(status=416)

        start = int(match.group(1))
        end = int(match.group(2)) if match.group(2) else file_size - 1
        end = min(end, file_size - 1)
        length = end - start + 1

        with open(file_path, "rb") as f:
            f.seek(start)
            data = f.read(length)

        resp = Response(data, 206, mimetype=mime_type, direct_passthrough=True)
        resp.headers.add("Content-Range", f"bytes {start}-{end}/{file_size}")
        resp.headers.add("Accept-Ranges", "bytes")
        resp.headers.add("Content-Length", str(length))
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

        return send_from_directory(app.config["PDFS_FOLDER"], lesson.pdf_filename, as_attachment=True)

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
        full_name = (data.get("full_name") or "").strip()
        subject = (data.get("subject") or "").strip()
        bio = (data.get("bio") or "").strip()
        avatar_url = (data.get("avatar_url") or "").strip() or None
        username = (data.get("username") or "").strip() or f"teacher_{uuid.uuid4().hex[:6]}"
        phone = (data.get("phone") or "").strip() or None
        password = data.get("password") or "Teacher@123"

        if not full_name or not subject:
            return jsonify({"error": "اسم المدرس والتخصص مطلوبان"}), 400

        if User.query.filter_by(username=username).first():
            return jsonify({"error": "اسم المستخدم موجود مسبقاً"}), 409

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
        for field in ("full_name", "subject", "bio", "avatar_url", "phone"):
            if field in data:
                setattr(teacher, field, data[field])
        if "is_active" in data:
            teacher.is_active = bool(data["is_active"])
        db.session.commit()
        return jsonify({"teacher": teacher.to_dict()})

    @app.route("/api/admin/teachers/<int:teacher_id>", methods=["DELETE"])
    @admin_required
    def admin_delete_teacher(teacher_id: int):
        teacher = User.query.filter_by(id=teacher_id, role="teacher").first_or_404()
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
        teacher_id = data.get("teacher_id")
        title = (data.get("title") or "").strip()
        description = (data.get("description") or "").strip()
        price = float(data.get("price") or 0.0)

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
        title = (request.form.get("title") or json_data.get("title") or "").strip()
        description = (request.form.get("description") or json_data.get("description") or "").strip()
        order_raw = request.form.get("order_index") or json_data.get("order_index") or (len(course.lessons) + 1)
        order_index = int(order_raw)
        is_encrypted_upload = str(
            request.form.get("is_encrypted_upload") or json_data.get("is_encrypted_upload") or "false"
        ).lower() == "true"

        video_url = (request.form.get("video_url") or json_data.get("video_url") or "").strip() or None
        download_url = (request.form.get("download_url") or json_data.get("download_url") or "").strip() or None
        pdf_url = (request.form.get("pdf_url") or json_data.get("pdf_url") or "").strip() or None

        if not title:
            return jsonify({"error": "عنوان المحاضرة مطلوب"}), 400

        video_filename = None
        pdf_filename = None

        video_file = request.files.get("video")
        if video_file and video_file.filename:
            ext = os.path.splitext(secure_filename(video_file.filename))[1] or ".mp4"
            video_filename = f"lesson_{course.id}_{uuid.uuid4().hex[:10]}{ext}"
            video_file.save(os.path.join(app.config["VIDEOS_FOLDER"], video_filename))

        pdf_file = request.files.get("pdf")
        if pdf_file and pdf_file.filename:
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
        for folder, fname in (
            (app.config["VIDEOS_FOLDER"], lesson.video_filename),
            (app.config["PDFS_FOLDER"], lesson.pdf_filename),
        ):
            if fname:
                path = os.path.join(folder, fname)
                if os.path.exists(path):
                    os.remove(path)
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
        reason = (data.get("reason") or "").strip() or "لم يتم تأكيد الدفع"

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
        q = (request.args.get("q") or "").strip()
        query = User.query.filter_by(role="student")
        if q:
            like = f"%{q}%"
            query = query.filter(
                (User.full_name.ilike(like))
                | (User.phone.ilike(like))
                | (User.student_code.ilike(like))
                | (User.username.ilike(like))
            )
        students = query.order_by(User.id.desc()).all()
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
        new_password = data.get("new_password") or ""
        if len(new_password) < 6:
            return jsonify({"error": "كلمة المرور الجديدة يجب أن تكون 6 أحرف على الأقل"}), 400

        student.set_password(new_password)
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
        reason = (data.get("reason") or "").strip() or "مخالفة سياسات المنصة"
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
    app.run(host="0.0.0.0", port=5000, debug=True)
