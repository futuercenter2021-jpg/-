from datetime import datetime, timezone
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash

db = SQLAlchemy()


def utc_now():
    return datetime.now(timezone.utc)


class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    full_name = db.Column(db.String(150), nullable=False)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    phone = db.Column(db.String(30), unique=True, nullable=True, index=True)
    email = db.Column(db.String(150), unique=True, nullable=True)
    password_hash = db.Column(db.String(255), nullable=False)
    # HMAC-SHA256 of the raw password (server secret), used only to enforce
    # the "no duplicate passwords between accounts" rule without storing a
    # second reversible copy. NULL for accounts created before this column.
    password_fingerprint = db.Column(db.String(64), unique=True, nullable=True, index=True)
    role = db.Column(db.String(20), nullable=False, default="student", index=True)  # admin | teacher | student

    # Student-specific fields
    student_code = db.Column(db.String(30), unique=True, nullable=True, index=True)
    hwid = db.Column(db.String(128), nullable=True, index=True)
    hwid_bound_at = db.Column(db.DateTime, nullable=True)

    # Teacher-specific fields
    subject = db.Column(db.String(120), nullable=True)
    bio = db.Column(db.Text, nullable=True)
    avatar_url = db.Column(db.String(255), nullable=True)

    is_active = db.Column(db.Boolean, default=True, nullable=False)
    ban_reason = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False)

    # Relationships
    courses = db.relationship("Course", backref="teacher", lazy=True, cascade="all, delete-orphan")
    enrollments = db.relationship(
        "Enrollment",
        foreign_keys="Enrollment.student_id",
        backref="student",
        lazy=True,
        cascade="all, delete-orphan",
    )
    purchase_requests = db.relationship(
        "PurchaseRequest",
        foreign_keys="PurchaseRequest.student_id",
        backref="student",
        lazy=True,
        cascade="all, delete-orphan",
    )

    def set_password(self, raw_password: str):
        self.password_hash = generate_password_hash(raw_password)

    def check_password(self, raw_password: str) -> bool:
        return check_password_hash(self.password_hash, raw_password)

    def to_dict(self, include_sensitive: bool = False):
        data = {
            "id": self.id,
            "full_name": self.full_name,
            "username": self.username,
            "phone": self.phone,
            "email": self.email,
            "role": self.role,
            "student_code": self.student_code,
            "subject": self.subject,
            "bio": self.bio,
            "avatar_url": self.avatar_url,
            "is_active": self.is_active,
            "ban_reason": self.ban_reason,
            "hwid_bound": bool(self.hwid),
            "hwid_bound_at": self.hwid_bound_at.isoformat() if self.hwid_bound_at else None,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }
        if include_sensitive:
            data["hwid"] = self.hwid
        return data


class Course(db.Model):
    __tablename__ = "courses"

    id = db.Column(db.Integer, primary_key=True)
    teacher_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, nullable=True)
    price = db.Column(db.Float, nullable=False, default=0.0)
    thumbnail_url = db.Column(db.String(255), nullable=True)
    is_published = db.Column(db.Boolean, default=True, nullable=False)
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False)

    lessons = db.relationship(
        "Lesson",
        backref="course",
        lazy=True,
        order_by="Lesson.order_index.asc()",
        cascade="all, delete-orphan",
    )
    enrollments = db.relationship("Enrollment", backref="course", lazy=True, cascade="all, delete-orphan")
    purchase_requests = db.relationship("PurchaseRequest", backref="course", lazy=True, cascade="all, delete-orphan")

    def to_dict(self):
        return {
            "id": self.id,
            "teacher_id": self.teacher_id,
            "teacher_name": self.teacher.full_name if self.teacher else None,
            "teacher_subject": self.teacher.subject if self.teacher else None,
            "title": self.title,
            "description": self.description,
            "price": self.price,
            "thumbnail_url": self.thumbnail_url,
            "is_published": self.is_published,
            "lessons_count": len(self.lessons),
            "enrolled_count": len(self.enrollments),
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class Lesson(db.Model):
    __tablename__ = "lessons"

    id = db.Column(db.Integer, primary_key=True)
    course_id = db.Column(db.Integer, db.ForeignKey("courses.id", ondelete="CASCADE"), nullable=False, index=True)
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, nullable=True)
    order_index = db.Column(db.Integer, default=1, nullable=False)
    duration_seconds = db.Column(db.Integer, default=0, nullable=False)
    video_filename = db.Column(db.String(255), nullable=True)
    video_url = db.Column(db.String(500), nullable=True)
    download_url = db.Column(db.String(500), nullable=True)
    pdf_filename = db.Column(db.String(255), nullable=True)
    pdf_url = db.Column(db.String(500), nullable=True)
    is_encrypted_upload = db.Column(db.Boolean, default=False, nullable=False)
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False)

    def to_dict(self):
        return {
            "id": self.id,
            "course_id": self.course_id,
            "title": self.title,
            "description": self.description,
            "order_index": self.order_index,
            "duration_seconds": self.duration_seconds,
            "has_video": bool(self.video_filename or self.video_url),
            "has_download": bool(self.video_filename or self.download_url),
            "video_url": self.video_url,
            "download_url": self.download_url,
            "has_pdf": bool(self.pdf_filename or self.pdf_url),
            "pdf_url": self.pdf_url,
            "is_encrypted_upload": self.is_encrypted_upload,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class PurchaseRequest(db.Model):
    __tablename__ = "purchase_requests"

    id = db.Column(db.Integer, primary_key=True)
    student_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    course_id = db.Column(db.Integer, db.ForeignKey("courses.id", ondelete="CASCADE"), nullable=False, index=True)
    status = db.Column(db.String(20), nullable=False, default="pending", index=True)  # pending | approved | rejected
    rejection_reason = db.Column(db.Text, nullable=True)
    notes = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False)
    reviewed_at = db.Column(db.DateTime, nullable=True)
    reviewed_by = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True)

    def to_dict(self):
        return {
            "id": self.id,
            "student_id": self.student_id,
            "student_name": self.student.full_name if self.student else None,
            "student_phone": self.student.phone if self.student else None,
            "student_code": self.student.student_code if self.student else None,
            "course_id": self.course_id,
            "course_title": self.course.title if self.course else None,
            "course_price": self.course.price if self.course else None,
            "teacher_name": self.course.teacher.full_name if (self.course and self.course.teacher) else None,
            "status": self.status,
            "rejection_reason": self.rejection_reason,
            "notes": self.notes,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "reviewed_at": self.reviewed_at.isoformat() if self.reviewed_at else None,
        }


class Enrollment(db.Model):
    __tablename__ = "enrollments"

    id = db.Column(db.Integer, primary_key=True)
    student_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    course_id = db.Column(db.Integer, db.ForeignKey("courses.id", ondelete="CASCADE"), nullable=False, index=True)
    enrolled_at = db.Column(db.DateTime, default=utc_now, nullable=False)
    granted_by = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True)

    __table_args__ = (
        db.UniqueConstraint("student_id", "course_id", name="uq_student_course_enrollment"),
    )

    def to_dict(self):
        return {
            "id": self.id,
            "student_id": self.student_id,
            "course_id": self.course_id,
            "course_title": self.course.title if self.course else None,
            "teacher_name": self.course.teacher.full_name if (self.course and self.course.teacher) else None,
            "enrolled_at": self.enrolled_at.isoformat() if self.enrolled_at else None,
        }
