import os
from datetime import timedelta

BASE_DIR = os.path.abspath(os.path.dirname(__file__))


class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY", "future-platform-super-secret-key-change-in-prod")
    JWT_SECRET_KEY = os.environ.get("JWT_SECRET_KEY", "future-platform-jwt-secret-key-2026")
    JWT_EXPIRATION = timedelta(days=7)

    # Supports SQLite by default, or PostgreSQL via DATABASE_URL env var
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL",
        f"sqlite:///{os.path.join(BASE_DIR, 'future_platform.db')}"
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    UPLOAD_FOLDER = os.path.join(BASE_DIR, "storage")
    VIDEOS_FOLDER = os.path.join(UPLOAD_FOLDER, "videos")
    PDFS_FOLDER = os.path.join(UPLOAD_FOLDER, "pdfs")
    AVATARS_FOLDER = os.path.join(UPLOAD_FOLDER, "avatars")
    MAX_CONTENT_LENGTH = 2 * 1024 * 1024 * 1024  # 2 GB max upload

    @staticmethod
    def init_dirs():
        for folder in (
            Config.UPLOAD_FOLDER,
            Config.VIDEOS_FOLDER,
            Config.PDFS_FOLDER,
            Config.AVATARS_FOLDER,
        ):
            os.makedirs(folder, exist_ok=True)
