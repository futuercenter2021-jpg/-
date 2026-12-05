import os
import secrets
from datetime import timedelta

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
SECRETS_DIR = os.path.join(BASE_DIR, ".secrets")


def _read_or_create_secret(file_name: str, env_name: str) -> str:
    """Return a signing secret that stays stable across restarts/workers.

    Resolution order:
      1. Environment variable (recommended for production / hosting panels).
      2. A persisted file inside backend-api/.secrets (created atomically on
         first run, permissions 0600 where supported).

    A stable secret is required because with several Gunicorn workers each
    process imports this module separately. A random per-process secret would
    make tokens issued by one worker fail on every other worker, and would
    invalidate all sessions on each restart.
    """
    env_value = (os.environ.get(env_name) or "").strip()
    if env_value:
        if len(env_value) < 32:
            print(
                f"[SECURITY WARNING] {env_name} is shorter than 32 characters. "
                "Use a long random value in production."
            )
        return env_value

    os.makedirs(SECRETS_DIR, exist_ok=True)
    path = os.path.join(SECRETS_DIR, file_name)

    for _ in range(5):
        try:
            with open(path, "r", encoding="utf-8") as fh:
                value = fh.read().strip()
            if len(value) >= 32:
                return value
        except FileNotFoundError:
            pass
        except OSError as exc:
            print(f"[SECURITY WARNING] Cannot read {path}: {exc}")

        # Atomic create so concurrent workers agree on the same value.
        generated = secrets.token_urlsafe(48)
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(generated)
            print(
                f"[SECURITY INFO] Generated {file_name}. "
                f"Set {env_name} in production to control this value explicitly."
            )
            return generated
        except FileExistsError:
            continue  # Another worker created it; read it on the next loop.
        except OSError as exc:
            print(f"[SECURITY WARNING] Cannot persist {env_name}: {exc}")

    # Last resort: ephemeral secret (single worker only).
    print(
        f"[SECURITY WARNING] Using an ephemeral {env_name}. "
        "Sessions will be invalidated on restart."
    )
    return secrets.token_urlsafe(48)


def _normalize_database_url(raw: str | None) -> str:
    if not raw:
        return f"sqlite:///{os.path.join(BASE_DIR, 'future_platform.db')}"
    # Heroku/Railway still hand out the deprecated postgres:// scheme.
    if raw.startswith("postgres://"):
        return "postgresql://" + raw[len("postgres://"):]
    return raw


def _parse_days(value: str | None, default: int = 7) -> int:
    try:
        days = int(value) if value is not None else default
    except (TypeError, ValueError):
        days = default
    return max(1, min(days, 30))


def _parse_cors_origins() -> list[str]:
    raw = (os.environ.get("CORS_ORIGINS") or "").strip()
    if raw:
        return [origin.strip() for origin in raw.split(",") if origin.strip()]
    # Default: only the packaged desktop apps (Tauri) and local development.
    # Set CORS_ORIGINS="*" explicitly if you really need any origin.
    return [
        r"^https?://tauri\.localhost(:\d+)?$",
        r"^https?://localhost(:\d+)?$",
        r"^https?://127\.0\.0\.1(:\d+)?$",
    ]


class Config:
    # Secrets MUST be provided via environment in production; stable file
    # fallbacks are generated automatically so local/multi-worker runs work.
    SECRET_KEY = _read_or_create_secret("flask_secret.key", "SECRET_KEY")
    JWT_SECRET_KEY = _read_or_create_secret("jwt_secret.key", "JWT_SECRET_KEY")

    # Shared signing key used to prove that a device fingerprint (HWID) was
    # produced by the packaged desktop app and not by a plain web page.
    # The same value is compiled into the student Tauri app (hwid.rs), so
    # changing it requires rebuilding the app. Treat it as an obfuscation
    # layer, not a strong secret against a determined reverse engineer.
    DEVICE_ATTESTATION_SECRET = (
        os.environ.get("DEVICE_ATTESTATION_SECRET")
        or "FUT_HWID_ATTEST_V1|9f2c7b1e5d4a8c3f6e0b9d2a7c5e1f4b8a3d6c9e2f5b7a0d4c8e1f3b6a9d2c5e"
    )
    JWT_EXPIRATION = timedelta(days=_parse_days(os.environ.get("JWT_EXPIRATION_DAYS")))

    # Supports SQLite by default, or PostgreSQL via DATABASE_URL env var
    SQLALCHEMY_DATABASE_URI = _normalize_database_url(os.environ.get("DATABASE_URL"))
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    # Avoid "database is locked" errors when SQLite is used with threads.
    SQLALCHEMY_ENGINE_OPTIONS = (
        {"connect_args": {"timeout": 30, "check_same_thread": False}}
        if SQLALCHEMY_DATABASE_URI.startswith("sqlite:")
        else {}
    )

    UPLOAD_FOLDER = os.path.join(BASE_DIR, "storage")
    VIDEOS_FOLDER = os.path.join(UPLOAD_FOLDER, "videos")
    PDFS_FOLDER = os.path.join(UPLOAD_FOLDER, "pdfs")
    AVATARS_FOLDER = os.path.join(UPLOAD_FOLDER, "avatars")
    MAX_CONTENT_LENGTH = 2 * 1024 * 1024 * 1024  # 2 GB max upload

    CORS_ORIGINS = _parse_cors_origins()

    # Only seed demo teachers/students (with well-known passwords) in
    # non-production environments. Set SEED_DEMO_DATA=0 in production.
    SEED_DEMO_DATA = (os.environ.get("SEED_DEMO_DATA", "1").strip().lower()
                      not in ("0", "false", "no", "off"))

    # Trust X-Forwarded-For only when running behind a reverse proxy
    # (Railway/Heroku/Nginx). Used for rate limiting, never for auth.
    TRUST_PROXY = (os.environ.get("TRUST_PROXY", "1").strip().lower()
                   not in ("0", "false", "no", "off"))

    ALLOWED_VIDEO_EXTENSIONS = {".mp4", ".mkv", ".webm", ".mov", ".m4v", ".avi", ".enc"}
    ALLOWED_PDF_EXTENSIONS = {".pdf"}

    @staticmethod
    def init_dirs():
        for folder in (
            Config.UPLOAD_FOLDER,
            Config.VIDEOS_FOLDER,
            Config.PDFS_FOLDER,
            Config.AVATARS_FOLDER,
        ):
            os.makedirs(folder, exist_ok=True)
