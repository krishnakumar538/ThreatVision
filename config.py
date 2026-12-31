"""Application configuration classes for ThreatVision."""
from __future__ import annotations

import hashlib
import os
import secrets
from datetime import timedelta
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")
IS_VERCEL = bool(os.getenv("VERCEL") or os.getenv("VERCEL_ENV"))
TMP_DIR = Path("/tmp/threatvision") if os.name != "nt" else Path(os.getenv("TEMP", str(BASE_DIR / "instance"))) / "threatvision"


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw.strip())
    except ValueError:
        return default


def _normalize_database_url(url: str) -> str:
    if url.startswith("postgres://"):
        return url.replace("postgres://", "postgresql+psycopg://", 1)
    if url.startswith("postgresql://"):
        return url.replace("postgresql://", "postgresql+psycopg://", 1)
    return url


def _clean_env(name: str, default: str = "") -> str:
    return (os.getenv(name) or default).strip()


def _resolve_mail_settings() -> dict:
    username = _clean_env("MAIL_USERNAME")
    password = _clean_env("MAIL_PASSWORD")
    server = _clean_env("MAIL_SERVER")
    if not server and username.lower().endswith("@gmail.com"):
        server = "smtp.gmail.com"
    if "gmail.com" in server.lower():
        compact = password.replace(" ", "")
        if len(compact) == 16:
            password = compact

    port = _env_int("MAIL_PORT", 587)
    raw_tls = os.getenv("MAIL_USE_TLS")
    raw_ssl = os.getenv("MAIL_USE_SSL")
    if port == 465 and raw_ssl is None:
        use_ssl = True
        use_tls = False
    else:
        use_ssl = _env_bool("MAIL_USE_SSL", False)
        use_tls = _env_bool("MAIL_USE_TLS", not use_ssl)

    sender = _clean_env("MAIL_DEFAULT_SENDER")
    if (not sender or sender == "noreply@threatvision.local") and username:
        sender = username
    elif not sender:
        sender = "noreply@threatvision.local"

    return {
        "server": server,
        "port": port,
        "use_tls": use_tls,
        "use_ssl": use_ssl,
        "username": username,
        "password": password,
        "sender": sender,
    }


_MAIL_CFG = _resolve_mail_settings()


class BaseConfig:
    """Shared base configuration."""

    APP_NAME = "ThreatVision"
    APP_FULL_NAME = "ThreatVision: Global Threat Intelligence"
    APP_ENV = os.getenv("APP_ENV", "development").lower()
    DEBUG = False
    TESTING = False

    SECRET_KEY = os.getenv("SECRET_KEY") or secrets.token_hex(32)
    APP_BASE_URL = os.getenv("APP_BASE_URL", "http://localhost:5000").rstrip("/")
    PREFERRED_URL_SCHEME = os.getenv("PREFERRED_URL_SCHEME", "http")

    # Database
    SQLALCHEMY_DATABASE_URI = _normalize_database_url(
        os.getenv("DATABASE_URL", f"sqlite:///{(BASE_DIR / 'instance' / 'threatvision.db').as_posix()}")
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {
        "pool_pre_ping": True,
    }

    # Session / Cookies
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _env_bool("SESSION_COOKIE_SECURE", False)
    REMEMBER_COOKIE_HTTPONLY = True
    REMEMBER_COOKIE_SAMESITE = "Lax"
    REMEMBER_COOKIE_SECURE = _env_bool("SESSION_COOKIE_SECURE", False)
    SESSION_IDLE_TIMEOUT_MINUTES = _env_int("SESSION_IDLE_TIMEOUT_MINUTES", 30)
    SESSION_ABSOLUTE_TIMEOUT_HOURS = _env_int("SESSION_ABSOLUTE_TIMEOUT_HOURS", 12)
    PERMANENT_SESSION_LIFETIME = timedelta(hours=SESSION_ABSOLUTE_TIMEOUT_HOURS)

    # CSRF
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600
    WTF_CSRF_HEADERS = ["X-CSRFToken", "X-CSRF-Token"]

    # Uploads (outside static web root)
    UPLOAD_DIR = str(
        Path(os.getenv("UPLOAD_DIR", str(BASE_DIR / "instance" / "uploads"))).resolve()
    )
    MAX_UPLOAD_SIZE_MB = _env_int("MAX_UPLOAD_SIZE_MB", 5)
    MAX_CONTENT_LENGTH = MAX_UPLOAD_SIZE_MB * 1024 * 1024
    ALLOWED_AVATAR_EXTENSIONS = {"png", "jpg", "jpeg", "webp"}
    ALLOWED_REPORT_EXTENSIONS = {"pdf", "docx", "txt", "html", "htm"}

    # OAuth (Google)
    GOOGLE_CLIENT_ID = os.getenv("GOOGLE_CLIENT_ID", "")
    GOOGLE_CLIENT_SECRET = os.getenv("GOOGLE_CLIENT_SECRET", "")

    # Mail
    MAIL_SERVER = _MAIL_CFG["server"]
    MAIL_PORT = _MAIL_CFG["port"]
    MAIL_USE_TLS = _MAIL_CFG["use_tls"]
    MAIL_USE_SSL = _MAIL_CFG["use_ssl"]
    MAIL_USERNAME = _MAIL_CFG["username"]
    MAIL_PASSWORD = _MAIL_CFG["password"]
    MAIL_DEFAULT_SENDER = _MAIL_CFG["sender"]
    MAIL_SUPPRESS_SEND = False

    # AI & RAG
    AI_PROVIDER = os.getenv("AI_PROVIDER", "none").strip().lower()
    AI_API_KEY = os.getenv("AI_API_KEY", "").strip()
    AI_MODEL = os.getenv("AI_MODEL", "").strip()
    AI_BASE_URL = os.getenv("AI_BASE_URL", "").strip()
    AI_DAILY_QUOTA = _env_int("AI_DAILY_QUOTA", 200)
    AI_RATE_LIMIT = os.getenv("AI_RATE_LIMIT", "20 per minute")
    AI_TIMEOUT_SECONDS = _env_int("AI_TIMEOUT_SECONDS", 25)

    EMBEDDING_PROVIDER = os.getenv("EMBEDDING_PROVIDER", "local").strip().lower()
    EMBEDDING_API_KEY = os.getenv("EMBEDDING_API_KEY", "").strip()
    EMBEDDING_MODEL = os.getenv("EMBEDDING_MODEL", "text-embedding-3-small").strip()

    # External threat intel APIs
    NVD_API_KEY = os.getenv("NVD_API_KEY", "").strip()
    VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    GOOGLE_SAFE_BROWSING_API_KEY = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()
    PHISHTANK_API_KEY = os.getenv("PHISHTANK_API_KEY", "").strip()

    # Scheduler
    SCHEDULER_ENABLED = _env_bool("SCHEDULER_ENABLED", False)
    NEWS_SYNC_INTERVAL_MINUTES = _env_int("NEWS_SYNC_INTERVAL_MINUTES", 60)
    NVD_SYNC_INTERVAL_MINUTES = _env_int("NVD_SYNC_INTERVAL_MINUTES", 60)
    KEV_SYNC_INTERVAL_MINUTES = _env_int("KEV_SYNC_INTERVAL_MINUTES", 1440)
    CERTIN_SYNC_INTERVAL_MINUTES = _env_int("CERTIN_SYNC_INTERVAL_MINUTES", 360)
    ADVISORY_SYNC_INTERVAL_MINUTES = _env_int("ADVISORY_SYNC_INTERVAL_MINUTES", 180)

    # Rate Limiting
    RATELIMIT_STORAGE_URI = os.getenv("RATELIMIT_STORAGE_URI", "memory://")
    RATELIMIT_HEADERS_ENABLED = True
    RATELIMIT_DEFAULT = "300 per minute"

    # Socket.IO
    SOCKETIO_MESSAGE_QUEUE = os.getenv("SOCKETIO_MESSAGE_QUEUE", "") or None
    SOCKETIO_ASYNC_MODE = os.getenv("SOCKETIO_ASYNC_MODE", "threading")

    # Security headers
    ENABLE_HSTS = _env_bool("ENABLE_HSTS", False)
    LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")

    # Token TTLs
    EMAIL_VERIFY_MAX_AGE = 86400  # 24 hours
    PASSWORD_RESET_MAX_AGE = 3600  # 1 hour

    # Supported languages (17 languages)
    SUPPORTED_LANGUAGES = [
        {"code": "en", "name": "English", "native": "English", "rtl": False},
        {"code": "ta", "name": "Tamil", "native": "தமிழ்", "rtl": False},
        {"code": "hi", "name": "Hindi", "native": "हिन्दी", "rtl": False},
        {"code": "te", "name": "Telugu", "native": "తెలుగు", "rtl": False},
        {"code": "ml", "name": "Malayalam", "native": "മലയാളം", "rtl": False},
        {"code": "kn", "name": "Kannada", "native": "ಕನ್ನಡ", "rtl": False},
        {"code": "bn", "name": "Bengali", "native": "বাংলা", "rtl": False},
        {"code": "mr", "name": "Marathi", "native": "मराठी", "rtl": False},
        {"code": "gu", "name": "Gujarati", "native": "ગુજરાતી", "rtl": False},
        {"code": "pa", "name": "Punjabi", "native": "ਪੰਜਾਬੀ", "rtl": False},
        {"code": "fr", "name": "French", "native": "Français", "rtl": False},
        {"code": "de", "name": "German", "native": "Deutsch", "rtl": False},
        {"code": "es", "name": "Spanish", "native": "Español", "rtl": False},
        {"code": "ar", "name": "Arabic", "native": "العربية", "rtl": True},
        {"code": "zh", "name": "Chinese", "native": "中文", "rtl": False},
        {"code": "ja", "name": "Japanese", "native": "日本語", "rtl": False},
        {"code": "ko", "name": "Korean", "native": "한국어", "rtl": False},
    ]
    RTL_LANGUAGES = {"ar", "he", "fa", "ur"}

    # External HTTP defaults
    HTTP_TIMEOUT_SECONDS = 12.0
    HTTP_MAX_RETRIES = 3
    CACHE_DEFAULT_TTL_SECONDS = 900  # 15 min


class DevelopmentConfig(BaseConfig):
    APP_ENV = "development"
    DEBUG = _env_bool("FLASK_DEBUG", True)
    SCHEDULER_ENABLED = _env_bool("SCHEDULER_ENABLED", True)
    SESSION_COOKIE_SECURE = _env_bool("SESSION_COOKIE_SECURE", False)
    REMEMBER_COOKIE_SECURE = _env_bool("SESSION_COOKIE_SECURE", False)


class ProductionConfig(BaseConfig):
    APP_ENV = "production"
    DEBUG = False
    TESTING = False
    SESSION_COOKIE_SECURE = True
    REMEMBER_COOKIE_SECURE = True
    ENABLE_HSTS = True
    PREFERRED_URL_SCHEME = "https"
    SCHEDULER_ENABLED = _env_bool("SCHEDULER_ENABLED", False)

    @classmethod
    def validate(cls) -> None:
        if not os.getenv("SECRET_KEY"):
            raise RuntimeError("SECRET_KEY must be set in production.")
        if "sqlite" in os.getenv("DATABASE_URL", "sqlite://").lower():
            raise RuntimeError("Production DATABASE_URL must point to PostgreSQL, not SQLite.")


def _vercel_db_uri() -> str:
    raw = (os.getenv("DATABASE_URL") or "").strip()
    if not raw or (raw.startswith("sqlite:///") and not raw.startswith("sqlite:////tmp")):
        return f"sqlite:///{(TMP_DIR / 'threatvision.db').as_posix()}"
    return _normalize_database_url(raw)


def _vercel_upload_dir() -> str:
    raw = (os.getenv("UPLOAD_DIR") or "").strip()
    if not raw or not Path(raw).is_absolute() or (os.name != "nt" and not raw.startswith("/tmp")):
        return str((TMP_DIR / "uploads").resolve())
    return str(Path(raw).resolve())


def _vercel_secret_key() -> str:
    explicit = (os.getenv("SECRET_KEY") or "").strip()
    if explicit:
        return explicit
    # Keep CSRF/session signatures consistent across serverless containers when SECRET_KEY
    # isn't configured yet; always set a strong SECRET_KEY in Vercel Environment Variables.
    seed = os.getenv("VERCEL_PROJECT_PRODUCTION_URL") or os.getenv("VERCEL_URL") or "threatvision-vercel-fallback"
    return hashlib.sha256(f"threatvision-csrf:{seed}".encode("utf-8")).hexdigest()


def _engine_options_for_uri(uri: str) -> dict:
    if uri.startswith("sqlite"):
        return {}
    opts: dict = {"pool_pre_ping": True}
    # Supabase / PgBouncer transaction pooler (port 6543) requires disabling prepared statements in psycopg3
    if "psycopg" in uri and ":6543" in uri:
        opts["connect_args"] = {"prepare_threshold": None}
    return opts


class VercelConfig(BaseConfig):
    """Serverless-safe config for Vercel (read-only filesystem except /tmp, no background scheduler)."""

    APP_ENV = "production"
    DEBUG = False
    TESTING = False
    SECRET_KEY = _vercel_secret_key()
    PREFERRED_URL_SCHEME = "https"
    SESSION_COOKIE_SECURE = True
    REMEMBER_COOKIE_SECURE = True
    WTF_CSRF_SSL_STRICT = True
    ENABLE_HSTS = True
    SCHEDULER_ENABLED = False
    SOCKETIO_ASYNC_MODE = "threading"
    UPLOAD_DIR = _vercel_upload_dir()
    SQLALCHEMY_DATABASE_URI = _vercel_db_uri()
    SQLALCHEMY_ENGINE_OPTIONS = _engine_options_for_uri(SQLALCHEMY_DATABASE_URI)


class TestingConfig(BaseConfig):
    APP_ENV = "testing"
    DEBUG = False
    TESTING = True
    SECRET_KEY = "test-secret-key-not-for-production-only-for-automated-tests-12345"
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    SQLALCHEMY_ENGINE_OPTIONS = {}
    WTF_CSRF_ENABLED = True
    MAIL_SUPPRESS_SEND = True
    SCHEDULER_ENABLED = False
    RATELIMIT_ENABLED = True
    RATELIMIT_STORAGE_URI = "memory://"
    SESSION_COOKIE_SECURE = False
    REMEMBER_COOKIE_SECURE = False
    AI_PROVIDER = "none"
    AI_RATE_LIMIT = "20 per minute"


CONFIG_MAP = {
    "development": DevelopmentConfig,
    "production": ProductionConfig,
    "vercel": VercelConfig,
    "testing": TestingConfig,
}


def get_config(name: str | None = None):
    if name is None and IS_VERCEL:
        return VercelConfig
    env_name = (name or os.getenv("APP_ENV") or "development").strip().lower()
    return CONFIG_MAP.get(env_name, DevelopmentConfig)
