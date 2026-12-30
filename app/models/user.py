"""User, profile, OAuth, preferences, and session tracking models."""
from __future__ import annotations

from flask_login import UserMixin

from app.extensions import db
from app.models.base import SoftDeleteMixin, TimestampMixin, utcnow


class User(UserMixin, TimestampMixin, SoftDeleteMixin, db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(255), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=True)  # Nullable for OAuth-only users
    role = db.Column(db.String(32), nullable=False, default="user", index=True)  # user | analyst | admin
    is_active_account = db.Column(db.Boolean, nullable=False, default=True)
    is_email_verified = db.Column(db.Boolean, nullable=False, default=False)
    email_verified_at = db.Column(db.DateTime(timezone=True), nullable=True)
    last_login_at = db.Column(db.DateTime(timezone=True), nullable=True)
    failed_login_attempts = db.Column(db.Integer, nullable=False, default=0)
    locked_until = db.Column(db.DateTime(timezone=True), nullable=True)

    profile = db.relationship(
        "UserProfile", back_populates="user", uselist=False, cascade="all, delete-orphan"
    )
    preferences = db.relationship(
        "UserPreference", back_populates="user", uselist=False, cascade="all, delete-orphan"
    )
    oauth_accounts = db.relationship(
        "OAuthAccount", back_populates="user", cascade="all, delete-orphan"
    )
    sessions = db.relationship(
        "UserSession", back_populates="user", cascade="all, delete-orphan"
    )
    notifications = db.relationship(
        "Notification", back_populates="user", cascade="all, delete-orphan"
    )
    saved_reports = db.relationship(
        "SavedReport", back_populates="user", cascade="all, delete-orphan"
    )
    collections = db.relationship(
        "ReportCollection", back_populates="user", cascade="all, delete-orphan"
    )
    chat_messages = db.relationship(
        "ChatHistory", back_populates="user", cascade="all, delete-orphan"
    )
    phishing_checks = db.relationship(
        "PhishingCheck", back_populates="user", cascade="all, delete-orphan"
    )

    @property
    def is_active(self) -> bool:  # type: ignore[override]
        return bool(self.is_active_account and not self.is_deleted)

    def has_role(self, *roles: str) -> bool:
        return self.role in roles

    def to_safe_dict(self) -> dict:
        return {
            "id": self.id,
            "email": self.email,
            "role": self.role,
            "is_email_verified": self.is_email_verified,
            "email_verified_at": self.email_verified_at.isoformat() if self.email_verified_at else None,
            "last_login_at": self.last_login_at.isoformat() if self.last_login_at else None,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "full_name": self.profile.full_name if self.profile else "",
            "avatar_url": f"/profile/avatar/{self.id}" if (self.profile and self.profile.avatar_filename) else None,
        }


class UserProfile(TimestampMixin, db.Model):
    __tablename__ = "user_profiles"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False, index=True
    )
    full_name = db.Column(db.String(160), nullable=False, default="")
    organization = db.Column(db.String(160), nullable=False, default="")
    job_title = db.Column(db.String(120), nullable=False, default="")
    bio = db.Column(db.Text, nullable=False, default="")
    avatar_filename = db.Column(db.String(255), nullable=True)  # stored outside web root
    avatar_mime = db.Column(db.String(64), nullable=True)

    user = db.relationship("User", back_populates="profile")


class OAuthAccount(TimestampMixin, db.Model):
    __tablename__ = "oauth_accounts"
    __table_args__ = (
        db.UniqueConstraint("provider", "provider_subject", name="uq_oauth_provider_subject"),
    )

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    provider = db.Column(db.String(50), nullable=False)  # e.g. 'google'
    provider_subject = db.Column(db.String(255), nullable=False)  # OIDC 'sub'
    email = db.Column(db.String(255), nullable=False)
    email_verified = db.Column(db.Boolean, nullable=False, default=False)

    user = db.relationship("User", back_populates="oauth_accounts")


class UserPreference(TimestampMixin, db.Model):
    __tablename__ = "user_preferences"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False, index=True
    )
    language = db.Column(db.String(12), nullable=False, default="en")
    theme = db.Column(db.String(16), nullable=False, default="light")  # light | dark
    email_notifications = db.Column(db.Boolean, nullable=False, default=True)
    notify_cves = db.Column(db.Boolean, nullable=False, default=True)
    notify_critical_advisories = db.Column(db.Boolean, nullable=False, default=True)
    notify_malware = db.Column(db.Boolean, nullable=False, default=True)
    notify_breaches = db.Column(db.Boolean, nullable=False, default=True)
    notify_news_digest = db.Column(db.Boolean, nullable=False, default=False)
    min_severity = db.Column(db.String(16), nullable=False, default="medium")
    share_telemetry = db.Column(db.Boolean, nullable=False, default=False)
    ai_daily_used = db.Column(db.Integer, nullable=False, default=0)
    ai_quota_reset_date = db.Column(db.Date, nullable=True)

    user = db.relationship("User", back_populates="preferences")

    def to_dict(self) -> dict:
        return {
            "language": self.language,
            "theme": self.theme,
            "email_notifications": self.email_notifications,
            "notify_cves": self.notify_cves,
            "notify_critical_advisories": self.notify_critical_advisories,
            "notify_malware": self.notify_malware,
            "notify_breaches": self.notify_breaches,
            "notify_news_digest": self.notify_news_digest,
            "min_severity": self.min_severity,
            "share_telemetry": self.share_telemetry,
        }


class UserSession(TimestampMixin, db.Model):
    """Server-side tracked sessions for listing & revoking active logins."""

    __tablename__ = "user_sessions"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    session_token_hash = db.Column(db.String(128), unique=True, nullable=False, index=True)
    ip_address = db.Column(db.String(64), nullable=False, default="")
    user_agent = db.Column(db.String(255), nullable=False, default="")
    last_seen_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=False)
    is_revoked = db.Column(db.Boolean, nullable=False, default=False, index=True)

    user = db.relationship("User", back_populates="sessions")

    def to_dict(self, current_hash: str | None = None) -> dict:
        return {
            "id": self.id,
            "ip_address": self.ip_address,
            "user_agent": self.user_agent,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "last_seen_at": self.last_seen_at.isoformat() if self.last_seen_at else None,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "is_current": bool(current_hash and self.session_token_hash == current_hash),
            "is_revoked": self.is_revoked,
        }


class UsedToken(TimestampMixin, db.Model):
    """Tracks single-use tokens (password reset, email verification) to prevent replay."""

    __tablename__ = "used_tokens"

    id = db.Column(db.Integer, primary_key=True)
    token_hash = db.Column(db.String(128), unique=True, nullable=False, index=True)
    purpose = db.Column(db.String(40), nullable=False)  # password_reset | email_verify
    expires_at = db.Column(db.DateTime(timezone=True), nullable=False, index=True)


class EmailOTP(TimestampMixin, db.Model):
    """Stores hashed 6-digit email verification OTPs with expiry and attempt limits."""

    __tablename__ = "email_otps"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    email = db.Column(db.String(255), nullable=False)
    otp_hash = db.Column(db.String(128), nullable=False)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=False, index=True)
    attempts = db.Column(db.Integer, nullable=False, default=0)
    is_used = db.Column(db.Boolean, nullable=False, default=False, index=True)
