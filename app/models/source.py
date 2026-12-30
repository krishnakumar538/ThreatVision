"""Data source registry and external API TTL cache models."""
from __future__ import annotations

from app.extensions import db
from app.models.base import TimestampMixin


class Source(TimestampMixin, db.Model):
    """Configured threat intelligence feed or API source with trust tier."""

    __tablename__ = "sources"

    id = db.Column(db.Integer, primary_key=True)
    slug = db.Column(db.String(80), unique=True, nullable=False, index=True)
    name = db.Column(db.String(160), nullable=False)
    category = db.Column(db.String(40), nullable=False, index=True)  # news | cve | kev | advisory | actor | phishing | breach
    feed_type = db.Column(db.String(20), nullable=False, default="rss")  # rss | api | manual
    url = db.Column(db.String(500), unique=True, nullable=False)
    trust_tier = db.Column(db.Integer, nullable=False, default=2, index=True)  # 1=official gov/standards, 2=vetted vendor/research, 3=media
    is_enabled = db.Column(db.Boolean, nullable=False, default=True, index=True)
    sync_interval_minutes = db.Column(db.Integer, nullable=False, default=60)
    last_sync_at = db.Column(db.DateTime(timezone=True), nullable=True)
    last_status = db.Column(db.String(40), nullable=False, default="never")  # ok | error | skipped | never
    last_error = db.Column(db.Text, nullable=True)
    items_fetched = db.Column(db.Integer, nullable=False, default=0)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "slug": self.slug,
            "name": self.name,
            "category": self.category,
            "feed_type": self.feed_type,
            "url": self.url,
            "trust_tier": self.trust_tier,
            "is_enabled": self.is_enabled,
            "sync_interval_minutes": self.sync_interval_minutes,
            "last_sync_at": self.last_sync_at.isoformat() if self.last_sync_at else None,
            "last_status": self.last_status,
            "last_error": self.last_error,
            "items_fetched": self.items_fetched,
        }


class ExternalCache(TimestampMixin, db.Model):
    """Persistent TTL cache for external API responses (supports graceful degradation)."""

    __tablename__ = "external_api_cache"

    id = db.Column(db.Integer, primary_key=True)
    cache_key = db.Column(db.String(255), unique=True, nullable=False, index=True)
    source_name = db.Column(db.String(80), nullable=False, index=True)
    payload_json = db.Column(db.Text, nullable=False)
    fetched_at = db.Column(db.DateTime(timezone=True), nullable=False, index=True)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=False, index=True)
