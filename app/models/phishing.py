"""Phishing intelligence check records and analytics snapshots."""
from __future__ import annotations

from app.extensions import db
from app.models.base import TimestampMixin


class PhishingCheck(TimestampMixin, db.Model):
    """Stores URL/email phishing string-analysis & reputation verdicts (never visits URLs)."""

    __tablename__ = "phishing_checks"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    input_type = db.Column(db.String(20), nullable=False, default="url")  # url | email
    target_display = db.Column(db.String(500), nullable=False)  # sanitized/defanged display string
    target_hash = db.Column(db.String(64), nullable=False, index=True)
    heuristic_score = db.Column(db.Integer, nullable=False, default=0)  # 0-100 string indicators only
    risk_level = db.Column(db.String(20), nullable=False, default="info", index=True)
    indicators = db.Column(db.JSON, nullable=False, default=list)
    reputation_results = db.Column(db.JSON, nullable=False, default=list)  # [{source, status, verdict, checked_at}]
    safety_guidance = db.Column(db.Text, nullable=False, default="")

    user = db.relationship("User", back_populates="phishing_checks")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "input_type": self.input_type,
            "target_display": self.target_display,
            "heuristic_score": self.heuristic_score,
            "risk_level": self.risk_level,
            "indicators": self.indicators or [],
            "reputation_results": self.reputation_results or [],
            "safety_guidance": self.safety_guidance,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class AnalyticsSnapshot(TimestampMixin, db.Model):
    """Daily persisted database statistics snapshot for trend comparison & baseline anomaly checks."""

    __tablename__ = "analytics_snapshots"
    __table_args__ = (
        db.UniqueConstraint("snapshot_date", "include_demo", name="uq_snapshot_date_demo"),
    )

    id = db.Column(db.Integer, primary_key=True)
    snapshot_date = db.Column(db.Date, nullable=False, index=True)
    include_demo = db.Column(db.Boolean, nullable=False, default=False)
    news_count = db.Column(db.Integer, nullable=False, default=0)
    malware_count = db.Column(db.Integer, nullable=False, default=0)
    breach_count = db.Column(db.Integer, nullable=False, default=0)
    cve_count = db.Column(db.Integer, nullable=False, default=0)
    kev_count = db.Column(db.Integer, nullable=False, default=0)
    advisory_count = db.Column(db.Integer, nullable=False, default=0)
    actor_count = db.Column(db.Integer, nullable=False, default=0)
    critical_count = db.Column(db.Integer, nullable=False, default=0)
    high_count = db.Column(db.Integer, nullable=False, default=0)
    medium_count = db.Column(db.Integer, nullable=False, default=0)
    low_count = db.Column(db.Integer, nullable=False, default=0)
    info_count = db.Column(db.Integer, nullable=False, default=0)
    country_breakdown = db.Column(db.JSON, nullable=False, default=dict)
    category_breakdown = db.Column(db.JSON, nullable=False, default=dict)

    def to_dict(self) -> dict:
        return {
            "snapshot_date": self.snapshot_date.isoformat(),
            "include_demo": self.include_demo,
            "news_count": self.news_count,
            "malware_count": self.malware_count,
            "breach_count": self.breach_count,
            "cve_count": self.cve_count,
            "kev_count": self.kev_count,
            "advisory_count": self.advisory_count,
            "actor_count": self.actor_count,
            "severity": {
                "critical": self.critical_count,
                "high": self.high_count,
                "medium": self.medium_count,
                "low": self.low_count,
                "info": self.info_count,
            },
            "country_breakdown": self.country_breakdown or {},
            "category_breakdown": self.category_breakdown or {},
        }
