"""Audit logging model for security, auth, admin, saved-data, and AI requests."""
from __future__ import annotations

from app.extensions import db
from app.models.base import TimestampMixin


class AuditLog(TimestampMixin, db.Model):
    __tablename__ = "audit_logs"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    action = db.Column(db.String(80), nullable=False, index=True)
    module = db.Column(db.String(40), nullable=False, default="system", index=True)
    target_type = db.Column(db.String(40), nullable=True)
    target_id = db.Column(db.String(80), nullable=True)
    ip_address = db.Column(db.String(64), nullable=False, default="")
    status = db.Column(db.String(20), nullable=False, default="ok")  # ok | denied | error
    tokens_used = db.Column(db.Integer, nullable=True)
    details = db.Column(db.JSON, nullable=False, default=dict)  # NEVER raw PII or raw passwords

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "user_id": self.user_id,
            "action": self.action,
            "module": self.module,
            "target_type": self.target_type,
            "target_id": self.target_id,
            "ip_address": self.ip_address,
            "status": self.status,
            "tokens_used": self.tokens_used,
            "details": self.details or {},
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }
