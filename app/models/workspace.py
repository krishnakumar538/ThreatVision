"""User-scoped workspace models: notifications, saved reports, collections, download history, chat history."""
from __future__ import annotations

from app.extensions import db
from app.models.base import SoftDeleteMixin, TimestampMixin


class Notification(TimestampMixin, SoftDeleteMixin, db.Model):
    __tablename__ = "notifications"
    __table_args__ = (
        db.UniqueConstraint("user_id", "fingerprint", name="uq_notification_user_fingerprint"),
    )

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    fingerprint = db.Column(db.String(128), nullable=False, index=True)  # source_id + content_hash for dedup
    category = db.Column(db.String(40), nullable=False, default="advisory", index=True)  # cve | advisory | malware | breach | news | system
    severity = db.Column(db.String(20), nullable=False, default="info", index=True)
    title = db.Column(db.String(240), nullable=False)
    message = db.Column(db.Text, nullable=False, default="")
    ai_summary = db.Column(db.Text, nullable=True)
    recommended_actions = db.Column(db.Text, nullable=True)
    reference_type = db.Column(db.String(40), nullable=True)
    reference_id = db.Column(db.Integer, nullable=True)
    reference_url = db.Column(db.String(600), nullable=True)
    is_read = db.Column(db.Boolean, nullable=False, default=False, index=True)
    is_demo = db.Column(db.Boolean, nullable=False, default=False)
    email_sent = db.Column(db.Boolean, nullable=False, default=False)

    user = db.relationship("User", back_populates="notifications")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "category": self.category,
            "severity": self.severity,
            "title": self.title,
            "message": self.message,
            "ai_summary": self.ai_summary,
            "recommended_actions": self.recommended_actions,
            "reference_type": self.reference_type,
            "reference_id": self.reference_id,
            "reference_url": self.reference_url,
            "is_read": self.is_read,
            "is_demo": self.is_demo,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class ReportCollection(TimestampMixin, db.Model):
    __tablename__ = "report_collections"
    __table_args__ = (
        db.UniqueConstraint("user_id", "name", name="uq_collection_user_name"),
    )

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name = db.Column(db.String(120), nullable=False)
    description = db.Column(db.String(300), nullable=False, default="")

    user = db.relationship("User", back_populates="collections")
    reports = db.relationship("SavedReport", back_populates="collection")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "count": len([r for r in self.reports if not r.is_deleted]),
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class SavedReport(TimestampMixin, SoftDeleteMixin, db.Model):
    __tablename__ = "saved_reports"
    __table_args__ = (
        db.UniqueConstraint("user_id", "item_type", "item_id", name="uq_saved_user_item"),
    )

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    collection_id = db.Column(
        db.Integer, db.ForeignKey("report_collections.id", ondelete="SET NULL"), nullable=True, index=True
    )
    item_type = db.Column(db.String(40), nullable=False, index=True)  # news | cve | malware | breach | advisory | actor
    item_id = db.Column(db.Integer, nullable=False)
    title = db.Column(db.String(300), nullable=False)
    summary = db.Column(db.Text, nullable=False, default="")
    severity = db.Column(db.String(20), nullable=False, default="info")
    source_name = db.Column(db.String(140), nullable=False, default="")
    source_url = db.Column(db.String(600), nullable=True)
    notes = db.Column(db.Text, nullable=False, default="")
    is_demo = db.Column(db.Boolean, nullable=False, default=False)

    user = db.relationship("User", back_populates="saved_reports")
    collection = db.relationship("ReportCollection", back_populates="reports")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "collection_id": self.collection_id,
            "collection_name": self.collection.name if self.collection else None,
            "item_type": self.item_type,
            "item_id": self.item_id,
            "title": self.title,
            "summary": self.summary,
            "severity": self.severity,
            "source_name": self.source_name,
            "source_url": self.source_url,
            "notes": self.notes,
            "is_demo": self.is_demo,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class ExportHistory(TimestampMixin, db.Model):
    """Download/export history for Saved Reports and Analytics PDF/CSV exports."""

    __tablename__ = "export_history"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    export_type = db.Column(db.String(20), nullable=False)  # pdf | csv
    module = db.Column(db.String(40), nullable=False)  # reports | analytics | ai
    label = db.Column(db.String(200), nullable=False)
    item_count = db.Column(db.Integer, nullable=False, default=0)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "export_type": self.export_type,
            "module": self.module,
            "label": self.label,
            "item_count": self.item_count,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class ChatHistory(TimestampMixin, SoftDeleteMixin, db.Model):
    """Persistent conversational AI history scoped strictly to the owning user."""

    __tablename__ = "chat_history"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    conversation_id = db.Column(db.String(64), nullable=False, index=True)
    role = db.Column(db.String(20), nullable=False)  # user | assistant
    module_context = db.Column(db.String(40), nullable=False, default="ai")
    language = db.Column(db.String(12), nullable=False, default="en")
    content = db.Column(db.Text, nullable=False)
    sourced_facts = db.Column(db.Text, nullable=True)
    ai_explanation = db.Column(db.Text, nullable=True)
    citations = db.Column(db.JSON, nullable=False, default=list)
    provider = db.Column(db.String(40), nullable=True)
    tokens_used = db.Column(db.Integer, nullable=False, default=0)

    user = db.relationship("User", back_populates="chat_messages")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "conversation_id": self.conversation_id,
            "role": self.role,
            "module_context": self.module_context,
            "language": self.language,
            "content": self.content,
            "sourced_facts": self.sourced_facts,
            "ai_explanation": self.ai_explanation,
            "citations": self.citations or [],
            "provider": self.provider,
            "tokens_used": self.tokens_used,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }
