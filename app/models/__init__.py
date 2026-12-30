"""Export all SQLAlchemy models for Alembic and application factory discovery."""
from app.models.audit import AuditLog
from app.models.intel import (
    BreachReport,
    CVERecord,
    CyberNews,
    MalwareReport,
    SecurityAdvisory,
    ThreatActor,
)
from app.models.phishing import AnalyticsSnapshot, PhishingCheck
from app.models.rag import RAGChunk, RAGDocument
from app.models.source import ExternalCache, Source
from app.models.user import (
    EmailOTP,
    OAuthAccount,
    UsedToken,
    User,
    UserPreference,
    UserProfile,
    UserSession,
)
from app.models.workspace import (
    ChatHistory,
    ExportHistory,
    Notification,
    ReportCollection,
    SavedReport,
)

__all__ = [
    "AnalyticsSnapshot",
    "AuditLog",
    "BreachReport",
    "CVERecord",
    "ChatHistory",
    "CyberNews",
    "EmailOTP",
    "ExportHistory",
    "ExternalCache",
    "MalwareReport",
    "Notification",
    "OAuthAccount",
    "PhishingCheck",
    "RAGChunk",
    "RAGDocument",
    "ReportCollection",
    "SavedReport",
    "SecurityAdvisory",
    "Source",
    "ThreatActor",
    "UsedToken",
    "User",
    "UserPreference",
    "UserProfile",
    "UserSession",
]
