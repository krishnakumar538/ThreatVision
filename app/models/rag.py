"""RAG corpus documents and chunk index models (pgvector in production, JSON vector in SQLite dev)."""
from __future__ import annotations

from app.extensions import db
from app.models.base import TimestampMixin


class RAGDocument(TimestampMixin, db.Model):
    __tablename__ = "rag_documents"

    id = db.Column(db.Integer, primary_key=True)
    doc_key = db.Column(db.String(180), unique=True, nullable=False, index=True)
    title = db.Column(db.String(300), nullable=False)
    source_name = db.Column(db.String(140), nullable=False, index=True)
    source_url = db.Column(db.String(600), nullable=True)
    source_type = db.Column(db.String(40), nullable=False, index=True)  # cve | kev | advisory | news | malware | breach | actor
    trust_tier = db.Column(db.Integer, nullable=False, default=2, index=True)
    content_hash = db.Column(db.String(64), nullable=False, index=True)
    published_at = db.Column(db.DateTime(timezone=True), nullable=True, index=True)
    retrieved_at = db.Column(db.DateTime(timezone=True), nullable=False, index=True)
    is_demo = db.Column(db.Boolean, nullable=False, default=False, index=True)  # Demo docs are EXCLUDED from AI factual answers

    chunks = db.relationship("RAGChunk", back_populates="document", cascade="all, delete-orphan")


class RAGChunk(TimestampMixin, db.Model):
    __tablename__ = "rag_chunks"
    __table_args__ = (
        db.UniqueConstraint("document_id", "chunk_index", name="uq_rag_doc_chunk_idx"),
    )

    id = db.Column(db.Integer, primary_key=True)
    document_id = db.Column(
        db.Integer, db.ForeignKey("rag_documents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    chunk_index = db.Column(db.Integer, nullable=False, default=0)
    content = db.Column(db.Text, nullable=False)
    token_estimate = db.Column(db.Integer, nullable=False, default=0)
    # Embedding stored as float array JSON for SQLite compatibility; PostgreSQL migrations can also add pgvector column.
    embedding = db.Column(db.JSON, nullable=False, default=list)
    chunk_metadata = db.Column(db.JSON, nullable=False, default=dict)

    document = db.relationship("RAGDocument", back_populates="chunks")
