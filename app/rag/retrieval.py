"""Hybrid RAG retrieval: keyword overlap + cosine vector similarity, trust-tier & recency reranking."""
from __future__ import annotations

import re
from datetime import timezone

from app.models.base import utcnow
from app.models.rag import RAGChunk, RAGDocument
from app.rag.embeddings import cosine_similarity, embed_text

_WORD_RE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9\-]{1,}")
_STOPWORDS = {
    "the", "and", "for", "with", "that", "this", "from", "are", "was", "were",
    "what", "how", "why", "who", "when", "where", "tell", "about", "explain",
    "can", "you", "give", "show", "me", "is", "in", "on", "of", "to", "a", "an",
}


def _query_terms(query: str) -> set[str]:
    return {w.lower() for w in _WORD_RE.findall(query or "") if w.lower() not in _STOPWORDS}


def retrieve_passages(
    query: str,
    *,
    top_k: int = 5,
    max_trust_tier: int = 3,
    source_types: list[str] | None = None,
    min_score: float = 0.16,
) -> list[dict]:
    """Retrieve grounded, verified (non-demo) passages ranked by hybrid score + trust tier + recency."""
    terms = _query_terms(query)
    q_vec = embed_text(query)
    now = utcnow()

    dq = (
        RAGChunk.query.join(RAGDocument, RAGChunk.document_id == RAGDocument.id)
        .filter(RAGDocument.is_demo.is_(False), RAGDocument.trust_tier <= max_trust_tier)
    )
    if source_types:
        dq = dq.filter(RAGDocument.source_type.in_(source_types))

    rows = dq.all()
    scored: list[dict] = []
    for chunk in rows:
        doc = chunk.document
        vec_sim = max(0.0, cosine_similarity(q_vec, chunk.embedding or []))
        chunk_low = f"{doc.title} {chunk.content}".lower()
        kw_hits = sum(1 for t in terms if t in chunk_low) if terms else 0
        kw_score = (kw_hits / len(terms)) if terms else 0.0

        # Hybrid score combines vector similarity and exact keyword/CVE overlap
        hybrid = 0.45 * vec_sim + 0.55 * kw_score
        if hybrid < min_score:
            continue

        # Rerank by trust tier (tier 1 boosted) and recency
        tier_boost = {1: 0.12, 2: 0.05, 3: 0.0}.get(doc.trust_tier, 0.0)
        recency_boost = 0.0
        if doc.published_at:
            pub = doc.published_at.replace(tzinfo=timezone.utc) if doc.published_at.tzinfo is None else doc.published_at
            age_days = max(0.0, (now - pub).total_seconds() / 86400.0)
            recency_boost = max(0.0, 0.08 * (1.0 - min(age_days, 365.0) / 365.0))

        final_score = round(hybrid + tier_boost + recency_boost, 4)
        scored.append(
            {
                "document_id": doc.id,
                "chunk_id": chunk.id,
                "doc_key": doc.doc_key,
                "title": doc.title,
                "source_name": doc.source_name,
                "source_url": doc.source_url,
                "source_type": doc.source_type,
                "trust_tier": doc.trust_tier,
                "retrieved_at": doc.retrieved_at.isoformat() if doc.retrieved_at else None,
                "content": chunk.content,
                "score": final_score,
            }
        )

    scored.sort(key=lambda x: x["score"], reverse=True)
    return scored[:top_k]
