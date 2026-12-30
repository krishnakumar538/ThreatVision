"""Ingest verified intelligence records into RAGDocument and RAGChunk tables.

Demo/seed records (is_demo=True) are strictly excluded from the factual RAG index.
"""
from __future__ import annotations

from app.extensions import db
from app.models.base import utcnow
from app.models.intel import (
    BreachReport,
    CVERecord,
    CyberNews,
    MalwareReport,
    SecurityAdvisory,
    ThreatActor,
)
from app.models.rag import RAGChunk, RAGDocument
from app.rag.chunking import chunk_text
from app.rag.embeddings import embed_text
from app.security.sanitizers import content_hash


def upsert_rag_document(
    *,
    doc_key: str,
    title: str,
    body: str,
    source_name: str,
    source_url: str | None,
    source_type: str,
    trust_tier: int,
    published_at=None,
    is_demo: bool = False,
) -> RAGDocument | None:
    """Index a single verified document. Returns None if skipped as demo or unchanged."""
    if is_demo:
        return None
    full_text = f"{title}\n\n{body}".strip()
    if not full_text:
        return None
    c_hash = content_hash(full_text)
    existing = RAGDocument.query.filter_by(doc_key=doc_key).first()
    if existing and existing.content_hash == c_hash:
        return existing

    if not existing:
        existing = RAGDocument(
            doc_key=doc_key,
            title=title[:295],
            source_name=source_name[:135],
            source_url=source_url,
            source_type=source_type,
            trust_tier=trust_tier,
            content_hash=c_hash,
            published_at=published_at,
            retrieved_at=utcnow(),
            is_demo=False,
        )
        db.session.add(existing)
        db.session.flush()
    else:
        existing.title = title[:295]
        existing.source_name = source_name[:135]
        existing.source_url = source_url
        existing.trust_tier = trust_tier
        existing.content_hash = c_hash
        existing.published_at = published_at
        existing.retrieved_at = utcnow()
        RAGChunk.query.filter_by(document_id=existing.id).delete()

    pieces = chunk_text(full_text)
    for p in pieces:
        emb = embed_text(p["content"])
        db.session.add(
            RAGChunk(
                document_id=existing.id,
                chunk_index=p["chunk_index"],
                content=p["content"],
                token_estimate=p["token_estimate"],
                embedding=emb,
                chunk_metadata={
                    "source_name": source_name,
                    "source_url": source_url,
                    "source_type": source_type,
                    "trust_tier": trust_tier,
                    "retrieved_at": existing.retrieved_at.isoformat(),
                    "doc_key": doc_key,
                },
            )
        )
    db.session.commit()
    return existing


def reindex_verified_corpus() -> dict[str, int]:
    """Ingest all verified (is_demo=False) database records into the RAG index."""
    indexed = 0
    for cve in CVERecord.query.filter_by(is_demo=False, is_verified=True).all():
        body = (
            f"CVE ID: {cve.cve_id}. Severity: {cve.severity}. CVSS: {cve.cvss_score or 'N/A'} ({cve.cvss_vector or 'N/A'}). "
            f"KEV status: {'Listed in CISA KEV' if cve.is_kev else 'Not listed'}. "
            f"Description: {cve.description} "
            f"Affected products: {', '.join(cve.affected_products or [])}. "
            f"Required action: {cve.kev_required_action or 'Apply vendor guidance'}."
        )
        if upsert_rag_document(
            doc_key=f"cve:{cve.cve_id}",
            title=f"{cve.cve_id}: {cve.title or cve.cve_id}",
            body=body,
            source_name=cve.source_name,
            source_url=cve.source_url,
            source_type="cve",
            trust_tier=1,
            published_at=cve.published_at,
            is_demo=cve.is_demo,
        ):
            indexed += 1

    for adv in SecurityAdvisory.query.filter(SecurityAdvisory.deleted_at.is_(None), SecurityAdvisory.is_demo.is_(False), SecurityAdvisory.is_verified.is_(True)).all():
        body = f"Advisory {adv.advisory_id}. Severity: {adv.severity}. Summary: {adv.summary} Recommendations: {adv.recommendations}"
        if upsert_rag_document(
            doc_key=f"advisory:{adv.advisory_id}",
            title=adv.title,
            body=body,
            source_name=adv.source_name,
            source_url=adv.source_url,
            source_type="advisory",
            trust_tier=1,
            published_at=adv.published_at,
            is_demo=adv.is_demo,
        ):
            indexed += 1

    for item in CyberNews.query.filter(CyberNews.deleted_at.is_(None), CyberNews.is_demo.is_(False), CyberNews.is_verified.is_(True)).all():
        if upsert_rag_document(
            doc_key=f"news:{item.id}",
            title=item.title,
            body=item.summary,
            source_name=item.source_name,
            source_url=item.url,
            source_type="news",
            trust_tier=item.trust_tier or 2,
            published_at=item.published_at,
            is_demo=item.is_demo,
        ):
            indexed += 1

    for m in MalwareReport.query.filter(MalwareReport.deleted_at.is_(None), MalwareReport.is_demo.is_(False), MalwareReport.is_verified.is_(True)).all():
        body = f"Category: {m.category}. {m.description} Behaviour: {m.behaviour_analysis} Prevention: {m.prevention_recommendations}"
        if upsert_rag_document(
            doc_key=f"malware:{m.slug}",
            title=m.name,
            body=body,
            source_name=m.source_name,
            source_url=m.source_url,
            source_type="malware",
            trust_tier=2,
            published_at=m.last_observed,
            is_demo=m.is_demo,
        ):
            indexed += 1

    for b in BreachReport.query.filter(BreachReport.deleted_at.is_(None), BreachReport.is_demo.is_(False), BreachReport.is_verified.is_(True)).all():
        body = f"Organization: {b.organization}. Categories affected: {', '.join(b.affected_data_categories or [])}. {b.description} Prevention: {b.prevention_recommendations}"
        if upsert_rag_document(
            doc_key=f"breach:{b.slug}",
            title=b.title,
            body=body,
            source_name=b.source_name,
            source_url=b.official_report_url,
            source_type="breach",
            trust_tier=2,
            published_at=b.published_at,
            is_demo=b.is_demo,
        ):
            indexed += 1

    for a in ThreatActor.query.filter(ThreatActor.deleted_at.is_(None), ThreatActor.is_demo.is_(False), ThreatActor.is_verified.is_(True)).all():
        src_url = (a.official_sources[0].get("url") if a.official_sources else None)
        body = f"Aliases: {', '.join(a.aliases or [])}. Motivations: {', '.join(a.motivations or [])}. {a.description} Target sectors: {', '.join(a.target_sectors or [])}."
        if upsert_rag_document(
            doc_key=f"actor:{a.slug}",
            title=f"{a.name} ({a.mitre_id or 'Threat Actor'})",
            body=body,
            source_name="MITRE ATT&CK",
            source_url=src_url,
            source_type="actor",
            trust_tier=1,
            published_at=a.updated_at,
            is_demo=a.is_demo,
        ):
            indexed += 1

    return {"indexed_documents": indexed}
