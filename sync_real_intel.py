"""Fetch real verified intelligence from official public feeds and remove seeded demo records."""
from __future__ import annotations

import os

os.environ.setdefault("SCHEDULER_ENABLED", "false")

from app import create_app
from app.extensions import db
from app.models.intel import (
    BreachReport,
    CVERecord,
    CyberNews,
    MalwareReport,
    SecurityAdvisory,
    ThreatActor,
)
from app.models.rag import RAGDocument
from app.models.workspace import Notification, SavedReport
from app.rag.ingestion import reindex_verified_corpus
from app.services.intel.feeds import sync_cisa_kev, sync_nvd_recent, sync_rss_news_sources
from app.services.intel.real_catalogs import sync_hibp_public_breaches, sync_mitre_attack
from app.services.stats import write_daily_snapshot


def main() -> None:
    app = create_app("development")
    with app.app_context():
        print("1. Syncing RSS news & CISA/CERT-In advisories...")
        print("  ", sync_rss_news_sources())

        print("2. Syncing NIST NVD recent CVEs...")
        print("  ", sync_nvd_recent(results_per_page=35))

        print("3. Syncing CISA KEV catalog...")
        print("  ", sync_cisa_kev(limit=50))

        print("4. Syncing MITRE ATT&CK real malware & threat actor profiles...")
        print("  ", sync_mitre_attack(max_malware=40, max_actors=35))

        print("5. Syncing Have I Been Pwned public breach metadata (categories only)...")
        print("  ", sync_hibp_public_breaches(limit=35))

        # Remove seeded demo records ONLY after real verified records exist in each module
        removed = {}
        for model, label in [
            (CyberNews, "news"),
            (CVERecord, "cves"),
            (SecurityAdvisory, "advisories"),
            (MalwareReport, "malware"),
            (BreachReport, "breaches"),
            (ThreatActor, "actors"),
        ]:
            real_cnt = model.query.filter_by(is_demo=False).count()
            if real_cnt > 0:
                n = model.query.filter_by(is_demo=True).delete()
                removed[label] = n
            else:
                print(f"   KEEPING demo records for {label} because no real records synced yet.")

        removed["notifications"] = Notification.query.filter_by(is_demo=True).delete()
        removed["saved_reports_demo"] = SavedReport.query.filter_by(is_demo=True).delete()
        db.session.commit()
        print("6. Removed demo records:", removed)

        # Refresh RAG index & daily analytics snapshot using verified real data only
        rag_res = reindex_verified_corpus()
        write_daily_snapshot(include_demo=False)
        write_daily_snapshot(include_demo=True)
        print("7. RAG indexed:", rag_res, "| Total RAG docs:", RAGDocument.query.count())
        print(
            "8. Final REAL counts:",
            {
                "news": CyberNews.query.filter_by(is_demo=False).count(),
                "cves": CVERecord.query.filter_by(is_demo=False).count(),
                "kev": CVERecord.query.filter_by(is_demo=False, is_kev=True).count(),
                "advisories": SecurityAdvisory.query.filter_by(is_demo=False).count(),
                "malware": MalwareReport.query.filter_by(is_demo=False).count(),
                "breaches": BreachReport.query.filter_by(is_demo=False).count(),
                "actors": ThreatActor.query.filter_by(is_demo=False).count(),
                "demo_remaining": sum(
                    m.query.filter_by(is_demo=True).count()
                    for m in (CyberNews, CVERecord, SecurityAdvisory, MalwareReport, BreachReport, ThreatActor)
                ),
            },
        )


if __name__ == "__main__":
    main()
