"""Official source registry bootstrap & hourly auto-sync guard (no demo data)."""
from __future__ import annotations

import os
from datetime import timedelta, timezone

from flask import current_app
from sqlalchemy import func

from app.extensions import db
from app.models.base import utcnow
from app.models.intel import BreachReport, CVERecord, CyberNews, MalwareReport, ThreatActor
from app.models.source import Source

DEFAULT_SOURCES = [
    {"slug": "nvd-cves", "name": "NIST NVD", "category": "cve", "feed_type": "api", "url": "https://services.nvd.nist.gov/rest/json/cves/2.0", "trust_tier": 1, "sync_interval_minutes": 60},
    {"slug": "cisa-kev", "name": "CISA KEV Catalog", "category": "kev", "feed_type": "api", "url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", "trust_tier": 1, "sync_interval_minutes": 1440},
    {"slug": "cisa-advisories", "name": "CISA Advisories", "category": "advisory", "feed_type": "rss", "url": "https://www.cisa.gov/cybersecurity-advisories/all.xml", "trust_tier": 1, "sync_interval_minutes": 60},
    {"slug": "cert-in-rss", "name": "CERT-In Advisories", "category": "advisory", "feed_type": "rss", "url": "https://www.cert-in.org.in/RssFeedServlet", "trust_tier": 1, "sync_interval_minutes": 60},
    {"slug": "thehackernews", "name": "The Hacker News", "category": "news", "feed_type": "rss", "url": "https://feeds.feedburner.com/TheHackersNews", "trust_tier": 2, "sync_interval_minutes": 60},
    {"slug": "bleepingcomputer", "name": "BleepingComputer", "category": "news", "feed_type": "rss", "url": "https://www.bleepingcomputer.com/feed/", "trust_tier": 2, "sync_interval_minutes": 60},
    {"slug": "krebsonsecurity", "name": "Krebs on Security", "category": "news", "feed_type": "rss", "url": "https://krebsonsecurity.com/feed/", "trust_tier": 2, "sync_interval_minutes": 60},
    {"slug": "mitre-attack", "name": "MITRE ATT&CK Enterprise", "category": "actor", "feed_type": "api", "url": "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json", "trust_tier": 1, "sync_interval_minutes": 1440},
    {"slug": "hibp-breaches", "name": "Have I Been Pwned (Public Breaches)", "category": "breach", "feed_type": "api", "url": "https://haveibeenpwned.com/api/v3/breaches", "trust_tier": 2, "sync_interval_minutes": 1440},
]


def ensure_default_sources() -> int:
    """Idempotently register official public intelligence feeds (zero demo records)."""
    added = 0
    for s in DEFAULT_SOURCES:
        try:
            if not Source.query.filter((Source.slug == s["slug"]) | (Source.url == s["url"])).first():
                with db.session.begin_nested():
                    db.session.add(Source(**s, is_enabled=True))
                    db.session.flush()
                added += 1
        except Exception:
            continue
    if added:
        try:
            db.session.commit()
        except Exception:
            db.session.rollback()
    # Ensure verified real India cyberattack archive is present on fresh serverless deployments
    if not current_app.config.get("TESTING"):
        try:
            from app.services.intel.country_news import load_verified_india_archive

            load_verified_india_archive()
        except Exception:
            db.session.rollback()
    return added


def _as_utc(dt):
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt


def is_news_stale(interval_minutes: int = 60) -> bool:
    """Return True if there are zero real news items OR last RSS sync is older than interval_minutes."""
    if CyberNews.query.filter(CyberNews.deleted_at.is_(None), CyberNews.is_demo.is_(False)).count() == 0:
        return True
    last_sync = db.session.query(func.max(Source.last_sync_at)).filter(Source.feed_type == "rss").scalar()
    last_sync = _as_utc(last_sync)
    if not last_sync:
        return True
    return (utcnow() - last_sync) >= timedelta(minutes=interval_minutes)


def run_hourly_sync(*, include_heavy: bool = False) -> dict:
    """Run real verified intelligence sync (RSS news/advisories every hour, optional CVEs/KEV/catalogs)."""
    ensure_default_sources()
    from app.services.intel.feeds import sync_cisa_kev, sync_nvd_recent, sync_rss_news_sources
    from app.services.intel.real_catalogs import sync_hibp_public_breaches, sync_mitre_attack
    from app.services.stats import write_daily_snapshot

    results: dict = {"news_rss": sync_rss_news_sources()}
    if include_heavy or CVERecord.query.filter_by(is_demo=False).count() == 0:
        results["nvd"] = sync_nvd_recent(results_per_page=25)
        results["kev"] = sync_cisa_kev(limit=40)
    if include_heavy or BreachReport.query.filter_by(is_demo=False).count() == 0:
        results["breaches"] = sync_hibp_public_breaches(limit=25)
    if include_heavy or (
        MalwareReport.query.filter_by(is_demo=False).count() == 0
        and ThreatActor.query.filter_by(is_demo=False).count() == 0
        and os.getenv("SYNC_MITRE_ON_CRON", "true").lower() == "true"
    ):
        results["mitre"] = sync_mitre_attack(max_malware=25, max_actors=25)

    try:
        from app.services.intel.country_news import sync_all_countries_news

        # Rotate a fast batch of countries on each hourly cron run so all 27 countries stay fresh
        hour_idx = utcnow().hour
        offset = (hour_idx * 6) % 27
        results["country_news"] = sync_all_countries_news(offset=offset, batch_size=6, max_per_country=4)
    except Exception:
        pass
    try:
        from app.rag.ingestion import reindex_verified_corpus

        results["rag"] = reindex_verified_corpus()
    except Exception:
        pass
    try:
        write_daily_snapshot(include_demo=False)
    except Exception:
        pass
    return results


def auto_sync_if_stale(*, interval_minutes: int = 60) -> bool:
    """Safe serverless/on-demand hourly auto-sync for real news when last sync is stale (>60 min)."""
    if current_app.config.get("TESTING"):
        return False
    ensure_default_sources()
    if not is_news_stale(interval_minutes):
        return False
    try:
        from app.services.intel.feeds import sync_rss_news_sources

        # Keep fast per-feed timeouts so Vercel serverless requests respond quickly
        is_serverless = bool(os.getenv("VERCEL") or os.getenv("VERCEL_ENV"))
        sync_rss_news_sources(
            timeout=5.0 if is_serverless else 8.0,
            max_retries=1 if is_serverless else 2,
            reindex=not is_serverless,
        )
        return True
    except Exception as exc:
        current_app.logger.warning("Auto RSS sync skipped: %s", type(exc).__name__)
        return False
