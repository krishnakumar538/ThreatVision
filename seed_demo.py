"""Separate development seed script for ThreatVision.

SAFETY GUARD:
- Strictly refuses to run when APP_ENV=production.
- Registers trusted real source configurations (for live ingestion).
- Marks every illustrative sample record explicitly with is_demo=True and is_verified=False
  so demo data is clearly labeled in the UI and excluded from AI factual RAG answers.
"""
from __future__ import annotations

import os
import sys
from datetime import timedelta

from app import create_app
from app.auth.passwords import hash_password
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
from app.models.source import Source
from app.models.user import User, UserPreference, UserProfile
from app.models.workspace import Notification
from app.rag.ingestion import reindex_verified_corpus
from app.security.sanitizers import title_hash
from app.security.url_safety import normalize_url
from app.services.stats import write_daily_snapshot

DEFAULT_SOURCES = [
    {"slug": "nvd-cves", "name": "NIST NVD", "category": "cve", "feed_type": "api", "url": "https://services.nvd.nist.gov/rest/json/cves/2.0", "trust_tier": 1, "sync_interval_minutes": 60},
    {"slug": "cisa-kev", "name": "CISA KEV Catalog", "category": "kev", "feed_type": "api", "url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", "trust_tier": 1, "sync_interval_minutes": 1440},
    {"slug": "cisa-advisories", "name": "CISA Advisories", "category": "advisory", "feed_type": "rss", "url": "https://www.cisa.gov/cybersecurity-advisories/all.xml", "trust_tier": 1, "sync_interval_minutes": 180},
    {"slug": "cert-in-rss", "name": "CERT-In Advisories", "category": "advisory", "feed_type": "rss", "url": "https://www.cert-in.org.in/RssFeedServlet", "trust_tier": 1, "sync_interval_minutes": 360},
    {"slug": "thehackernews", "name": "The Hacker News", "category": "news", "feed_type": "rss", "url": "https://feeds.feedburner.com/TheHackersNews", "trust_tier": 2, "sync_interval_minutes": 60},
    {"slug": "bleepingcomputer", "name": "BleepingComputer", "category": "news", "feed_type": "rss", "url": "https://www.bleepingcomputer.com/feed/", "trust_tier": 2, "sync_interval_minutes": 60},
    {"slug": "krebsonsecurity", "name": "Krebs on Security", "category": "news", "feed_type": "rss", "url": "https://krebsonsecurity.com/feed/", "trust_tier": 2, "sync_interval_minutes": 60},
]


def run_seed() -> None:
    if os.getenv("APP_ENV", "development").lower() == "production":
        print("ABORT: seed_demo.py is disabled when APP_ENV=production.", file=sys.stderr)
        sys.exit(1)

    app = create_app("development")
    with app.app_context():
        # 1. Trusted intelligence sources
        for s in DEFAULT_SOURCES:
            if not Source.query.filter_by(slug=s["slug"]).first():
                db.session.add(Source(**s, is_enabled=True))
        db.session.commit()

        # 2. Local demo admin & analyst accounts (dev only)
        admin_email = "admin@threatvision.local"
        admin = User.query.filter_by(email=admin_email).first()
        if not admin:
            admin = User(
                email=admin_email,
                password_hash=hash_password("ThreatVision!2026"),
                role="admin",
                is_email_verified=True,
                email_verified_at=utcnow(),
            )
            db.session.add(admin)
            db.session.flush()
            db.session.add(UserProfile(user_id=admin.id, full_name="Alex Carter (Demo Admin)", organization="ThreatVision SOC", job_title="Lead Security Architect"))
            db.session.add(UserPreference(user_id=admin.id, language="en", theme="light"))
            db.session.commit()

        now = utcnow()

        # 3. Clearly-labeled DEMO intelligence records (never verified facts, excluded from RAG)
        demo_news = [
            ("Demo: Quarterly Ransomware Resilience Briefing", "https://example.invalid/news/ransomware-briefing", "malware", "high", "US", "United States", 2),
            ("Demo: Enterprise MFA Phishing-Resistance Adoption Trends", "https://example.invalid/news/mfa-trends", "phishing", "medium", "GB", "United Kingdom", 5),
            ("Demo: Patch Management Benchmarks for Internet-Facing Gateways", "https://example.invalid/news/patch-benchmarks", "vulnerability", "high", "IN", "India", 8),
        ]
        for title, url, cat, sev, cc, cname, age in demo_news:
            th = title_hash(title)
            if not CyberNews.query.filter_by(title_hash=th).first():
                db.session.add(CyberNews(
                    title=title, title_hash=th, url=url, normalized_url=normalize_url(url),
                    summary="Illustrative demo article for local UI verification. Sync live RSS feeds for verified reporting.",
                    category=cat, severity=sev, source_name="Demo Seed", published_at=now - timedelta(days=age),
                    country_code=cc, country_name=cname, is_verified=False, is_demo=True, trust_tier=3,
                ))

        demo_malware = [
            ("sample-ransomware-alpha", "Ransomware Family Alpha (Demo)", "ransomware", "critical", ["DemoCrypt"], "Illustrative ransomware family entry describing encryption-based extortion patterns for defensive education.", "Typically enters via exposed remote services or phishing attachments and attempts volume shadow copy disruption.", "Enforce phishing-resistant MFA, immutable offline backups, network segmentation, and EDR behavioral alerts.", ["T1486", "T1566"], "DE", "Germany"),
            ("sample-stealer-beta", "Credential Stealer Beta (Demo)", "stealer", "high", ["DemoSteal"], "Illustrative infostealer profile highlighting browser-stored session and credential exposure risks.", "Targets local credential stores and active session cookies without persistence.", "Disable unmanaged browser extensions, enforce short session lifetimes, and adopt hardware-backed passkeys.", ["T1555", "T1539"], "FR", "France"),
            ("sample-spyware-gamma", "Mobile Spyware Gamma (Demo)", "spyware", "high", ["DemoSpy"], "Illustrative spyware profile focusing on mobile endpoint monitoring risks.", "Abuses outdated OS components and sideloaded packages.", "Enable automatic OS updates, MDM compliance enforcement, and block untrusted app sources.", ["T1417", "T1430"], "IN", "India"),
        ]
        for slug, name, cat, sev, aliases, desc, beh, prev, tech, cc, cname in demo_malware:
            if not MalwareReport.query.filter_by(slug=slug).first():
                db.session.add(MalwareReport(
                    slug=slug, name=name, category=cat, severity=sev, aliases=aliases,
                    description=desc, behaviour_analysis=beh, prevention_recommendations=prev,
                    mitre_techniques=tech, target_platforms=["Windows", "Linux"], target_sectors=["Technology", "Finance"],
                    source_name="Demo Seed", source_url="https://attack.mitre.org/",
                    first_seen=now - timedelta(days=90), last_observed=now - timedelta(days=3),
                    country_code=cc, country_name=cname, is_verified=False, is_demo=True,
                ))

        demo_breaches = [
            ("demo-health-disclosure", "Example Health Network (Demo)", "Healthcare", "Demo Public Disclosure — Portal Misconfiguration", ["Contact email categories", "Appointment metadata"], "critical", "US", "United States", 6),
            ("demo-retail-disclosure", "Example Retail Corp (Demo)", "Retail", "Demo Public Disclosure — Vendor Integration Issue", ["Account usernames", "Order region codes"], "medium", "JP", "Japan", 14),
        ]
        for slug, org, sector, title, cats, sev, cc, cname, age in demo_breaches:
            if not BreachReport.query.filter_by(slug=slug).first():
                db.session.add(BreachReport(
                    slug=slug, organization=org, sector=sector, title=title,
                    description="Illustrative disclosure containing affected data CATEGORIES only. No stolen personal data is stored.",
                    affected_data_categories=cats, severity=sev, published_at=now - timedelta(days=age),
                    official_report_url="https://example.invalid/breaches/" + slug,
                    source_name="Demo Seed",
                    prevention_recommendations="Rotate service tokens, audit cloud IAM storage policies, and notify potentially affected users promptly.",
                    country_code=cc, country_name=cname, is_verified=False, is_demo=True,
                ))

        demo_cves = [
            ("CVE-2025-0001", "Demo Gateway Authentication Bypass Example", 9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "critical", True, 4),
            ("CVE-2025-0002", "Demo Document Parser Buffer Issue Example", 7.8, "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", "high", False, 11),
            ("CVE-2025-0003", "Demo Dashboard Session Timeout Flaw Example", 5.4, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N", "medium", False, 19),
        ]
        for cid, title, score, vec, sev, is_kev, age in demo_cves:
            if not CVERecord.query.filter_by(cve_id=cid).first():
                db.session.add(CVERecord(
                    cve_id=cid, title=title,
                    description="Illustrative demo CVE record for local testing. Run 'Sync NVD & KEV' to ingest verified records.",
                    cvss_version="3.1", cvss_score=score, cvss_vector=vec, severity=sev,
                    affected_products=["cpe:2.3:a:example:product:1.0:*:*:*:*:*:*:*"],
                    references=["https://nvd.nist.gov/"], is_kev=is_kev,
                    source_name="Demo Seed", source_url=f"https://nvd.nist.gov/vuln/detail/{cid}",
                    published_at=now - timedelta(days=age), is_verified=False, is_demo=True,
                ))

        demo_advs = [
            ("DEMO-ADV-01", "Demo Advisory: Prioritizing Edge Appliance Patching", "high", "CISA", "US", "United States", 3),
            ("DEMO-ADV-02", "Demo Advisory: Securing Cloud Object Storage Buckets", "medium", "CERT-In", "IN", "India", 9),
        ]
        for aid, title, sev, src, cc, cname, age in demo_advs:
            if not SecurityAdvisory.query.filter_by(advisory_id=aid).first():
                db.session.add(SecurityAdvisory(
                    advisory_id=aid, title=title,
                    summary="Illustrative demo advisory. Sync official CISA/CERT-In RSS feeds for live alerts.",
                    recommendations="Verify inventory, enforce MFA, restrict management interfaces, and monitor logs.",
                    severity=sev, source_name=f"{src} (Demo)", source_url=f"https://example.invalid/adv/{aid}",
                    published_at=now - timedelta(days=age), country_code=cc, country_name=cname,
                    is_verified=False, is_demo=True,
                ))

        demo_actors = [
            ("demo-actor-northstar", "Example Group Northstar (Demo)", "G0000-DEMO", ["Demo Group 1"], ["Financial gain"], ["Financial Services", "Technology"], ["Ransomware Family Alpha (Demo)"], "SG", "Singapore"),
            ("demo-actor-meridian", "Example Group Meridian (Demo)", "G0001-DEMO", ["Demo Group 2"], ["Espionage"], ["Government", "Energy"], ["Mobile Spyware Gamma (Demo)"], "GB", "United Kingdom"),
        ]
        for slug, name, mid, aliases, mot, sectors, mal, cc, cname in demo_actors:
            if not ThreatActor.query.filter_by(slug=slug).first():
                db.session.add(ThreatActor(
                    slug=slug, name=name, mitre_id=mid, aliases=aliases, motivations=mot,
                    description="Illustrative defensive actor profile for local UI verification.",
                    target_sectors=sectors, target_regions=["Global"], associated_malware=mal,
                    mitre_techniques=["T1566", "T1078"],
                    official_sources=[{"name": "MITRE ATT&CK Groups", "url": "https://attack.mitre.org/groups/"}],
                    country_code=cc, country_name=cname, is_verified=False, is_demo=True,
                ))

        # Welcome notification for demo admin
        fp = "seed:welcome-notification-v1"
        if not Notification.query.filter_by(user_id=admin.id, fingerprint=fp).first():
            db.session.add(Notification(
                user_id=admin.id, fingerprint=fp, category="system", severity="info",
                title="Welcome to ThreatVision (Development Mode)",
                message="Sample records are clearly labeled 'Demo data' and excluded from AI factual RAG answers. Use 'Sync RSS' or 'Sync NVD & KEV' to pull live verified feeds.",
                is_demo=True,
            ))

        db.session.commit()
        write_daily_snapshot(include_demo=True)
        write_daily_snapshot(include_demo=False)
        reindex_verified_corpus()
        print("Seed completed (development demo records + trusted source registry).")
        print(f"Dev admin login: {admin_email} / ThreatVision!2026")


if __name__ == "__main__":
    run_seed()
