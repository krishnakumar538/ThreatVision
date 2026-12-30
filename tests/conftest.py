"""Shared pytest fixtures for ThreatVision test suite."""
from __future__ import annotations

import re

import pytest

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
from app.models.user import User, UserPreference, UserProfile
from app.rag.ingestion import reindex_verified_corpus
from app.security.sanitizers import title_hash
from app.security.url_safety import normalize_url


def extract_csrf(html_bytes: bytes) -> str:
    text = html_bytes.decode("utf-8", errors="ignore")
    m = re.search(r'name="csrf-token"\s+content="([^"]+)"', text) or re.search(
        r'name="csrf_token"\s+value="([^"]+)"', text
    )
    return m.group(1) if m else ""


@pytest.fixture()
def app():
    application = create_app("testing")
    with application.app_context():
        db.create_all()
        yield application
        db.session.remove()
        db.drop_all()


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def users(app):
    u1 = User(
        email="alice@threatvision.test",
        password_hash=hash_password("StrongPass!2026"),
        role="user",
        is_email_verified=True,
        email_verified_at=utcnow(),
    )
    u2 = User(
        email="bob@threatvision.test",
        password_hash=hash_password("StrongPass!2026"),
        role="user",
        is_email_verified=True,
        email_verified_at=utcnow(),
    )
    admin = User(
        email="admin@threatvision.test",
        password_hash=hash_password("AdminPass!2026"),
        role="admin",
        is_email_verified=True,
        email_verified_at=utcnow(),
    )
    db.session.add_all([u1, u2, admin])
    db.session.flush()
    for u, name in [(u1, "Alice Analyst"), (u2, "Bob Analyst"), (admin, "Admin User")]:
        db.session.add(UserProfile(user_id=u.id, full_name=name))
        db.session.add(UserPreference(user_id=u.id, language="en", theme="light"))
    db.session.commit()
    return {"alice": u1, "bob": u2, "admin": admin}


@pytest.fixture()
def sample_intel(app):
    now = utcnow()
    news = CyberNews(
        title="Verified CISA Alert on Gateway Hardening",
        title_hash=title_hash("Verified CISA Alert on Gateway Hardening"),
        url="https://www.cisa.gov/news-events/alerts/gateway-hardening",
        normalized_url=normalize_url("https://www.cisa.gov/news-events/alerts/gateway-hardening"),
        summary="CISA urges defenders to patch internet-facing gateways and disable legacy protocols.",
        category="vulnerability",
        severity="high",
        source_name="CISA",
        published_at=now,
        country_code="US",
        country_name="United States",
        is_verified=True,
        is_demo=False,
        trust_tier=1,
    )
    demo_news = CyberNews(
        title="Demo Secret Placeholder Article",
        title_hash=title_hash("Demo Secret Placeholder Article"),
        url="https://example.invalid/demo-secret",
        normalized_url=normalize_url("https://example.invalid/demo-secret"),
        summary="This demo-only text contains XYZZYDEMOTOKEN and must NEVER appear in AI RAG facts.",
        category="general",
        severity="info",
        source_name="Demo Seed",
        published_at=now,
        is_verified=False,
        is_demo=True,
        trust_tier=3,
    )
    cve = CVERecord(
        cve_id="CVE-2024-99999",
        title="Test Verified Critical CVE",
        description="Authentication bypass vulnerability in example enterprise gateway.",
        cvss_version="3.1",
        cvss_score=9.8,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        severity="critical",
        affected_products=["cpe:2.3:a:vendor:gateway:1.0:*:*:*:*:*:*:*"],
        is_kev=True,
        source_name="NIST NVD",
        source_url="https://nvd.nist.gov/vuln/detail/CVE-2024-99999",
        published_at=now,
        is_verified=True,
        is_demo=False,
    )
    mal = MalwareReport(
        slug="lockbit-test",
        name="ExampleRansom",
        category="ransomware",
        severity="critical",
        description="Descriptive ransomware profile for unit testing.",
        behaviour_analysis="Encrypts files and drops ransom note.",
        prevention_recommendations="Offline backups and MFA.",
        source_name="MITRE ATT&CK",
        source_url="https://attack.mitre.org/",
        country_code="DE",
        country_name="Germany",
        last_observed=now,
        is_verified=True,
        is_demo=False,
    )
    breach = BreachReport(
        slug="breach-test",
        organization="TestOrg",
        sector="Technology",
        title="Public Misconfiguration Notice",
        description="Disclosed misconfiguration affecting metadata categories.",
        affected_data_categories=["Email categories"],
        severity="high",
        published_at=now,
        official_report_url="https://example.org/notice",
        source_name="Public Advisory",
        country_code="IN",
        country_name="India",
        is_verified=True,
        is_demo=False,
    )
    adv = SecurityAdvisory(
        advisory_id="CERTIN-2024-TEST",
        title="CERT-In Advisory on Browser Updates",
        summary="Update affected browsers immediately to remediate critical issues.",
        recommendations="Deploy latest vendor patch.",
        severity="high",
        source_name="CERT-In",
        source_url="https://www.cert-in.org.in/test-adv",
        published_at=now,
        country_code="IN",
        country_name="India",
        is_verified=True,
        is_demo=False,
    )
    actor = ThreatActor(
        slug="actor-test",
        name="TestGroup",
        mitre_id="G9999",
        aliases=["TG-1"],
        motivations=["Espionage"],
        description="Defensive actor profile.",
        target_sectors=["Government"],
        associated_malware=["ExampleRansom"],
        official_sources=[{"name": "MITRE", "url": "https://attack.mitre.org/groups/"}],
        country_code="GB",
        country_name="United Kingdom",
        is_verified=True,
        is_demo=False,
    )
    db.session.add_all([news, demo_news, cve, mal, breach, adv, actor])
    db.session.commit()
    reindex_verified_corpus()
    return {"news": news, "demo_news": demo_news, "cve": cve, "malware": mal, "breach": breach, "advisory": adv, "actor": actor}


def login_client(client, email: str, password: str) -> str:
    page = client.get("/auth/login")
    token = extract_csrf(page.data)
    res = client.post(
        "/auth/login",
        data={"csrf_token": token, "email": email, "password": password},
        follow_redirects=True,
    )
    assert res.status_code == 200
    return extract_csrf(res.data)
