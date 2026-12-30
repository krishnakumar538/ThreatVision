"""Real public threat intelligence sync helpers: MITRE ATT&CK (actors & malware) and HIBP public breach metadata.

Strict rules:
- NEVER stores stolen personal data (HIBP public breaches endpoint returns metadata & data categories only).
- NEVER downloads or executes malware samples (MITRE ATT&CK returns descriptive intelligence only).
- NEVER fabricates locations, counts, or events.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from app.extensions import db
from app.models.base import utcnow
from app.models.intel import BreachReport, MalwareReport, ThreatActor
from app.models.source import Source
from app.security.sanitizers import sanitize_plain_text
from app.security.url_safety import is_safe_http_url
from app.services.intel.http_client import fetch_with_retry

MITRE_STIX_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
HIBP_BREACHES_URL = "https://haveibeenpwned.com/api/v3/breaches"


def _slugify(text: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", (text or "").lower()).strip("-")
    return s[:110] or "item"


def _parse_iso(val: str | None) -> datetime | None:
    if not val:
        return None
    try:
        s = str(val).strip()
        if len(s) == 10:
            return datetime.fromisoformat(s).replace(tzinfo=timezone.utc)
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None


def _mitre_ref(obj: dict[str, Any]) -> tuple[str | None, str | None]:
    for ref in obj.get("external_references") or []:
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id"), ref.get("url")
    return None, None


def _infer_malware_category(name: str, desc: str) -> str:
    low = f"{name} {desc}".lower()
    if "ransomware" in low or "encrypts files" in low:
        return "ransomware"
    if "spyware" in low or "surveillance" in low or "keylog" in low:
        return "spyware"
    if "steal" in low or "credential" in low and "browser" in low:
        return "stealer"
    if "wiper" in low or "wipe" in low:
        return "wiper"
    if "worm" in low:
        return "worm"
    if "botnet" in low:
        return "botnet"
    return "trojan"


def _infer_actor_country(desc: str) -> tuple[str | None, str | None]:
    """Only attribute a country when MITRE's own text explicitly states a documented country phrase."""
    low = (desc or "").lower()
    patterns = [
        ("CN", "China", ["chinese", "china-based", "people's republic of china"]),
        ("RU", "Russia", ["russian", "russia-based"]),
        ("KP", "North Korea", ["north korean", "dprk"]),
        ("IR", "Iran", ["iranian", "iran-based"]),
        ("US", "United States", ["united states-based"]),
        ("UA", "Ukraine", ["ukraine-based", "ukrainian"]),
        ("IN", "India", ["india-based"]),
        ("IL", "Israel", ["israel-based"]),
        ("GB", "United Kingdom", ["uk-based", "united kingdom-based"]),
    ]
    for code, name, phrases in patterns:
        if any(p in low for p in phrases):
            return code, name
    return None, None


def _infer_sectors(desc: str) -> list[str]:
    low = (desc or "").lower()
    out = []
    for kw, label in [
        ("government", "Government"),
        ("finance", "Financial Services"),
        ("financial", "Financial Services"),
        ("bank", "Financial Services"),
        ("energy", "Energy"),
        ("healthcare", "Healthcare"),
        ("health", "Healthcare"),
        ("defense", "Defense"),
        ("military", "Defense"),
        ("telecom", "Telecommunications"),
        ("technology", "Technology"),
        ("education", "Education"),
        ("retail", "Retail"),
    ]:
        if kw in low and label not in out:
            out.append(label)
    return out[:6]


def sync_mitre_attack(*, max_malware: int = 40, max_actors: int = 35) -> dict[str, Any]:
    """Sync real defensive malware family & threat actor profiles from MITRE ATT&CK STIX."""
    src = Source.query.filter_by(slug="mitre-attack").first()
    if not src:
        src = Source(
            slug="mitre-attack",
            name="MITRE ATT&CK Enterprise",
            category="actor",
            feed_type="api",
            url=MITRE_STIX_URL,
            trust_tier=1,
            is_enabled=True,
            sync_interval_minutes=1440,
        )
        db.session.add(src)
        db.session.commit()

    mal_added = act_added = 0
    try:
        data = fetch_with_retry(MITRE_STIX_URL, timeout=45.0, max_retries=2)
        objects = data.get("objects") or []

        for obj in objects:
            if obj.get("revoked") or obj.get("x_mitre_deprecated"):
                continue
            otype = obj.get("type")
            if otype == "malware" and mal_added < max_malware:
                name = sanitize_plain_text(obj.get("name") or "")
                desc = sanitize_plain_text(obj.get("description") or "")
                if not name or not desc:
                    continue
                mid, url = _mitre_ref(obj)
                slug = _slugify(f"{mid or ''}-{name}")
                if MalwareReport.query.filter_by(slug=slug).first():
                    continue
                cat = _infer_malware_category(name, desc)
                sev = "critical" if cat in {"ransomware", "wiper"} else ("high" if cat in {"spyware", "stealer", "trojan"} else "medium")
                db.session.add(
                    MalwareReport(
                        slug=slug,
                        name=name[:155],
                        aliases=[sanitize_plain_text(a)[:80] for a in (obj.get("x_mitre_aliases") or []) if a and a != name][:8],
                        category=cat,
                        severity=sev,
                        description=re.sub(r"\(Citation:[^)]+\)", "", desc).strip()[:1600],
                        behaviour_analysis=f"Documented under MITRE ATT&CK Software ID {mid or 'N/A'} as a {cat} family. Platforms: {', '.join(obj.get('x_mitre_platforms') or ['See official profile'])}.",
                        prevention_recommendations="Apply vendor patches promptly, enforce least privilege and application allowlisting, maintain offline immutable backups, and monitor EDR behavioral detections.",
                        target_platforms=[str(p)[:40] for p in (obj.get("x_mitre_platforms") or [])][:6],
                        target_sectors=_infer_sectors(desc),
                        mitre_techniques=[mid] if mid else [],
                        source_name="MITRE ATT&CK",
                        source_url=url if is_safe_http_url(url) else "https://attack.mitre.org/software/",
                        first_seen=_parse_iso(obj.get("created")),
                        last_observed=_parse_iso(obj.get("modified")) or utcnow(),
                        is_verified=True,
                        is_demo=False,
                    )
                )
                mal_added += 1

            elif otype == "intrusion-set" and act_added < max_actors:
                name = sanitize_plain_text(obj.get("name") or "")
                desc = sanitize_plain_text(obj.get("description") or "")
                if not name or not desc:
                    continue
                mid, url = _mitre_ref(obj)
                slug = _slugify(f"{mid or ''}-{name}")
                if ThreatActor.query.filter_by(slug=slug).first():
                    continue
                clean_desc = re.sub(r"\(Citation:[^)]+\)", "", desc).strip()[:1600]
                cc, cname = _infer_actor_country(clean_desc)
                motivations = []
                low = clean_desc.lower()
                if any(k in low for k in ("espionage", "intelligence")):
                    motivations.append("Espionage")
                if any(k in low for k in ("financially", "ransom", "extortion", "monetary")):
                    motivations.append("Financial gain")
                if not motivations:
                    motivations.append("Documented intrusion activity")
                db.session.add(
                    ThreatActor(
                        slug=slug,
                        name=name[:155],
                        mitre_id=mid,
                        aliases=[sanitize_plain_text(a)[:80] for a in (obj.get("aliases") or []) if a and a != name][:10],
                        motivations=motivations,
                        description=clean_desc,
                        target_sectors=_infer_sectors(clean_desc) or ["Multiple sectors"],
                        target_regions=[cname] if cname else ["Global / See source"],
                        official_sources=[{"name": "MITRE ATT&CK", "url": url or "https://attack.mitre.org/groups/"}],
                        country_code=cc,
                        country_name=cname,
                        is_verified=True,
                        is_demo=False,
                    )
                )
                act_added += 1

            if mal_added >= max_malware and act_added >= max_actors:
                break

        src.last_sync_at = utcnow()
        src.last_status = "ok"
        src.last_error = None
        src.items_fetched = mal_added + act_added
        db.session.commit()
        return {"status": "ok", "source": "MITRE ATT&CK", "malware_added": mal_added, "actors_added": act_added}
    except Exception as exc:
        db.session.rollback()
        src.last_sync_at = utcnow()
        src.last_status = "error"
        src.last_error = str(exc)[:300]
        db.session.commit()
        return {"status": "error", "source": "MITRE ATT&CK", "error": str(exc)[:250]}


def sync_hibp_public_breaches(*, limit: int = 35) -> dict[str, Any]:
    """Sync public breach METADATA (categories only, never stolen data) from Have I Been Pwned."""
    src = Source.query.filter_by(slug="hibp-breaches").first()
    if not src:
        src = Source(
            slug="hibp-breaches",
            name="Have I Been Pwned (Public Breaches)",
            category="breach",
            feed_type="api",
            url=HIBP_BREACHES_URL,
            trust_tier=2,
            is_enabled=True,
            sync_interval_minutes=1440,
        )
        db.session.add(src)
        db.session.commit()

    added = 0
    try:
        items = fetch_with_retry(HIBP_BREACHES_URL, timeout=20.0, max_retries=2)
        if not isinstance(items, list):
            raise ValueError("Unexpected breach payload format.")
        # Prioritize most recently added verified breaches
        verified_items = [b for b in items if b.get("IsVerified") and not b.get("IsSensitive")]
        verified_items.sort(key=lambda b: str(b.get("AddedDate") or ""), reverse=True)
        for b in verified_items[:limit]:
            name = sanitize_plain_text(b.get("Name") or "")
            title = sanitize_plain_text(b.get("Title") or name)
            if not name:
                continue
            slug = _slugify(f"hibp-{name}")
            if BreachReport.query.filter_by(slug=slug).first():
                continue
            cats = [sanitize_plain_text(c)[:80] for c in (b.get("DataClasses") or [])][:12]
            pwn_count = int(b.get("PwnCount") or 0)
            sev = "critical" if pwn_count >= 10_000_000 else ("high" if pwn_count >= 500_000 else "medium")
            desc = sanitize_plain_text(b.get("Description") or "")[:1200]
            domain = sanitize_plain_text(b.get("Domain") or "")
            db.session.add(
                BreachReport(
                    slug=slug,
                    organization=title[:195],
                    sector="Technology" if domain else "Public Disclosure",
                    title=f"{title} Public Breach Disclosure"[:295],
                    description=desc,
                    affected_data_categories=cats,
                    severity=sev,
                    published_at=_parse_iso(b.get("AddedDate")),
                    incident_date=_parse_iso(b.get("BreachDate")),
                    reported_scope=f"{pwn_count:,} reported records (HIBP metadata)" if pwn_count else None,
                    official_report_url=f"https://haveibeenpwned.com/PwnedWebsites#{name}",
                    source_name="Have I Been Pwned",
                    prevention_recommendations="Rotate reused passwords, enable phishing-resistant MFA, and watch for targeted phishing referencing disclosed data categories.",
                    is_verified=True,
                    is_demo=False,
                )
            )
            added += 1

        src.last_sync_at = utcnow()
        src.last_status = "ok"
        src.last_error = None
        src.items_fetched = added
        db.session.commit()
        return {"status": "ok", "source": "Have I Been Pwned", "added": added}
    except Exception as exc:
        db.session.rollback()
        src.last_sync_at = utcnow()
        src.last_status = "error"
        src.last_error = str(exc)[:300]
        db.session.commit()
        return {"status": "error", "source": "Have I Been Pwned", "error": str(exc)[:250]}
