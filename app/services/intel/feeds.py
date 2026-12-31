"""Integrations for NIST NVD, CVE.org, CISA KEV, CERT-In advisories, and trusted RSS cyber news."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from typing import Any

import feedparser
from flask import current_app

from app.extensions import db
from app.models.base import utcnow
from app.models.intel import CVERecord, CyberNews, SecurityAdvisory
from app.models.source import Source
from app.security.sanitizers import sanitize_plain_text, title_hash
from app.security.url_safety import is_safe_http_url, normalize_url
from app.security.validators import normalize_cve_id, severity_from_cvss
from app.services.intel.http_client import (
    IntelFetchError,
    fetch_with_retry,
    get_cached_payload,
    set_cached_payload,
)

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVE_ORG_API_URL = "https://cveawg.mitre.org/api/cve/{cve_id}"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CISA_ADVISORIES_RSS = "https://www.cisa.gov/cybersecurity-advisories/all.xml"


def _parse_dt(value: Any) -> datetime | None:
    if not value:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    s = str(value).strip()
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        pass
    try:
        return parsedate_to_datetime(s)
    except Exception:
        return None


def _extract_cvss(metrics: dict[str, Any]) -> tuple[str | None, float | None, str | None, str]:
    for key, ver in [("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")]:
        items = metrics.get(key) or []
        if items:
            data = (items[0] or {}).get("cvssData") or {}
            score = data.get("baseScore")
            vector = data.get("vectorString")
            return ver, float(score) if score is not None else None, vector, severity_from_cvss(score)
    return None, None, None, "info"


def fetch_live_cve(cve_id: str) -> dict[str, Any]:
    """Fetch a live CVE record from NIST NVD and CVE.org with caching & graceful degradation."""
    cid = normalize_cve_id(cve_id)
    cache_key = f"live_cve:{cid}"
    cached, cached_at = get_cached_payload(cache_key)
    if cached:
        return {**cached, "from_cache": True, "cached_at": cached_at}

    result: dict[str, Any] = {"cve_id": cid, "sources": [], "errors": [], "from_cache": False}
    headers = {}
    if current_app.config.get("NVD_API_KEY"):
        headers["apiKey"] = current_app.config["NVD_API_KEY"]

    # 1. NIST NVD
    try:
        data = fetch_with_retry(NVD_API_URL, params={"cveId": cid}, headers=headers)
        vulns = data.get("vulnerabilities") or []
        if vulns:
            cve = (vulns[0] or {}).get("cve") or {}
            descs = cve.get("descriptions") or []
            en_desc = next((d.get("value") for d in descs if d.get("lang") == "en"), "") or ""
            ver, score, vector, sev = _extract_cvss(cve.get("metrics") or {})
            products = []
            for cfg in (cve.get("configurations") or [])[:4]:
                for node in (cfg.get("nodes") or [])[:6]:
                    for match in (node.get("cpeMatch") or [])[:6]:
                        crit = match.get("criteria")
                        if crit:
                            products.append(crit)
            refs = [r.get("url") for r in (cve.get("references") or [])[:10] if is_safe_http_url(r.get("url"))]
            result.update(
                {
                    "description": sanitize_plain_text(en_desc),
                    "cvss_version": ver,
                    "cvss_score": score,
                    "cvss_vector": vector,
                    "severity": sev,
                    "affected_products": products[:20],
                    "references": refs,
                    "published_at": cve.get("published"),
                    "last_modified_at": cve.get("lastModified"),
                }
            )
            result["sources"].append({"name": "NIST NVD", "url": f"https://nvd.nist.gov/vuln/detail/{cid}"})
    except IntelFetchError as exc:
        result["errors"].append(f"NVD: {exc}")

    # 2. CVE.org AWG API
    try:
        org_data = fetch_with_retry(CVE_ORG_API_URL.format(cve_id=cid))
        cna = ((org_data.get("containers") or {}).get("cna") or {})
        title = sanitize_plain_text(cna.get("title") or "")
        if title:
            result["title"] = title
        if not result.get("description"):
            descs = cna.get("descriptions") or []
            if descs:
                result["description"] = sanitize_plain_text(descs[0].get("value") or "")
        result["sources"].append({"name": "CVE.org", "url": f"https://www.cve.org/CVERecord?id={cid}"})
    except IntelFetchError as exc:
        result["errors"].append(f"CVE.org: {exc}")

    if result["sources"]:
        set_cached_payload(cache_key, "NVD+CVE.org", result, ttl_seconds=1800)
        return result

    stale, stale_at = get_cached_payload(cache_key, allow_stale=True)
    if stale:
        return {**stale, "from_cache": True, "stale": True, "cached_at": stale_at, "errors": result["errors"]}
    return result


def sync_nvd_recent(results_per_page: int = 25) -> dict[str, Any]:
    """Incremental sync of recent CVEs from NIST NVD."""
    src = Source.query.filter_by(slug="nvd-cves").first()
    end = utcnow()
    start = end - timedelta(days=3)
    params = {
        "lastModStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000"),
        "lastModEndDate": end.strftime("%Y-%m-%dT%H:%M:%S.000"),
        "resultsPerPage": min(results_per_page, 50),
    }
    headers = {"apiKey": current_app.config["NVD_API_KEY"]} if current_app.config.get("NVD_API_KEY") else {}
    inserted = updated = 0
    try:
        data = fetch_with_retry(NVD_API_URL, params=params, headers=headers)
        for wrap in data.get("vulnerabilities") or []:
            cve = (wrap or {}).get("cve") or {}
            cid = normalize_cve_id(cve.get("id") or "")
            if not cid:
                continue
            descs = cve.get("descriptions") or []
            en_desc = sanitize_plain_text(next((d.get("value") for d in descs if d.get("lang") == "en"), ""))
            ver, score, vector, sev = _extract_cvss(cve.get("metrics") or {})
            cwes = []
            for w in cve.get("weaknesses") or []:
                for wd in w.get("description") or []:
                    if wd.get("value"):
                        cwes.append(sanitize_plain_text(wd["value"]))
            refs = [r.get("url") for r in (cve.get("references") or [])[:10] if is_safe_http_url(r.get("url"))]
            rec = CVERecord.query.filter_by(cve_id=cid).first()
            if not rec:
                rec = CVERecord(cve_id=cid)
                db.session.add(rec)
                inserted += 1
            else:
                updated += 1
            rec.title = rec.title or f"Vulnerability {cid}"
            rec.description = en_desc
            rec.cvss_version = ver
            rec.cvss_score = score
            rec.cvss_vector = vector
            rec.severity = sev
            rec.cwe_ids = list(dict.fromkeys(cwes))[:10]
            rec.references = refs
            rec.source_name = "NIST NVD"
            rec.source_url = f"https://nvd.nist.gov/vuln/detail/{cid}"
            rec.published_at = _parse_dt(cve.get("published"))
            rec.last_modified_at = _parse_dt(cve.get("lastModified"))
            rec.is_verified = True
            rec.is_demo = False
        if src:
            src.last_sync_at = utcnow()
            src.last_status = "ok"
            src.last_error = None
            src.items_fetched = inserted + updated
        db.session.commit()
        if inserted + updated > 0:
            try:
                from app.rag.ingestion import reindex_verified_corpus

                reindex_verified_corpus()
            except Exception:
                pass
        return {"status": "ok", "source": "NIST NVD", "inserted": inserted, "updated": updated}
    except Exception as exc:
        db.session.rollback()
        if src:
            src.last_sync_at = utcnow()
            src.last_status = "error"
            src.last_error = str(exc)[:300]
            db.session.commit()
        return {"status": "error", "source": "NIST NVD", "error": str(exc)}


def sync_cisa_kev(limit: int = 100) -> dict[str, Any]:
    """Sync CISA Known Exploited Vulnerabilities catalog."""
    src = Source.query.filter_by(slug="cisa-kev").first()
    inserted = updated = 0
    try:
        data = fetch_with_retry(CISA_KEV_URL)
        vulns = (data.get("vulnerabilities") or [])[:limit]
        for v in vulns:
            cid = normalize_cve_id(v.get("cveID") or "")
            if not cid:
                continue
            rec = CVERecord.query.filter_by(cve_id=cid).first()
            if not rec:
                rec = CVERecord(
                    cve_id=cid,
                    title=sanitize_plain_text(v.get("vulnerabilityName") or cid),
                    description=sanitize_plain_text(v.get("shortDescription") or ""),
                    severity="high",
                    source_name="CISA KEV",
                    source_url=f"https://nvd.nist.gov/vuln/detail/{cid}",
                    affected_products=[f"{v.get('vendorProject', '')} {v.get('product', '')}".strip()],
                    is_verified=True,
                    is_demo=False,
                )
                db.session.add(rec)
                inserted += 1
            else:
                updated += 1
            rec.is_kev = True
            rec.kev_date_added = _parse_dt(v.get("dateAdded"))
            rec.kev_due_date = _parse_dt(v.get("dueDate"))
            rec.kev_required_action = sanitize_plain_text(v.get("requiredAction") or "")
            rec.kev_ransomware_use = sanitize_plain_text(v.get("knownRansomwareCampaignUse") or "")
            if not rec.published_at:
                rec.published_at = rec.kev_date_added
        if src:
            src.last_sync_at = utcnow()
            src.last_status = "ok"
            src.last_error = None
            src.items_fetched = inserted + updated
        db.session.commit()
        if inserted + updated > 0:
            try:
                from app.rag.ingestion import reindex_verified_corpus

                reindex_verified_corpus()
            except Exception:
                pass
        return {"status": "ok", "source": "CISA KEV", "inserted": inserted, "updated": updated}
    except Exception as exc:
        db.session.rollback()
        if src:
            src.last_sync_at = utcnow()
            src.last_status = "error"
            src.last_error = str(exc)[:300]
            db.session.commit()
        return {"status": "error", "source": "CISA KEV", "error": str(exc)}


def _infer_category(text: str) -> str:
    low = (text or "").lower()
    if any(k in low for k in ("ransomware", "malware", "trojan", "spyware", "botnet")):
        return "malware"
    if any(k in low for k in ("breach", "exposed", "leak", "stolen data")):
        return "breach"
    if any(k in low for k in ("phishing", "credential", "scam", "smishing")):
        return "phishing"
    if any(k in low for k in ("cve-", "vulnerability", "zero-day", "patch", "advisory")):
        return "vulnerability"
    return "general"


def sync_rss_news_sources(*, timeout: float = 8.0, max_retries: int = 2, reindex: bool = True) -> dict[str, Any]:
    """Fetch configured enabled RSS news & advisory sources, deduplicate by normalized URL and title hash."""
    sources = Source.query.filter(Source.is_enabled.is_(True), Source.feed_type == "rss").all()
    total_inserted = 0
    results = []

    for src in sources:
        if not is_safe_http_url(src.url):
            continue
        inserted = 0
        try:
            raw_xml = fetch_with_retry(src.url, expect_json=False, timeout=timeout, max_retries=max_retries)
            parsed = feedparser.parse(raw_xml)
            for entry in (parsed.entries or [])[:25]:
                title = sanitize_plain_text(getattr(entry, "title", ""))[:295]
                link = str(getattr(entry, "link", "")).strip()
                if not title or not is_safe_http_url(link):
                    continue
                norm_u = normalize_url(link)[:595]
                t_hash = title_hash(title)
                summary = sanitize_plain_text(getattr(entry, "summary", "") or getattr(entry, "description", ""))[:1200]
                pub_dt = _parse_dt(getattr(entry, "published", None) or getattr(entry, "updated", None))

                if src.category == "advisory":
                    adv_id = f"{src.slug}:{t_hash[:12]}"
                    if SecurityAdvisory.query.filter(
                        (SecurityAdvisory.advisory_id == adv_id) | (SecurityAdvisory.source_url == link)
                    ).first():
                        continue
                    country_code = "IN" if "cert-in" in src.slug.lower() else ("US" if "cisa" in src.slug.lower() else None)
                    country_name = "India" if country_code == "IN" else ("United States" if country_code == "US" else None)
                    db.session.add(
                        SecurityAdvisory(
                            advisory_id=adv_id,
                            title=title,
                            summary=summary,
                            severity="high" if any(k in title.lower() for k in ("critical", "active", "zero-day", "kev")) else "medium",
                            source_name=src.name,
                            source_url=link,
                            published_at=pub_dt or utcnow(),
                            country_code=country_code,
                            country_name=country_name,
                            is_verified=True,
                            is_demo=False,
                        )
                    )
                    inserted += 1
                else:
                    if CyberNews.query.filter(
                        (CyberNews.normalized_url == norm_u) | (CyberNews.title_hash == t_hash) | (CyberNews.url == link)
                    ).first():
                        continue
                    cat = _infer_category(f"{title} {summary}")
                    sev = "high" if any(k in f"{title} {summary}".lower() for k in ("critical", "zero-day", "ransomware", "exploited")) else "info"
                    db.session.add(
                        CyberNews(
                            title=title,
                            title_hash=t_hash,
                            url=link,
                            normalized_url=norm_u,
                            summary=summary,
                            category=cat,
                            severity=sev,
                            source_id=src.id,
                            source_name=src.name,
                            author=sanitize_plain_text(getattr(entry, "author", ""))[:120] or None,
                            published_at=pub_dt or utcnow(),
                            is_verified=True,
                            is_demo=False,
                            trust_tier=src.trust_tier,
                        )
                    )
                    inserted += 1
            src.last_sync_at = utcnow()
            src.last_status = "ok"
            src.last_error = None
            src.items_fetched = inserted
            db.session.commit()
            total_inserted += inserted
            results.append({"source": src.name, "status": "ok", "inserted": inserted})
        except Exception as exc:
            db.session.rollback()
            src.last_sync_at = utcnow()
            src.last_status = "error"
            src.last_error = str(exc)[:300]
            db.session.commit()
            results.append({"source": src.name, "status": "error", "error": str(exc)[:200]})

    if reindex and total_inserted > 0:
        try:
            from app.rag.ingestion import reindex_verified_corpus

            reindex_verified_corpus()
        except Exception:
            pass
    return {"status": "ok", "total_inserted": total_inserted, "sources": results}
