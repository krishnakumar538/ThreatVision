"""Database-derived intelligence statistics, map markers, snapshots, and baseline anomaly detection."""
from __future__ import annotations

import math
from collections import Counter
from datetime import date, datetime, timedelta, timezone

from sqlalchemy import func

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
from app.models.phishing import AnalyticsSnapshot
from app.models.source import Source
from app.services.countries import COUNTRY_CENTROIDS, get_country_coords


def _cutoff(days: int | None) -> datetime | None:
    if not days or days <= 0:
        return None
    return utcnow() - timedelta(days=days)


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt


def _severity_counts(include_demo: bool, cutoff: datetime | None) -> dict[str, int]:
    totals = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    specs = [
        (CVERecord, CVERecord.published_at, False),
        (SecurityAdvisory, SecurityAdvisory.published_at, True),
        (BreachReport, BreachReport.published_at, True),
        (MalwareReport, MalwareReport.last_observed, True),
        (CyberNews, CyberNews.published_at, True),
    ]
    for model, date_col, soft in specs:
        q = db.session.query(model.severity, func.count(model.id))
        if soft:
            q = q.filter(model.deleted_at.is_(None))
        if not include_demo:
            q = q.filter(model.is_demo.is_(False))
        if cutoff:
            q = q.filter((date_col >= cutoff) | (date_col.is_(None)))
        for sev, cnt in q.group_by(model.severity).all():
            key = (sev or "info").lower()
            totals[key if key in totals else "info"] += int(cnt or 0)
    return totals


def _zscore_anomalies() -> list[dict]:
    """Compare latest snapshot counts against trailing 30-day baseline snapshots."""
    since = date.today() - timedelta(days=30)
    snaps = (
        AnalyticsSnapshot.query.filter(AnalyticsSnapshot.snapshot_date >= since)
        .order_by(AnalyticsSnapshot.snapshot_date.asc())
        .all()
    )
    if len(snaps) < 5:
        return [
            {
                "metric": "baseline",
                "label": "Trailing 30-day baseline",
                "z_score": None,
                "status": "insufficient_history",
                "detail": f"Collected {len(snaps)} daily snapshot(s); at least 5 are required to compute z-score anomalies.",
            }
        ]

    latest = snaps[-1]
    hist = snaps[:-1]
    anomalies = []
    for attr, label in [
        ("cve_count", "CVE Volume"),
        ("advisory_count", "Advisory Volume"),
        ("news_count", "News Volume"),
        ("critical_count", "Critical Severity Count"),
    ]:
        vals = [float(getattr(s, attr, 0) or 0) for s in hist]
        mean = sum(vals) / len(vals)
        var = sum((v - mean) ** 2 for v in vals) / len(vals)
        std = math.sqrt(var)
        cur = float(getattr(latest, attr, 0) or 0)
        z = round((cur - mean) / std, 2) if std > 0 else 0.0
        status = "elevated" if z >= 2.0 else ("below_baseline" if z <= -2.0 else "normal")
        anomalies.append(
            {
                "metric": attr,
                "label": label,
                "current": int(cur),
                "baseline_mean": round(mean, 2),
                "z_score": z,
                "status": status,
                "detail": f"Current={int(cur)}, 30d mean={round(mean, 2)}, z={z}.",
            }
        )
    return anomalies


def get_overview_stats(days: int | None = 30, include_demo: bool = True) -> dict:
    cutoff = _cutoff(days)

    def _count(model, date_col=None, soft=True, extra_filter=None):
        q = db.session.query(func.count(model.id))
        if soft:
            q = q.filter(model.deleted_at.is_(None))
        if not include_demo:
            q = q.filter(model.is_demo.is_(False))
        if extra_filter is not None:
            q = q.filter(extra_filter)
        if cutoff and date_col is not None:
            q = q.filter((date_col >= cutoff) | (date_col.is_(None)))
        return int(q.scalar() or 0)

    news_total = _count(CyberNews, CyberNews.published_at, True)
    malware_total = _count(MalwareReport, MalwareReport.last_observed, True)
    breach_total = _count(BreachReport, BreachReport.published_at, True)
    cve_total = _count(CVERecord, CVERecord.published_at, False)
    kev_total = _count(CVERecord, CVERecord.published_at, False, CVERecord.is_kev.is_(True))
    advisory_total = _count(SecurityAdvisory, SecurityAdvisory.published_at, True)
    actor_total = _count(ThreatActor, None, True)

    demo_count = (
        db.session.query(func.count(CyberNews.id)).filter(CyberNews.is_demo.is_(True), CyberNews.deleted_at.is_(None)).scalar() or 0
    ) + (
        db.session.query(func.count(MalwareReport.id)).filter(MalwareReport.is_demo.is_(True), MalwareReport.deleted_at.is_(None)).scalar() or 0
    ) + (
        db.session.query(func.count(BreachReport.id)).filter(BreachReport.is_demo.is_(True), BreachReport.deleted_at.is_(None)).scalar() or 0
    ) + (
        db.session.query(func.count(CVERecord.id)).filter(CVERecord.is_demo.is_(True)).scalar() or 0
    ) + (
        db.session.query(func.count(SecurityAdvisory.id)).filter(SecurityAdvisory.is_demo.is_(True), SecurityAdvisory.deleted_at.is_(None)).scalar() or 0
    ) + (
        db.session.query(func.count(ThreatActor.id)).filter(ThreatActor.is_demo.is_(True), ThreatActor.deleted_at.is_(None)).scalar() or 0
    )

    last_sync_row = db.session.query(func.max(Source.last_sync_at)).scalar()
    last_updated = _as_utc(last_sync_row) or utcnow()

    severity_dist = _severity_counts(include_demo, cutoff)

    # Recent activity across real DB tables
    recent = []
    for item in CyberNews.query.filter(CyberNews.deleted_at.is_(None)).order_by(CyberNews.published_at.desc().nullslast()).limit(4):
        recent.append({"type": "news", "id": item.id, "title": item.title, "severity": item.severity, "source": item.source_name, "is_demo": item.is_demo, "ts": item.published_at.isoformat() if item.published_at else None})
    for item in CVERecord.query.order_by(CVERecord.published_at.desc().nullslast()).limit(4):
        recent.append({"type": "cve", "id": item.id, "title": f"{item.cve_id}: {item.title or item.description[:80]}", "severity": item.severity, "source": item.source_name, "is_demo": item.is_demo, "ts": item.published_at.isoformat() if item.published_at else None})
    for item in SecurityAdvisory.query.filter(SecurityAdvisory.deleted_at.is_(None)).order_by(SecurityAdvisory.published_at.desc().nullslast()).limit(3):
        recent.append({"type": "advisory", "id": item.id, "title": item.title, "severity": item.severity, "source": item.source_name, "is_demo": item.is_demo, "ts": item.published_at.isoformat() if item.published_at else None})
    recent.sort(key=lambda x: x.get("ts") or "", reverse=True)

    return {
        "counts": {
            "news": news_total,
            "malware": malware_total,
            "breaches": breach_total,
            "cves": cve_total,
            "kev": kev_total,
            "advisories": advisory_total,
            "actors": actor_total,
            "demo_records": int(demo_count),
        },
        "severity_distribution": severity_dist,
        "recent_activity": recent[:8],
        "has_demo_data": int(demo_count) > 0,
        "days": days,
        "last_updated": last_updated.isoformat(),
    }


def get_map_markers(
    *,
    category: str | None = None,
    severity: str | None = None,
    days: int | None = None,
    include_demo: bool = True,
) -> dict:
    """Return country-level markers derived ONLY from records with an explicit country_code."""
    cutoff = _cutoff(days)
    items: list[dict] = []

    def _append(record_type: str, rec, date_val: datetime | None, sev: str, title: str, url: str | None, source_name: str):
        code = (rec.country_code or "").strip().upper()
        if not code:
            return
        coords = get_country_coords(code)
        if not coords:
            return
        if category and category != "all" and record_type != category:
            return
        if severity and severity != "all" and (sev or "info").lower() != severity.lower():
            return
        if cutoff and date_val and _as_utc(date_val) < cutoff:
            return
        items.append(
            {
                "type": record_type,
                "id": rec.id,
                "title": title,
                "severity": (sev or "info").lower(),
                "source_name": source_name,
                "source_url": url,
                "country_code": code,
                "country_name": rec.country_name or str(coords["name"]),
                "lat": float(coords["lat"]),
                "lon": float(coords["lon"]),
                "published_at": date_val.isoformat() if date_val else None,
                "is_verified": bool(getattr(rec, "is_verified", False)),
                "is_demo": bool(getattr(rec, "is_demo", False)),
            }
        )

    for q, rtype in [
        (SecurityAdvisory.query.filter(SecurityAdvisory.deleted_at.is_(None)), "advisory"),
        (BreachReport.query.filter(BreachReport.deleted_at.is_(None)), "breach"),
        (CyberNews.query.filter(CyberNews.deleted_at.is_(None)), "news"),
        (MalwareReport.query.filter(MalwareReport.deleted_at.is_(None)), "malware"),
        (ThreatActor.query.filter(ThreatActor.deleted_at.is_(None)), "actor"),
    ]:
        if not include_demo:
            q = q.filter_by(is_demo=False)
        for rec in q.all():
            if rtype == "advisory":
                _append(rtype, rec, rec.published_at, rec.severity, rec.title, rec.source_url, rec.source_name)
            elif rtype == "breach":
                _append(rtype, rec, rec.published_at, rec.severity, f"{rec.organization}: {rec.title}", rec.official_report_url, rec.source_name)
            elif rtype == "news":
                _append(rtype, rec, rec.published_at, rec.severity, rec.title, rec.url, rec.source_name)
            elif rtype == "malware":
                _append(rtype, rec, rec.last_observed, rec.severity, rec.name, rec.source_url, rec.source_name)
            elif rtype == "actor":
                _append(rtype, rec, rec.updated_at, "high", rec.name, (rec.official_sources[0]["url"] if rec.official_sources else None), "MITRE ATT&CK / Public")

    by_country: dict[str, dict] = {}
    for it in items:
        cc = it["country_code"]
        bucket = by_country.setdefault(
            cc,
            {
                "country_code": cc,
                "country_name": it["country_name"],
                "lat": it["lat"],
                "lon": it["lon"],
                "count": 0,
                "max_severity": "info",
                "severities": Counter(),
                "categories": Counter(),
                "has_demo": False,
                "items": [],
            },
        )
        bucket["count"] += 1
        bucket["severities"][it["severity"]] += 1
        bucket["categories"][it["type"]] += 1
        if it["is_demo"]:
            bucket["has_demo"] = True
        bucket["items"].append(it)

    rank = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
    countries_out = []
    for b in by_country.values():
        b["max_severity"] = max(b["severities"].keys(), key=lambda s: rank.get(s, 0))
        b["severities"] = dict(b["severities"])
        b["categories"] = dict(b["categories"])
        countries_out.append(b)
    countries_out.sort(key=lambda x: x["count"], reverse=True)

    return {
        "countries": countries_out,
        "incidents": items,
        "total_incidents": len(items),
        "total_countries": len(countries_out),
        "last_updated": utcnow().isoformat(),
    }


def get_all_country_details(*, days: int | None = 365, include_demo: bool = False) -> dict:
    """Return every tracked country with exact DB-derived category & severity counts (never fabricated)."""
    map_data = get_map_markers(days=days, include_demo=include_demo)
    by_code = {c["country_code"]: c for c in map_data["countries"]}

    all_rows = []
    for code, meta in COUNTRY_CENTROIDS.items():
        name = str(meta["name"])
        hit = by_code.get(code)
        cats = (hit or {}).get("categories", {})
        sevs = (hit or {}).get("severities", {})
        total = int((hit or {}).get("count", 0))
        all_rows.append(
            {
                "country_code": code,
                "country_name": name,
                "lat": float(meta["lat"]),
                "lon": float(meta["lon"]),
                "total": total,
                "news": int(cats.get("news", 0)),
                "advisories": int(cats.get("advisory", 0)),
                "breaches": int(cats.get("breach", 0)),
                "malware": int(cats.get("malware", 0)),
                "actors": int(cats.get("actor", 0)),
                "max_severity": (hit or {}).get("max_severity", "info") if total else "none",
                "severities": sevs,
            }
        )

    # Include any extra country codes present in DB outside static centroid map
    for code, hit in by_code.items():
        if code not in COUNTRY_CENTROIDS:
            cats = hit.get("categories", {})
            all_rows.append(
                {
                    "country_code": code,
                    "country_name": hit["country_name"],
                    "lat": hit["lat"],
                    "lon": hit["lon"],
                    "total": int(hit["count"]),
                    "news": int(cats.get("news", 0)),
                    "advisories": int(cats.get("advisory", 0)),
                    "breaches": int(cats.get("breach", 0)),
                    "malware": int(cats.get("malware", 0)),
                    "actors": int(cats.get("actor", 0)),
                    "max_severity": hit.get("max_severity", "info"),
                    "severities": hit.get("severities", {}),
                }
            )

    all_rows.sort(key=lambda r: (-r["total"], r["country_name"]))
    return {
        "countries": all_rows,
        "total_countries": len(all_rows),
        "reported_countries": sum(1 for r in all_rows if r["total"] > 0),
        "last_updated": utcnow().isoformat(),
    }


def get_analytics_data(days: int | None = 30, include_demo: bool = True) -> dict:
    overview = get_overview_stats(days=days, include_demo=include_demo)
    map_data = get_map_markers(days=days, include_demo=include_demo)

    # Malware category breakdown
    mq = db.session.query(MalwareReport.category, func.count(MalwareReport.id)).filter(MalwareReport.deleted_at.is_(None))
    if not include_demo:
        mq = mq.filter(MalwareReport.is_demo.is_(False))
    malware_categories = {cat: int(cnt) for cat, cnt in mq.group_by(MalwareReport.category).all()}

    # News category breakdown
    nq = db.session.query(CyberNews.category, func.count(CyberNews.id)).filter(CyberNews.deleted_at.is_(None))
    if not include_demo:
        nq = nq.filter(CyberNews.is_demo.is_(False))
    news_categories = {cat: int(cnt) for cat, cnt in nq.group_by(CyberNews.category).all()}

    # Monthly timeline from published CVEs & news
    monthly: dict[str, dict[str, int]] = {}
    for model, col, key, soft in [
        (CVERecord, CVERecord.published_at, "cves", False),
        (CyberNews, CyberNews.published_at, "news", True),
        (BreachReport, BreachReport.published_at, "breaches", True),
        (SecurityAdvisory, SecurityAdvisory.published_at, "advisories", True),
    ]:
        q = model.query
        if soft:
            q = q.filter(model.deleted_at.is_(None))
        if not include_demo:
            q = q.filter(model.is_demo.is_(False))
        for rec in q.all():
            dt = getattr(rec, col.key, None)
            if dt:
                ym = dt.strftime("%Y-%m")
                monthly.setdefault(ym, {"cves": 0, "news": 0, "breaches": 0, "advisories": 0})
                monthly[ym][key] += 1

    monthly_sorted = [{"month": k, **monthly[k]} for k in sorted(monthly.keys())[-12:]]
    country_dist = {c["country_name"]: c["count"] for c in map_data["countries"][:12]}

    return {
        **overview,
        "malware_categories": malware_categories,
        "news_categories": news_categories,
        "country_distribution": country_dist,
        "monthly_trends": monthly_sorted,
        "anomalies": _zscore_anomalies(),
    }


def write_daily_snapshot(include_demo: bool = False) -> AnalyticsSnapshot:
    today = date.today()
    stats = get_analytics_data(days=None, include_demo=include_demo)
    snap = AnalyticsSnapshot.query.filter_by(snapshot_date=today, include_demo=include_demo).first()
    if not snap:
        snap = AnalyticsSnapshot(snapshot_date=today, include_demo=include_demo)
        db.session.add(snap)

    c = stats["counts"]
    s = stats["severity_distribution"]
    snap.news_count = c["news"]
    snap.malware_count = c["malware"]
    snap.breach_count = c["breaches"]
    snap.cve_count = c["cves"]
    snap.kev_count = c["kev"]
    snap.advisory_count = c["advisories"]
    snap.actor_count = c["actors"]
    snap.critical_count = s["critical"]
    snap.high_count = s["high"]
    snap.medium_count = s["medium"]
    snap.low_count = s["low"]
    snap.info_count = s["info"]
    snap.country_breakdown = stats["country_distribution"]
    snap.category_breakdown = stats["news_categories"]
    db.session.commit()
    return snap
