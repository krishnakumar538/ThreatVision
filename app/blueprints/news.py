"""Module 03: Cyber News blueprint."""
from __future__ import annotations

from flask import Blueprint, current_app, jsonify, render_template, request
from flask_login import login_required

from app.extensions import db, limiter, socketio
from app.i18n.loader import resolve_request_language
from app.models.intel import CyberNews
from app.models.source import Source
from app.security.validators import safe_int, validate_pagination
from app.services.countries import COUNTRY_CENTROIDS
from app.services.i18n_translate import translate_items
from app.services.intel.bootstrap import auto_sync_if_stale, ensure_default_sources
from app.services.intel.country_news import (
    load_verified_india_archive,
    resolve_country,
    sync_all_countries_news,
    sync_news_for_country,
)
from app.services.intel.feeds import sync_rss_news_sources

bp = Blueprint("news", __name__)


@bp.route("/news")
@login_required
def page():
    return render_template("modules/news.html", active_module="news")


@bp.route("/api/news")
@login_required
def api_list():
    auto_sync_if_stale(interval_minutes=60)
    page_num, per_page = validate_pagination(request.args)
    q = (request.args.get("q") or "").strip()
    country = (request.args.get("country") or "").strip()
    category = (request.args.get("category") or "").strip().lower()
    severity = (request.args.get("severity") or "").strip().lower()
    source = (request.args.get("source") or "").strip()

    query = CyberNews.query.filter(CyberNews.deleted_at.is_(None), CyberNews.is_demo.is_(False))
    if q:
        like = f"%{q}%"
        query = query.filter((CyberNews.title.ilike(like)) | (CyberNews.summary.ilike(like)) | (CyberNews.source_name.ilike(like)))
    if country:
        # Resolve code or name (e.g. "IN" -> "India") and match explicit country fields OR mention in article text
        resolved = resolve_country(country)
        if resolved:
            matched_code, matched_name = resolved
        else:
            matched_name = country
            matched_code = country.upper() if len(country) <= 3 else ""

        c_like = f"%{matched_name}%"
        cond = (
            (CyberNews.country_name.ilike(c_like))
            | (CyberNews.title.ilike(c_like))
            | (CyberNews.summary.ilike(c_like))
        )
        if matched_code:
            cond = cond | (CyberNews.country_code == matched_code)

        # If DB has fewer than 3 real articles for this country, load verified archive (India) & fetch live news
        if not current_app.config.get("TESTING"):
            if matched_code == "IN" and query.filter(cond).count() < 3:
                load_verified_india_archive()
            if query.filter(cond).count() < 3:
                sync_news_for_country(matched_code or matched_name, max_items=8, timeout=4.5, max_retries=1)

        query = query.filter(cond)
    if category and category != "all":
        query = query.filter(CyberNews.category == category)
    if severity and severity != "all":
        query = query.filter(CyberNews.severity == severity)
    if source and source != "all":
        query = query.filter(CyberNews.source_name == source)

    pag = query.order_by(CyberNews.published_at.desc().nullslast(), CyberNews.id.desc()).paginate(
        page=page_num, per_page=per_page, error_out=False
    )
    last_sync = db.session.query(db.func.max(Source.last_sync_at)).filter(Source.category == "news").scalar()
    sources = [r[0] for r in db.session.query(CyberNews.source_name).filter(CyberNews.deleted_at.is_(None)).distinct().all() if r[0]]
    lang = resolve_request_language()
    items = [i.to_dict() for i in pag.items]
    if lang != "en" and items:
        items = translate_items(items, ("title", "summary"), lang)
    return jsonify(
        {
            "items": items,
            "total": pag.total,
            "page": pag.page,
            "pages": pag.pages,
            "per_page": per_page,
            "sources": sorted(sources),
            "countries": sorted(
                [{"code": k, "name": str(v["name"])} for k, v in COUNTRY_CENTROIDS.items()],
                key=lambda x: x["name"],
            ),
            "language": lang,
            "last_updated": last_sync.isoformat() if last_sync else None,
        }
    )


@bp.route("/api/news/<int:item_id>")
@login_required
def api_detail(item_id: int):
    rec = CyberNews.query.filter_by(id=item_id).filter(CyberNews.deleted_at.is_(None)).first()
    if not rec:
        return jsonify({"error": "Article not found."}), 404
    return jsonify(rec.to_dict())


@bp.route("/api/news/refresh", methods=["POST"])
@login_required
@limiter.limit("4 per minute")
def api_refresh():
    ensure_default_sources()
    res = sync_rss_news_sources()
    if res.get("total_inserted", 0) > 0:
        try:
            socketio.emit("new_article", {"inserted": res["total_inserted"]})
        except Exception:
            pass
    return jsonify(res)


@bp.route("/api/news/sync-countries", methods=["POST"])
@login_required
@limiter.limit("6 per minute")
def api_sync_countries():
    """Fetch real latest & previous cyber news for one country (?country=...) or a batch of all 27 countries."""
    country = (request.args.get("country") or "").strip()
    if country:
        return jsonify(sync_news_for_country(country, max_items=10))
    offset = safe_int(request.args.get("offset", 0), default=0, min_val=0, max_val=100)
    batch_size = safe_int(request.args.get("batch_size", 6), default=6, min_val=1, max_val=27)
    return jsonify(sync_all_countries_news(offset=offset, batch_size=batch_size, max_per_country=4))
