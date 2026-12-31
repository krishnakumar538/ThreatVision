"""Module 01: Overview blueprint, real-data auto-sync, fast refresh, and hourly Vercel Cron endpoint."""
from __future__ import annotations

import os
import secrets

from flask import Blueprint, current_app, jsonify, render_template, request
from flask_login import login_required

from app.extensions import csrf, limiter
from app.i18n.loader import resolve_request_language
from app.security.validators import safe_int
from app.services.i18n_translate import translate_items
from app.services.intel.bootstrap import (
    auto_sync_if_stale,
    ensure_default_sources,
    is_news_stale,
    run_hourly_sync,
)
from app.services.intel.feeds import sync_rss_news_sources
from app.services.stats import get_all_country_details, get_overview_stats

bp = Blueprint("overview", __name__)


@bp.route("/")
@bp.route("/overview")
@login_required
def page():
    return render_template("modules/overview.html", active_module="overview")


@bp.route("/api/overview")
@login_required
def api_overview():
    days = safe_int(request.args.get("days", 30), default=30, min_val=0, max_val=3650)
    lang = resolve_request_language()
    try:
        auto_sync_if_stale(interval_minutes=60)
    except Exception as exc:
        from app.extensions import db

        db.session.rollback()
        current_app.logger.warning("Overview auto-sync error ignored: %s", type(exc).__name__)
    data = get_overview_stats(days=days or None, include_demo=False)
    data["has_demo_data"] = False
    if lang != "en" and data.get("recent_activity"):
        data["recent_activity"] = translate_items(data["recent_activity"], ("title",), lang)
    data["language"] = lang
    return jsonify(data)


@bp.route("/api/overview/countries")
@login_required
def api_countries():
    days = safe_int(request.args.get("days", 365), default=365, min_val=0, max_val=3650)
    return jsonify(get_all_country_details(days=days or None, include_demo=False))


@bp.route("/api/overview/refresh", methods=["POST"])
@login_required
@limiter.limit("6 per minute")
def api_refresh():
    days = safe_int(request.args.get("days", 30), default=30, min_val=0, max_val=3650)
    lang = resolve_request_language()
    is_serverless = bool(os.getenv("VERCEL") or os.getenv("VERCEL_ENV"))
    ensure_default_sources()

    # Keep interactive refresh fast (avoids 10s serverless timeouts on the 35 MB MITRE file)
    if request.args.get("full", "false").lower() == "true" and not is_serverless:
        sync_result = run_hourly_sync(include_heavy=True)
    else:
        rss_res = sync_rss_news_sources(timeout=5.0 if is_serverless else 8.0, max_retries=1, reindex=not is_serverless)
        sync_result = {"news_rss": rss_res, "total_inserted": rss_res.get("total_inserted", 0)}

    stats = get_overview_stats(days=days or None, include_demo=False)
    stats["has_demo_data"] = False
    if lang != "en" and stats.get("recent_activity"):
        stats["recent_activity"] = translate_items(stats["recent_activity"], ("title",), lang)
    stats["language"] = lang
    return jsonify({"sync": sync_result, "stats": stats})


@bp.route("/api/cron/sync", methods=["GET", "POST"])
@csrf.exempt
@limiter.limit("6 per hour")
def api_cron_sync():
    """Hourly Vercel Cron / GitHub Actions trigger for real news & intel sync."""
    cron_secret = (os.getenv("CRON_SECRET") or "").strip()
    if cron_secret:
        auth = request.headers.get("Authorization", "")
        if not secrets.compare_digest(auth, f"Bearer {cron_secret}"):
            return jsonify({"error": "Unauthorized cron trigger."}), 401
    else:
        ensure_default_sources()
        if not is_news_stale(interval_minutes=50) and not current_app.config.get("TESTING"):
            return jsonify({"status": "skipped", "reason": "Already synced within the last 50 minutes."})

    res = run_hourly_sync(include_heavy=False)
    return jsonify({"status": "ok", "results": res})
