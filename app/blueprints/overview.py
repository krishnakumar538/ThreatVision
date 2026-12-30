"""Module 01: Overview blueprint, real-data auto-sync, and hourly Vercel Cron endpoint."""
from __future__ import annotations

import os
import secrets

from flask import Blueprint, current_app, jsonify, render_template, request
from flask_login import login_required

from app.extensions import csrf, limiter
from app.security.validators import safe_int
from app.services.intel.bootstrap import (
    auto_sync_if_stale,
    ensure_default_sources,
    is_news_stale,
    run_hourly_sync,
)
from app.services.stats import get_overview_stats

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
    # Always serve verified real intelligence only
    auto_sync_if_stale(interval_minutes=60)
    data = get_overview_stats(days=days or None, include_demo=False)
    data["has_demo_data"] = False
    return jsonify(data)


@bp.route("/api/overview/refresh", methods=["POST"])
@login_required
@limiter.limit("4 per minute")
def api_refresh():
    include_heavy = request.args.get("full", "true").lower() != "false"
    sync_result = run_hourly_sync(include_heavy=include_heavy)
    stats = get_overview_stats(days=30, include_demo=False)
    stats["has_demo_data"] = False
    return jsonify({"sync": sync_result, "stats": stats})


@bp.route("/api/cron/sync", methods=["GET", "POST"])
@csrf.exempt
@limiter.limit("6 per hour")
def api_cron_sync():
    """Hourly Vercel Cron / external scheduler endpoint for real news & intel sync."""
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
