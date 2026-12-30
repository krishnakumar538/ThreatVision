"""Module 01: Overview blueprint and REST endpoints."""
from __future__ import annotations

from flask import Blueprint, jsonify, render_template, request
from flask_login import login_required

from app.extensions import limiter
from app.security.validators import safe_int
from app.services.intel.feeds import sync_rss_news_sources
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
    include_demo = request.args.get("include_demo", "true").lower() != "false"
    data = get_overview_stats(days=days or None, include_demo=include_demo)
    return jsonify(data)


@bp.route("/api/overview/refresh", methods=["POST"])
@login_required
@limiter.limit("4 per minute")
def api_refresh():
    sync_result = sync_rss_news_sources()
    stats = get_overview_stats(days=30, include_demo=True)
    return jsonify({"sync": sync_result, "stats": stats})
