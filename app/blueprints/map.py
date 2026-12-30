"""Module 02: Global Threat Map blueprint (Three.js 3D globe backed by verified country records)."""
from __future__ import annotations

from flask import Blueprint, jsonify, render_template, request
from flask_login import login_required

from app.security.validators import safe_int
from app.services.stats import get_map_markers

bp = Blueprint("map", __name__)


@bp.route("/map")
@login_required
def page():
    return render_template("modules/map.html", active_module="map")


@bp.route("/api/map/markers")
@login_required
def api_markers():
    category = request.args.get("category", "all").strip().lower()
    severity = request.args.get("severity", "all").strip().lower()
    days = safe_int(request.args.get("days", 365), default=365, min_val=0, max_val=3650)
    include_demo = request.args.get("include_demo", "true").lower() != "false"
    data = get_map_markers(
        category=category,
        severity=severity,
        days=days or None,
        include_demo=include_demo,
    )
    return jsonify(data)
