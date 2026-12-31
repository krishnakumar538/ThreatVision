"""Module 09: Analytics blueprint with Chart.js data, CSV export, and PDF intelligence summary."""
from __future__ import annotations

import io

from flask import Blueprint, jsonify, render_template, request, send_file
from flask_login import current_user, login_required

from app.extensions import db, limiter
from app.i18n.loader import resolve_request_language
from app.models.workspace import ExportHistory
from app.security.validators import safe_int
from app.services.exports import build_csv_bytes
from app.services.pdf import build_analytics_pdf
from app.services.stats import get_analytics_data

bp = Blueprint("analytics", __name__)


@bp.route("/analytics")
@login_required
def page():
    return render_template("modules/analytics.html", active_module="analytics")


@bp.route("/api/analytics")
@login_required
def api_analytics():
    days = safe_int(request.args.get("days", 30), default=30, min_val=0, max_val=3650)
    include_demo = request.args.get("include_demo", "false").lower() == "true"
    return jsonify(get_analytics_data(days=days or None, include_demo=include_demo))


@bp.route("/api/analytics/export/csv")
@login_required
@limiter.limit("10 per minute")
def api_export_csv():
    days = safe_int(request.args.get("days", 30), default=30, min_val=0, max_val=3650)
    include_demo = request.args.get("include_demo", "false").lower() == "true"
    data = get_analytics_data(days=days or None, include_demo=include_demo)

    rows = [[k, v] for k, v in data["counts"].items()]
    rows.append(["---", "---"])
    for sev, cnt in data["severity_distribution"].items():
        rows.append([f"severity_{sev}", cnt])
    for country, cnt in data["country_distribution"].items():
        rows.append([f"country_{country}", cnt])

    csv_bytes = build_csv_bytes(["metric", "value"], rows)
    db.session.add(ExportHistory(user_id=current_user.id, export_type="csv", module="analytics", label=f"Analytics ({days or 'all'}d)", item_count=len(rows)))
    db.session.commit()
    return send_file(
        io.BytesIO(csv_bytes),
        mimetype="text/csv",
        as_attachment=True,
        download_name="threatvision-analytics.csv",
    )


@bp.route("/api/analytics/export/pdf")
@login_required
@limiter.limit("10 per minute")
def api_export_pdf():
    days = safe_int(request.args.get("days", 30), default=30, min_val=0, max_val=3650)
    include_demo = request.args.get("include_demo", "false").lower() == "true"
    lang = resolve_request_language()
    data = get_analytics_data(days=days or None, include_demo=include_demo)
    pdf_bytes = build_analytics_pdf(data, language=lang)
    db.session.add(ExportHistory(user_id=current_user.id, export_type="pdf", module="analytics", label=f"Analytics Summary ({days or 'all'}d)", item_count=len(data["counts"])))
    db.session.commit()
    return send_file(
        io.BytesIO(pdf_bytes),
        mimetype="application/pdf",
        as_attachment=True,
        download_name="threatvision-analytics-summary.pdf",
    )
