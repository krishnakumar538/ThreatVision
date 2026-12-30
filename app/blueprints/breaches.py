"""Module 05: Public Data Breach Reports blueprint (never collects or stores stolen personal data)."""
from __future__ import annotations

from flask import Blueprint, jsonify, render_template, request
from flask_login import login_required

from app.models.intel import BreachReport
from app.security.validators import validate_pagination

bp = Blueprint("breaches", __name__)


@bp.route("/breaches")
@login_required
def page():
    return render_template("modules/breaches.html", active_module="breaches")


@bp.route("/api/breaches")
@login_required
def api_list():
    page_num, per_page = validate_pagination(request.args)
    q = (request.args.get("q") or "").strip()
    sector = (request.args.get("sector") or "").strip()
    severity = (request.args.get("severity") or "").strip().lower()

    query = BreachReport.query.filter(BreachReport.deleted_at.is_(None))
    if q:
        like = f"%{q}%"
        query = query.filter((BreachReport.organization.ilike(like)) | (BreachReport.title.ilike(like)) | (BreachReport.description.ilike(like)))
    if sector and sector.lower() != "all":
        query = query.filter(BreachReport.sector.ilike(sector))
    if severity and severity != "all":
        query = query.filter(BreachReport.severity == severity)

    pag = query.order_by(BreachReport.published_at.desc().nullslast(), BreachReport.id.desc()).paginate(
        page=page_num, per_page=per_page, error_out=False
    )
    return jsonify(
        {
            "items": [i.to_dict() for i in pag.items],
            "total": pag.total,
            "page": pag.page,
            "pages": pag.pages,
            "per_page": per_page,
        }
    )


@bp.route("/api/breaches/<int:item_id>")
@login_required
def api_detail(item_id: int):
    rec = BreachReport.query.filter_by(id=item_id).filter(BreachReport.deleted_at.is_(None)).first()
    if not rec:
        return jsonify({"error": "Breach report not found."}), 404
    return jsonify(rec.to_dict())
