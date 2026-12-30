"""Module 07: Threat Actors blueprint (defensive public profiles only)."""
from __future__ import annotations

from flask import Blueprint, jsonify, render_template, request
from flask_login import login_required

from app.models.intel import ThreatActor
from app.security.validators import validate_pagination

bp = Blueprint("actors", __name__)


@bp.route("/actors")
@login_required
def page():
    return render_template("modules/actors.html", active_module="actors")


@bp.route("/api/actors")
@login_required
def api_list():
    page_num, per_page = validate_pagination(request.args)
    q = (request.args.get("q") or "").strip()
    sector = (request.args.get("sector") or "").strip().lower()

    query = ThreatActor.query.filter(ThreatActor.deleted_at.is_(None))
    if q:
        like = f"%{q}%"
        query = query.filter((ThreatActor.name.ilike(like)) | (ThreatActor.mitre_id.ilike(like)) | (ThreatActor.description.ilike(like)))

    rows = query.order_by(ThreatActor.name.asc()).all()
    if sector and sector != "all":
        rows = [r for r in rows if any(sector in s.lower() for s in (r.target_sectors or []))]

    total = len(rows)
    start = (page_num - 1) * per_page
    items = rows[start : start + per_page]
    return jsonify(
        {
            "items": [i.to_dict() for i in items],
            "total": total,
            "page": page_num,
            "pages": max(1, (total + per_page - 1) // per_page),
            "per_page": per_page,
        }
    )


@bp.route("/api/actors/<int:item_id>")
@login_required
def api_detail(item_id: int):
    rec = ThreatActor.query.filter_by(id=item_id).filter(ThreatActor.deleted_at.is_(None)).first()
    if not rec:
        return jsonify({"error": "Threat actor profile not found."}), 404
    return jsonify(rec.to_dict())
