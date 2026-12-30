"""Module 06: CVE and Security Advisories blueprint (NIST NVD, CVE.org, CISA KEV, CERT-In)."""
from __future__ import annotations

from flask import Blueprint, jsonify, render_template, request
from flask_login import login_required

from app.extensions import db, limiter
from app.models.intel import CVERecord, SecurityAdvisory
from app.security.validators import is_valid_cve_id, validate_pagination
from app.services.intel.bootstrap import ensure_default_sources
from app.services.intel.feeds import fetch_live_cve, sync_cisa_kev, sync_nvd_recent

bp = Blueprint("cves", __name__)


@bp.route("/cves")
@login_required
def page():
    return render_template("modules/cves.html", active_module="cves")


@bp.route("/api/cves")
@login_required
def api_cves():
    page_num, per_page = validate_pagination(request.args)
    q = (request.args.get("q") or "").strip()
    severity = (request.args.get("severity") or "").strip().lower()
    kev_only = request.args.get("kev", "false").lower() == "true"

    query = CVERecord.query
    if q:
        like = f"%{q}%"
        query = query.filter((CVERecord.cve_id.ilike(like)) | (CVERecord.title.ilike(like)) | (CVERecord.description.ilike(like)))
    if severity and severity != "all":
        query = query.filter(CVERecord.severity == severity)
    if kev_only:
        query = query.filter(CVERecord.is_kev.is_(True))

    pag = query.order_by(CVERecord.published_at.desc().nullslast(), CVERecord.cvss_score.desc().nullslast()).paginate(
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


@bp.route("/api/cves/<int:item_id>")
@login_required
def api_cve_detail(item_id: int):
    rec = db.session.get(CVERecord, item_id)
    if not rec:
        return jsonify({"error": "CVE record not found."}), 404
    return jsonify(rec.to_dict())


@bp.route("/api/cves/live/<cve_id>")
@login_required
@limiter.limit("15 per minute")
def api_live_cve(cve_id: str):
    if not is_valid_cve_id(cve_id):
        return jsonify({"error": "Invalid CVE identifier format (expected CVE-YYYY-NNNN)."}), 400
    data = fetch_live_cve(cve_id)
    return jsonify(data)


@bp.route("/api/advisories")
@login_required
def api_advisories():
    page_num, per_page = validate_pagination(request.args)
    q = (request.args.get("q") or "").strip()
    source = (request.args.get("source") or "").strip()
    severity = (request.args.get("severity") or "").strip().lower()

    query = SecurityAdvisory.query.filter(SecurityAdvisory.deleted_at.is_(None))
    if q:
        like = f"%{q}%"
        query = query.filter((SecurityAdvisory.title.ilike(like)) | (SecurityAdvisory.summary.ilike(like)) | (SecurityAdvisory.advisory_id.ilike(like)))
    if source and source.lower() != "all":
        query = query.filter(SecurityAdvisory.source_name.ilike(f"%{source}%"))
    if severity and severity != "all":
        query = query.filter(SecurityAdvisory.severity == severity)

    pag = query.order_by(SecurityAdvisory.published_at.desc().nullslast(), SecurityAdvisory.id.desc()).paginate(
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


@bp.route("/api/cves/refresh", methods=["POST"])
@login_required
@limiter.limit("4 per minute")
def api_refresh():
    ensure_default_sources()
    nvd = sync_nvd_recent()
    kev = sync_cisa_kev(limit=60)
    return jsonify({"nvd": nvd, "kev": kev})
