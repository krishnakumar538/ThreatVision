"""Module 12: Saved Reports & Collections blueprint (strictly user-scoped ownership checks)."""
from __future__ import annotations

import io

from flask import Blueprint, jsonify, render_template, request, send_file
from flask_login import current_user, login_required
from pydantic import ValidationError

from app.extensions import db, limiter
from app.i18n.loader import is_rtl, resolve_request_language
from app.models.intel import (
    BreachReport,
    CVERecord,
    CyberNews,
    MalwareReport,
    SecurityAdvisory,
    ThreatActor,
)
from app.models.workspace import ExportHistory, ReportCollection, SavedReport
from app.security.audit import log_audit
from app.security.sanitizers import sanitize_plain_text
from app.security.validators import SaveReportSchema
from app.services.exports import build_csv_bytes
from app.services.i18n_translate import get_report_labels, translate_items
from app.services.pdf import build_saved_reports_pdf

bp = Blueprint("reports", __name__)


def _lookup_source_item(item_type: str, item_id: int) -> dict | None:
    if item_type == "news":
        r = CyberNews.query.filter_by(id=item_id).filter(CyberNews.deleted_at.is_(None)).first()
        return {"title": r.title, "summary": r.summary[:800], "severity": r.severity, "source_name": r.source_name, "source_url": r.url, "is_demo": r.is_demo} if r else None
    if item_type == "cve":
        r = db.session.get(CVERecord, item_id)
        return {"title": f"{r.cve_id}: {r.title or r.cve_id}", "summary": r.description[:800], "severity": r.severity, "source_name": r.source_name, "source_url": r.source_url, "is_demo": r.is_demo} if r else None
    if item_type == "malware":
        r = MalwareReport.query.filter_by(id=item_id).filter(MalwareReport.deleted_at.is_(None)).first()
        return {"title": r.name, "summary": r.description[:800], "severity": r.severity, "source_name": r.source_name, "source_url": r.source_url, "is_demo": r.is_demo} if r else None
    if item_type == "breach":
        r = BreachReport.query.filter_by(id=item_id).filter(BreachReport.deleted_at.is_(None)).first()
        return {"title": f"{r.organization}: {r.title}", "summary": r.description[:800], "severity": r.severity, "source_name": r.source_name, "source_url": r.official_report_url, "is_demo": r.is_demo} if r else None
    if item_type == "advisory":
        r = SecurityAdvisory.query.filter_by(id=item_id).filter(SecurityAdvisory.deleted_at.is_(None)).first()
        return {"title": r.title, "summary": r.summary[:800], "severity": r.severity, "source_name": r.source_name, "source_url": r.source_url, "is_demo": r.is_demo} if r else None
    if item_type == "actor":
        r = ThreatActor.query.filter_by(id=item_id).filter(ThreatActor.deleted_at.is_(None)).first()
        url = r.official_sources[0].get("url") if (r and r.official_sources) else None
        return {"title": r.name, "summary": r.description[:800], "severity": "high", "source_name": "MITRE ATT&CK / Public", "source_url": url, "is_demo": r.is_demo} if r else None
    return None


@bp.route("/reports")
@login_required
def page():
    return render_template("modules/reports.html", active_module="reports")


@bp.route("/api/reports", methods=["GET", "POST"])
@login_required
def api_reports():
    if request.method == "POST":
        raw = request.get_json(silent=True) or {}
        try:
            payload = SaveReportSchema.model_validate(raw)
        except ValidationError as exc:
            return jsonify({"error": exc.errors()[0]["msg"]}), 400

        if payload.collection_id:
            coll = ReportCollection.query.filter_by(id=payload.collection_id, user_id=current_user.id).first()
            if not coll:
                return jsonify({"error": "Collection not found."}), 404

        existing = SavedReport.query.filter_by(
            user_id=current_user.id, item_type=payload.item_type, item_id=payload.item_id
        ).first()
        if existing:
            if existing.is_deleted:
                existing.deleted_at = None
                existing.notes = sanitize_plain_text(payload.notes)
                existing.collection_id = payload.collection_id
                db.session.commit()
                return jsonify(existing.to_dict()), 200
            return jsonify({"error": "Item is already saved.", "item": existing.to_dict()}), 409

        meta = _lookup_source_item(payload.item_type, payload.item_id)
        if not meta:
            return jsonify({"error": "Referenced intelligence record not found."}), 404

        rec = SavedReport(
            user_id=current_user.id,
            collection_id=payload.collection_id,
            item_type=payload.item_type,
            item_id=payload.item_id,
            title=meta["title"][:295],
            summary=meta["summary"],
            severity=meta["severity"],
            source_name=meta["source_name"][:135],
            source_url=meta["source_url"],
            notes=sanitize_plain_text(payload.notes),
            is_demo=bool(meta["is_demo"]),
        )
        db.session.add(rec)
        db.session.commit()
        log_audit("saved_report_created", module="reports", target_type=payload.item_type, target_id=payload.item_id)
        return jsonify(rec.to_dict()), 201

    q = (request.args.get("q") or "").strip()
    collection_id = request.args.get("collection_id", "").strip()
    item_type = (request.args.get("item_type") or "").strip().lower()

    query = SavedReport.query.filter_by(user_id=current_user.id).filter(SavedReport.deleted_at.is_(None))
    if q:
        like = f"%{q}%"
        query = query.filter((SavedReport.title.ilike(like)) | (SavedReport.notes.ilike(like)) | (SavedReport.source_name.ilike(like)))
    if collection_id.isdigit():
        query = query.filter(SavedReport.collection_id == int(collection_id))
    if item_type and item_type != "all":
        query = query.filter(SavedReport.item_type == item_type)

    items = query.order_by(SavedReport.created_at.desc()).all()
    lang = resolve_request_language()
    serialized = [i.to_dict() for i in items]
    if lang != "en" and serialized:
        serialized = translate_items(serialized, ("title", "summary", "notes"), lang)
    return jsonify({"items": serialized, "language": lang})


@bp.route("/reports/print")
@login_required
def print_view():
    """Native browser-rendered printable report view (renders all 17 scripts including Tamil/Hindi/Arabic/CJK cleanly)."""
    lang = resolve_request_language()
    items = (
        SavedReport.query.filter_by(user_id=current_user.id)
        .filter(SavedReport.deleted_at.is_(None))
        .order_by(SavedReport.created_at.desc())
        .all()
    )
    localized = translate_items([i.to_dict() for i in items], ("title", "summary", "notes"), lang) if lang != "en" else [i.to_dict() for i in items]
    return render_template(
        "modules/reports_print.html",
        reports=localized,
        labels=get_report_labels(lang),
        lang=lang,
        rtl=is_rtl(lang),
        user_name=(current_user.profile.full_name if current_user.profile else "") or current_user.email,
    )


@bp.route("/api/reports/<int:report_id>", methods=["PATCH", "DELETE"])
@login_required
def api_report_detail(report_id: int):
    rec = SavedReport.query.filter_by(id=report_id, user_id=current_user.id).filter(SavedReport.deleted_at.is_(None)).first()
    if not rec:
        return jsonify({"error": "Saved report not found."}), 404
    if request.method == "DELETE":
        rec.soft_delete()
        db.session.commit()
        log_audit("saved_report_deleted", module="reports", target_type="saved_report", target_id=rec.id)
        return jsonify({"ok": True})

    raw = request.get_json(silent=True) or {}
    if "notes" in raw:
        rec.notes = sanitize_plain_text(str(raw["notes"]))[:2000]
    if "collection_id" in raw:
        cid = raw["collection_id"]
        if cid in (None, ""):
            rec.collection_id = None
        else:
            coll = ReportCollection.query.filter_by(id=int(cid), user_id=current_user.id).first()
            if not coll:
                return jsonify({"error": "Collection not found."}), 404
            rec.collection_id = coll.id
    db.session.commit()
    return jsonify(rec.to_dict())


@bp.route("/api/reports/collections", methods=["GET", "POST"])
@login_required
def api_collections():
    if request.method == "POST":
        raw = request.get_json(silent=True) or {}
        name = sanitize_plain_text(raw.get("name"))[:120]
        desc = sanitize_plain_text(raw.get("description"))[:300]
        if len(name) < 2:
            return jsonify({"error": "Collection name must be at least 2 characters."}), 400
        if ReportCollection.query.filter_by(user_id=current_user.id, name=name).first():
            return jsonify({"error": "Collection with that name already exists."}), 409
        coll = ReportCollection(user_id=current_user.id, name=name, description=desc)
        db.session.add(coll)
        db.session.commit()
        return jsonify(coll.to_dict()), 201

    colls = ReportCollection.query.filter_by(user_id=current_user.id).order_by(ReportCollection.name.asc()).all()
    return jsonify({"items": [c.to_dict() for c in colls]})


@bp.route("/api/reports/exports")
@login_required
def api_export_history():
    rows = ExportHistory.query.filter_by(user_id=current_user.id).order_by(ExportHistory.created_at.desc()).limit(30).all()
    return jsonify({"items": [r.to_dict() for r in rows]})


@bp.route("/api/reports/export/pdf")
@login_required
@limiter.limit("10 per minute")
def api_export_pdf():
    items = (
        SavedReport.query.filter_by(user_id=current_user.id)
        .filter(SavedReport.deleted_at.is_(None))
        .order_by(SavedReport.created_at.desc())
        .all()
    )
    user_name = (current_user.profile.full_name if current_user.profile else "") or current_user.email
    lang = resolve_request_language()
    pdf_bytes = build_saved_reports_pdf(user_name, [i.to_dict() for i in items], language=lang)
    db.session.add(ExportHistory(user_id=current_user.id, export_type="pdf", module="reports", label=f"Saved Reports Bundle ({lang.upper()})", item_count=len(items)))
    db.session.commit()
    return send_file(io.BytesIO(pdf_bytes), mimetype="application/pdf", as_attachment=True, download_name=f"threatvision-saved-reports-{lang}.pdf")


@bp.route("/api/reports/export/csv")
@login_required
@limiter.limit("10 per minute")
def api_export_csv():
    items = (
        SavedReport.query.filter_by(user_id=current_user.id)
        .filter(SavedReport.deleted_at.is_(None))
        .order_by(SavedReport.created_at.desc())
        .all()
    )
    lang = resolve_request_language()
    localized = translate_items([i.to_dict() for i in items], ("title", "summary", "notes"), lang) if lang != "en" else [i.to_dict() for i in items]
    rows = [
        [i["item_type"], i["title"], i["severity"], i["source_name"], i.get("source_url") or "", i.get("notes") or "", "Verified"]
        for i in localized
    ]
    csv_bytes = build_csv_bytes(["type", "title", "severity", "source", "url", "notes", "verification"], rows)
    db.session.add(ExportHistory(user_id=current_user.id, export_type="csv", module="reports", label=f"Saved Reports CSV ({lang.upper()})", item_count=len(items)))
    db.session.commit()
    return send_file(io.BytesIO(csv_bytes), mimetype="text/csv", as_attachment=True, download_name=f"threatvision-saved-reports-{lang}.csv")
