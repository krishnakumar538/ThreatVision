"""Module 08: Phishing Intelligence blueprint (string-only analysis & reputation APIs, NEVER visits URLs)."""
from __future__ import annotations

from flask import Blueprint, jsonify, render_template, request
from flask_login import current_user, login_required
from pydantic import ValidationError

from app.extensions import db, limiter
from app.models.phishing import PhishingCheck
from app.security.audit import log_audit
from app.security.sanitizers import content_hash, defang_indicator
from app.security.url_safety import analyze_email_text_indicators, analyze_url_indicators
from app.security.validators import PhishingCheckSchema
from app.services.intel.reputation import check_url_reputation

bp = Blueprint("phishing", __name__)


@bp.route("/phishing")
@login_required
def page():
    return render_template("modules/phishing.html", active_module="phishing")


@bp.route("/api/phishing/check", methods=["POST"])
@login_required
@limiter.limit("20 per minute")
def api_check():
    raw = request.get_json(silent=True) or {}
    try:
        payload = PhishingCheckSchema.model_validate(raw)
    except ValidationError as exc:
        return jsonify({"error": exc.errors()[0]["msg"]}), 400

    text = payload.content.strip()
    if payload.input_type == "url":
        analysis = analyze_url_indicators(text)
        rep = check_url_reputation(text)
        display = defang_indicator(text)[:490]
    else:
        analysis = analyze_email_text_indicators(text)
        rep = [{"source": "Reputation APIs", "status": "no_result", "verdict": "no result from source (email text check only)", "checked_at": None}]
        display = defang_indicator(text[:160].replace("\n", " "))

    guidance = (
        "Do NOT open, click, or preview suspicious links. Verify requests using an official contact channel "
        "unrelated to the message. Report suspected phishing to your security team or CERT."
    )
    if analysis["risk_level"] in {"critical", "high"}:
        guidance = "High-risk phishing indicators detected. " + guidance

    rec = PhishingCheck(
        user_id=current_user.id,
        input_type=payload.input_type,
        target_display=display,
        target_hash=content_hash(text),
        heuristic_score=analysis["score"],
        risk_level=analysis["risk_level"],
        indicators=analysis["indicators"],
        reputation_results=rep,
        safety_guidance=guidance,
    )
    db.session.add(rec)
    db.session.commit()
    log_audit("phishing_check", module="phishing", target_type="phishing_check", target_id=rec.id, details={"input_type": payload.input_type, "risk": rec.risk_level})
    return jsonify(rec.to_dict()), 201


@bp.route("/api/phishing/history")
@login_required
def api_history():
    rows = (
        PhishingCheck.query.filter_by(user_id=current_user.id)
        .order_by(PhishingCheck.created_at.desc())
        .limit(40)
        .all()
    )
    return jsonify({"items": [r.to_dict() for r in rows]})


@bp.route("/api/phishing/history/<int:check_id>", methods=["DELETE"])
@login_required
def api_delete_history(check_id: int):
    rec = PhishingCheck.query.filter_by(id=check_id, user_id=current_user.id).first()
    if not rec:
        return jsonify({"error": "Record not found."}), 404
    db.session.delete(rec)
    db.session.commit()
    return jsonify({"ok": True})
