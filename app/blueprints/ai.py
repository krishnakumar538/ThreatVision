"""Module 10: AI Intelligence Assistant & embedded Explain-with-AI / Report Analysis endpoints."""
from __future__ import annotations

from flask import Blueprint, current_app, jsonify, render_template, request
from flask_login import current_user, login_required
from pydantic import ValidationError

from app.auth.decorators import role_required
from app.extensions import db, limiter
from app.models.rag import RAGDocument
from app.models.workspace import ChatHistory
from app.rag.ingestion import reindex_verified_corpus
from app.security.validators import AIChatSchema, AIExplainSchema
from app.services.ai.document_extract import extract_document_text
from app.services.ai.engine import analyze_threat_report_text, explain_record_by_id, handle_chat

bp = Blueprint("ai", __name__)


def _ai_rate_limit() -> str:
    try:
        return str(current_app.config.get("AI_RATE_LIMIT", "20 per minute"))
    except RuntimeError:
        return "20 per minute"


@bp.route("/ai")
@login_required
def page():
    return render_template("modules/ai.html", active_module="ai")


@bp.route("/api/ai/chat", methods=["POST"])
@login_required
@limiter.limit(_ai_rate_limit)
def api_chat():
    raw = request.get_json(silent=True) or {}
    try:
        payload = AIChatSchema.model_validate(raw)
    except ValidationError as exc:
        return jsonify({"error": exc.errors()[0]["msg"]}), 400

    res = handle_chat(
        user_id=current_user.id,
        message=payload.message,
        conversation_id=payload.conversation_id,
        module_context=payload.module_context,
        language=payload.language,
    )
    status = res.pop("status_code", 200)
    return jsonify(res), status


@bp.route("/api/ai/explain", methods=["POST"])
@login_required
@limiter.limit(_ai_rate_limit)
def api_explain():
    """Accepts record ID ONLY (never arbitrary text from module cards)."""
    raw = request.get_json(silent=True) or {}
    try:
        payload = AIExplainSchema.model_validate(raw)
    except ValidationError as exc:
        return jsonify({"error": exc.errors()[0]["msg"]}), 400

    res = explain_record_by_id(
        user_id=current_user.id,
        module=payload.module,
        record_id=payload.record_id,
        language=payload.language,
    )
    status = res.pop("status_code", 200)
    return jsonify(res), status


@bp.route("/api/ai/analyze-report", methods=["POST"])
@login_required
@limiter.limit(_ai_rate_limit)
def api_analyze_report():
    lang = None
    filename = "pasted_report"
    if request.files and "file" in request.files:
        f = request.files["file"]
        filename = f.filename or "report"
        raw_bytes = f.read()
        max_mb = int(current_app.config.get("MAX_UPLOAD_SIZE_MB", 5))
        if len(raw_bytes) > max_mb * 1024 * 1024:
            return jsonify({"error": f"File exceeds {max_mb} MB limit."}), 400
        try:
            report_text = extract_document_text(filename, raw_bytes)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except Exception:
            return jsonify({"error": "Failed to extract readable text from uploaded document."}), 400
        lang = request.form.get("language")
    else:
        raw = request.get_json(silent=True) or {}
        report_text = str(raw.get("text") or "").strip()
        lang = raw.get("language")
        if len(report_text) < 10:
            return jsonify({"error": "Provide at least 10 characters of report text or upload a supported file."}), 400

    res = analyze_threat_report_text(user_id=current_user.id, report_text=report_text, filename=filename, language=lang)
    status = res.pop("status_code", 200)
    return jsonify(res), status


@bp.route("/api/ai/conversations")
@login_required
def api_conversations():
    rows = (
        ChatHistory.query.filter_by(user_id=current_user.id)
        .filter(ChatHistory.deleted_at.is_(None))
        .order_by(ChatHistory.created_at.desc())
        .all()
    )
    grouped: dict[str, dict] = {}
    for r in rows:
        if r.conversation_id not in grouped:
            grouped[r.conversation_id] = {
                "conversation_id": r.conversation_id,
                "preview": r.content[:80],
                "module_context": r.module_context,
                "language": r.language,
                "updated_at": r.created_at.isoformat() if r.created_at else None,
                "message_count": 0,
            }
        grouped[r.conversation_id]["message_count"] += 1
        if r.role == "user":
            grouped[r.conversation_id]["preview"] = r.content[:80]
    rag_docs = RAGDocument.query.filter_by(is_demo=False).count()
    provider = (current_app.config.get("AI_PROVIDER") or "none").lower()
    has_key = bool((current_app.config.get("AI_API_KEY") or "").strip())
    ai_mode = f"{provider} (external LLM)" if (provider != "none" and has_key) else "local_grounded (RAG + CISA/NIST/MITRE reference)"
    return jsonify({
        "conversations": list(grouped.values())[:30],
        "rag_indexed_documents": rag_docs,
        "ai_mode": ai_mode,
        "can_reindex": current_user.has_role("admin", "analyst"),
    })


@bp.route("/api/ai/conversations/<conversation_id>", methods=["GET", "DELETE"])
@login_required
def api_conversation_detail(conversation_id: str):
    if request.method == "DELETE":
        rows = (
            ChatHistory.query.filter_by(user_id=current_user.id, conversation_id=conversation_id)
            .filter(ChatHistory.deleted_at.is_(None))
            .all()
        )
        for r in rows:
            r.soft_delete()
        db.session.commit()
        return jsonify({"ok": True, "deleted": len(rows)})

    rows = (
        ChatHistory.query.filter_by(user_id=current_user.id, conversation_id=conversation_id)
        .filter(ChatHistory.deleted_at.is_(None))
        .order_by(ChatHistory.created_at.asc())
        .all()
    )
    return jsonify({"conversation_id": conversation_id, "messages": [r.to_dict() for r in rows]})


@bp.route("/api/ai/conversations", methods=["DELETE"])
@login_required
def api_delete_all_conversations():
    rows = ChatHistory.query.filter_by(user_id=current_user.id).filter(ChatHistory.deleted_at.is_(None)).all()
    for r in rows:
        r.soft_delete()
    db.session.commit()
    return jsonify({"ok": True, "deleted": len(rows)})


@bp.route("/api/ai/reindex", methods=["POST"])
@role_required("admin", "analyst")
def api_reindex():
    return jsonify(reindex_verified_corpus())
