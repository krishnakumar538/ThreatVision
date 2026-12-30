"""Module 13: Settings, preferences, sessions, admin sources/audit, account deletion, and i18n API."""
from __future__ import annotations

from flask import Blueprint, jsonify, render_template, request, session
from flask_login import current_user, login_required, logout_user

from app.auth.decorators import role_required
from app.auth.passwords import hash_password, verify_password
from app.auth.sessions import list_user_sessions, revoke_other_sessions, revoke_session_by_id
from app.extensions import db
from app.i18n.loader import get_translations, is_rtl, is_valid_language, normalize_language
from app.models.audit import AuditLog
from app.models.source import Source
from app.models.user import UserPreference
from app.security.audit import log_audit
from app.security.sanitizers import sanitize_plain_text
from app.security.url_safety import is_safe_http_url
from app.security.validators import VALID_SEVERITIES, VALID_THEMES, validate_password_strength

bp = Blueprint("settings", __name__)


@bp.route("/settings")
@login_required
def page():
    return render_template("modules/settings.html", active_module="settings")


@bp.route("/api/i18n/<lang>")
def api_i18n(lang: str):
    code = normalize_language(lang)
    return jsonify({"lang": code, "rtl": is_rtl(code), "strings": get_translations(code)})


@bp.route("/api/settings/preferences", methods=["GET", "PUT", "PATCH"])
@login_required
def api_preferences():
    pref = current_user.preferences
    if not pref:
        pref = UserPreference(user_id=current_user.id)
        db.session.add(pref)
        db.session.commit()

    if request.method == "GET":
        return jsonify(
            {
                **pref.to_dict(),
                "google_linked": any(o.provider == "google" for o in current_user.oauth_accounts),
                "is_email_verified": current_user.is_email_verified,
                "role": current_user.role,
            }
        )

    raw = request.get_json(silent=True) or {}
    if "language" in raw and is_valid_language(str(raw["language"])):
        pref.language = normalize_language(str(raw["language"]))
        session["language"] = pref.language
    if "theme" in raw and str(raw["theme"]).lower() in VALID_THEMES:
        pref.theme = str(raw["theme"]).lower()
    if "min_severity" in raw and str(raw["min_severity"]).lower() in VALID_SEVERITIES:
        pref.min_severity = str(raw["min_severity"]).lower()
    for bool_key in (
        "email_notifications",
        "notify_cves",
        "notify_critical_advisories",
        "notify_malware",
        "notify_breaches",
        "notify_news_digest",
        "share_telemetry",
    ):
        if bool_key in raw:
            setattr(pref, bool_key, bool(raw[bool_key]))

    db.session.commit()
    log_audit("preferences_updated", module="settings", details={"language": pref.language, "theme": pref.theme})
    return jsonify({**pref.to_dict(), "rtl": is_rtl(pref.language)})


@bp.route("/api/settings/password", methods=["POST"])
@login_required
def api_change_password():
    raw = request.get_json(silent=True) or {}
    cur_pwd = str(raw.get("current_password") or "")
    new_pwd = str(raw.get("new_password") or "")

    if current_user.password_hash:
        if not verify_password(current_user.password_hash, cur_pwd):
            log_audit("password_change_failed", module="settings", status="denied")
            return jsonify({"error": "Current password is incorrect."}), 400
    ok_pwd, pwd_err = validate_password_strength(new_pwd)
    if not ok_pwd:
        return jsonify({"error": pwd_err}), 400

    current_user.password_hash = hash_password(new_pwd)
    db.session.commit()
    revoke_other_sessions(current_user.id)
    log_audit("password_changed", module="settings")
    return jsonify({"ok": True, "message": "Password updated and other sessions revoked."})


@bp.route("/api/settings/sessions")
@login_required
def api_sessions():
    return jsonify({"sessions": list_user_sessions(current_user.id)})


@bp.route("/api/settings/sessions/<int:session_id>", methods=["DELETE"])
@login_required
def api_revoke_session(session_id: int):
    if not revoke_session_by_id(current_user.id, session_id):
        return jsonify({"error": "Session not found."}), 404
    log_audit("session_revoked", module="settings", target_type="session", target_id=session_id)
    return jsonify({"ok": True})


@bp.route("/api/settings/sessions/revoke-others", methods=["POST"])
@login_required
def api_revoke_others():
    count = revoke_other_sessions(current_user.id)
    log_audit("sessions_revoked_others", module="settings", details={"count": count})
    return jsonify({"ok": True, "revoked": count})


@bp.route("/api/settings/delete-account", methods=["POST"])
@login_required
def api_delete_account():
    raw = request.get_json(silent=True) or {}
    if str(raw.get("confirmation") or "").strip().upper() != "DELETE":
        return jsonify({"error": "Type DELETE to confirm permanent account removal."}), 400

    uid = current_user.id
    log_audit("account_deleted", module="settings", user_id=uid, status="ok")
    user_obj = current_user._get_current_object()
    logout_user()
    session.clear()
    db.session.delete(user_obj)  # Cascades to remove profile, prefs, OAuth, sessions, reports, chats, notifications
    db.session.commit()
    return jsonify({"ok": True, "redirect": "/auth/login"})


@bp.route("/api/admin/sources", methods=["GET", "POST"])
@role_required("admin")
def api_admin_sources():
    if request.method == "POST":
        raw = request.get_json(silent=True) or {}
        name = sanitize_plain_text(raw.get("name"))[:150]
        slug = sanitize_plain_text(raw.get("slug")).lower().replace(" ", "-")[:70]
        url = str(raw.get("url") or "").strip()
        category = str(raw.get("category") or "news").lower()
        feed_type = str(raw.get("feed_type") or "rss").lower()
        trust_tier = max(1, min(3, int(raw.get("trust_tier", 2))))
        if not name or not slug or not is_safe_http_url(url):
            return jsonify({"error": "Valid name, slug, and http/https URL are required."}), 400
        if Source.query.filter((Source.slug == slug) | (Source.url == url)).first():
            return jsonify({"error": "Source with that slug or URL already exists."}), 409
        src = Source(slug=slug, name=name, url=url, category=category, feed_type=feed_type, trust_tier=trust_tier, is_enabled=True)
        db.session.add(src)
        db.session.commit()
        log_audit("source_added", module="admin", target_type="source", target_id=src.id, details={"slug": slug, "tier": trust_tier})
        return jsonify(src.to_dict()), 201

    sources = Source.query.order_by(Source.trust_tier.asc(), Source.name.asc()).all()
    return jsonify({"items": [s.to_dict() for s in sources]})


@bp.route("/api/admin/audit-logs")
@role_required("admin")
def api_admin_audit_logs():
    rows = AuditLog.query.order_by(AuditLog.created_at.desc()).limit(100).all()
    return jsonify({"items": [r.to_dict() for r in rows]})
