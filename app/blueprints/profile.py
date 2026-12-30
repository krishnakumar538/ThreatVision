"""User Profile blueprint (profile edit & safe avatar upload stored outside web root)."""
from __future__ import annotations

import secrets
from pathlib import Path

from flask import Blueprint, current_app, jsonify, render_template, request, send_from_directory
from flask_login import current_user, login_required
from PIL import Image

from app.extensions import db
from app.models.user import UserProfile
from app.models.workspace import SavedReport
from app.security.audit import log_audit
from app.security.sanitizers import sanitize_plain_text

bp = Blueprint("profile", __name__)


def _avatar_dir() -> Path:
    d = Path(current_app.config["UPLOAD_DIR"]) / "avatars"
    d.mkdir(parents=True, exist_ok=True)
    return d


@bp.route("/profile")
@login_required
def page():
    return render_template("modules/profile.html", active_module="profile")


@bp.route("/api/profile", methods=["GET", "PUT", "PATCH"])
@login_required
def api_profile():
    prof = current_user.profile
    if not prof:
        prof = UserProfile(user_id=current_user.id)
        db.session.add(prof)
        db.session.commit()

    if request.method == "PUT" or request.method == "PATCH":
        raw = request.get_json(silent=True) or {}
        if "full_name" in raw:
            prof.full_name = sanitize_plain_text(raw["full_name"])[:160]
        if "organization" in raw:
            prof.organization = sanitize_plain_text(raw["organization"])[:160]
        if "job_title" in raw:
            prof.job_title = sanitize_plain_text(raw["job_title"])[:120]
        if "bio" in raw:
            prof.bio = sanitize_plain_text(raw["bio"])[:1000]
        db.session.commit()
        log_audit("profile_updated", module="profile")

    saved_count = SavedReport.query.filter_by(user_id=current_user.id).filter(SavedReport.deleted_at.is_(None)).count()
    pref = current_user.preferences
    return jsonify(
        {
            "id": current_user.id,
            "email": current_user.email,
            "role": current_user.role,
            "full_name": prof.full_name,
            "organization": prof.organization,
            "job_title": prof.job_title,
            "bio": prof.bio,
            "avatar_url": f"/profile/avatar/{current_user.id}" if prof.avatar_filename else None,
            "google_linked": any(o.provider == "google" for o in current_user.oauth_accounts),
            "is_email_verified": current_user.is_email_verified,
            "created_at": current_user.created_at.isoformat() if current_user.created_at else None,
            "last_login_at": current_user.last_login_at.isoformat() if current_user.last_login_at else None,
            "preferred_language": pref.language if pref else "en",
            "saved_report_count": saved_count,
        }
    )


@bp.route("/profile/avatar", methods=["POST"])
@login_required
def upload_avatar():
    if "avatar" not in request.files:
        return jsonify({"error": "No image file provided."}), 400
    f = request.files["avatar"]
    ext = Path(f.filename or "").suffix.lower().lstrip(".")
    allowed = current_app.config.get("ALLOWED_AVATAR_EXTENSIONS", {"png", "jpg", "jpeg", "webp"})
    if ext not in allowed:
        return jsonify({"error": "Only PNG, JPG, JPEG, or WebP images are allowed."}), 400

    # Validate actual image integrity using Pillow and re-encode cleanly to strip metadata
    try:
        img = Image.open(f.stream)
        img.verify()
        f.stream.seek(0)
        img = Image.open(f.stream).convert("RGB")
        img.thumbnail((512, 512))
    except Exception:
        return jsonify({"error": "Uploaded file is not a valid image."}), 400

    fname = f"u{current_user.id}_{secrets.token_hex(8)}.png"
    target = _avatar_dir() / fname
    img.save(target, format="PNG", optimize=True)

    prof = current_user.profile or UserProfile(user_id=current_user.id)
    if prof.avatar_filename:
        old = _avatar_dir() / prof.avatar_filename
        if old.is_file():
            old.unlink(missing_ok=True)
    prof.avatar_filename = fname
    prof.avatar_mime = "image/png"
    db.session.add(prof)
    db.session.commit()
    log_audit("avatar_updated", module="profile")
    return jsonify({"ok": True, "avatar_url": f"/profile/avatar/{current_user.id}?v={fname[:12]}"})


@bp.route("/profile/avatar/<int:user_id>")
@login_required
def get_avatar(user_id: int):
    # Only the owner or an admin can retrieve a user's avatar
    if current_user.id != user_id and not current_user.has_role("admin"):
        return jsonify({"error": "Forbidden."}), 403
    prof = UserProfile.query.filter_by(user_id=user_id).first()
    if not prof or not prof.avatar_filename:
        return jsonify({"error": "Not found."}), 404
    return send_from_directory(_avatar_dir(), prof.avatar_filename, mimetype=prof.avatar_mime or "image/png")
