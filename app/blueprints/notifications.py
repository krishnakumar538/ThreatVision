"""Module 11: Notifications blueprint (user-scoped read/unread, mark all read, search, delete)."""
from __future__ import annotations

from flask import Blueprint, jsonify, render_template, request
from flask_login import current_user, login_required

from app.extensions import db
from app.models.workspace import Notification

bp = Blueprint("notifications", __name__)


@bp.route("/notifications")
@login_required
def page():
    return render_template("modules/notifications.html", active_module="notifications")


@bp.route("/api/notifications")
@login_required
def api_list():
    q = (request.args.get("q") or "").strip()
    unread_only = request.args.get("unread", "false").lower() == "true"

    query = Notification.query.filter_by(user_id=current_user.id).filter(Notification.deleted_at.is_(None))
    if unread_only:
        query = query.filter(Notification.is_read.is_(False))
    if q:
        like = f"%{q}%"
        query = query.filter((Notification.title.ilike(like)) | (Notification.message.ilike(like)))

    items = query.order_by(Notification.created_at.desc()).limit(100).all()
    unread_count = Notification.query.filter_by(user_id=current_user.id, is_read=False).filter(Notification.deleted_at.is_(None)).count()
    return jsonify({"items": [i.to_dict() for i in items], "unread_count": unread_count})


@bp.route("/api/notifications/<int:notif_id>/read", methods=["POST"])
@login_required
def api_mark_read(notif_id: int):
    rec = Notification.query.filter_by(id=notif_id, user_id=current_user.id).filter(Notification.deleted_at.is_(None)).first()
    if not rec:
        return jsonify({"error": "Notification not found."}), 404
    rec.is_read = True
    db.session.commit()
    return jsonify(rec.to_dict())


@bp.route("/api/notifications/read-all", methods=["POST"])
@login_required
def api_read_all():
    rows = Notification.query.filter_by(user_id=current_user.id, is_read=False).filter(Notification.deleted_at.is_(None)).all()
    for r in rows:
        r.is_read = True
    db.session.commit()
    return jsonify({"ok": True, "updated": len(rows)})


@bp.route("/api/notifications/<int:notif_id>", methods=["DELETE"])
@login_required
def api_delete(notif_id: int):
    rec = Notification.query.filter_by(id=notif_id, user_id=current_user.id).filter(Notification.deleted_at.is_(None)).first()
    if not rec:
        return jsonify({"error": "Notification not found."}), 404
    rec.soft_delete()
    db.session.commit()
    return jsonify({"ok": True})
