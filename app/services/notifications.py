"""Notifications creation, duplicate suppression, Socket.IO emission, and email fan-out."""
from __future__ import annotations

from app.extensions import db, socketio
from app.models.user import User, UserPreference
from app.models.workspace import Notification
from app.security.sanitizers import content_hash
from app.services.email import send_advisory_alert_email

_SEV_RANK = {"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}


def _passes_pref(pref: UserPreference | None, category: str, severity: str) -> bool:
    if not pref:
        return True
    if _SEV_RANK.get(severity.lower(), 1) < _SEV_RANK.get((pref.min_severity or "info").lower(), 1):
        return False
    cat = category.lower()
    if cat == "cve":
        return bool(pref.notify_cves)
    if cat == "advisory" and severity.lower() == "critical":
        return bool(pref.notify_critical_advisories)
    if cat == "malware":
        return bool(pref.notify_malware)
    if cat == "breach":
        return bool(pref.notify_breaches)
    return True


def create_notification_for_user(
    user_id: int,
    *,
    source_key: str,
    category: str,
    severity: str,
    title: str,
    message: str,
    ai_summary: str | None = None,
    recommended_actions: str | None = None,
    reference_type: str | None = None,
    reference_id: int | None = None,
    reference_url: str | None = None,
    is_demo: bool = False,
) -> Notification | None:
    """Create a notification with duplicate suppression via fingerprint(source_key + content_hash)."""
    fp = content_hash(f"{source_key}|{title}|{message[:200]}")
    if Notification.query.filter_by(user_id=user_id, fingerprint=fp).first():
        return None

    notif = Notification(
        user_id=user_id,
        fingerprint=fp,
        category=category[:40],
        severity=severity.lower()[:20],
        title=title[:235],
        message=message,
        ai_summary=ai_summary,
        recommended_actions=recommended_actions,
        reference_type=reference_type,
        reference_id=reference_id,
        reference_url=reference_url,
        is_demo=is_demo,
    )
    db.session.add(notif)
    db.session.commit()

    # Push real-time notification event to user room
    try:
        socketio.emit("notification", notif.to_dict(), room=f"user:{user_id}")
    except Exception:
        pass
    return notif


def broadcast_advisory_notification(
    *,
    source_key: str,
    category: str,
    severity: str,
    title: str,
    message: str,
    recommended_actions: str | None = None,
    reference_type: str | None = None,
    reference_id: int | None = None,
    reference_url: str | None = None,
) -> int:
    created = 0
    users = User.query.filter(User.deleted_at.is_(None), User.is_active_account.is_(True)).all()
    for user in users:
        pref = user.preferences
        if not _passes_pref(pref, category, severity):
            continue
        notif = create_notification_for_user(
            user.id,
            source_key=source_key,
            category=category,
            severity=severity,
            title=title,
            message=message,
            recommended_actions=recommended_actions,
            reference_type=reference_type,
            reference_id=reference_id,
            reference_url=reference_url,
        )
        if notif:
            created += 1
            if pref and pref.email_notifications and user.is_email_verified:
                if send_advisory_alert_email(user.email, title, severity, message, reference_url):
                    notif.email_sent = True
                    db.session.commit()
    return created
