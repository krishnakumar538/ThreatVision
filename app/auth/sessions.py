"""Server-side session management with idle timeout, absolute timeout, and revocation."""
from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timedelta, timezone

from flask import current_app, request, session
from flask_login import current_user, logout_user

from app.extensions import db
from app.models.base import utcnow
from app.models.user import UserSession


def _hash_session_token(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def create_user_session(user_id: int) -> UserSession:
    raw = secrets.token_urlsafe(32)
    tok_hash = _hash_session_token(raw)
    abs_hours = int(current_app.config.get("SESSION_ABSOLUTE_TIMEOUT_HOURS", 12))
    now = utcnow()
    ip_addr = (request.headers.get("X-Forwarded-For", "").split(",")[0].strip() or request.remote_addr or "")[:64]
    ua = (request.headers.get("User-Agent", "") or "")[:255]

    rec = UserSession(
        user_id=user_id,
        session_token_hash=tok_hash,
        ip_address=ip_addr,
        user_agent=ua,
        last_seen_at=now,
        expires_at=now + timedelta(hours=abs_hours),
        is_revoked=False,
    )
    db.session.add(rec)
    db.session.commit()

    session.permanent = True
    session["tv_sid"] = raw
    session["tv_login_at"] = now.isoformat()
    session["tv_last_seen"] = now.isoformat()
    return rec


def current_session_hash() -> str | None:
    raw = session.get("tv_sid")
    if not raw:
        return None
    return _hash_session_token(str(raw))


def enforce_session_validity() -> bool:
    """Validate active session against DB revocation, idle timeout, and absolute timeout."""
    if not getattr(current_user, "is_authenticated", False):
        return True

    raw = session.get("tv_sid")
    if not raw:
        return True

    tok_hash = _hash_session_token(str(raw))
    rec = UserSession.query.filter_by(session_token_hash=tok_hash, user_id=current_user.id).first()
    if not rec or rec.is_revoked:
        logout_user()
        session.pop("tv_sid", None)
        return False

    now = utcnow()
    idle_min = int(current_app.config.get("SESSION_IDLE_TIMEOUT_MINUTES", 30))
    last_seen = _as_utc(rec.last_seen_at) or now
    expires_at = _as_utc(rec.expires_at) or now

    if now > expires_at or (now - last_seen) > timedelta(minutes=idle_min):
        rec.is_revoked = True
        db.session.commit()
        logout_user()
        session.pop("tv_sid", None)
        return False

    # Update last_seen at most once per minute to minimize DB writes
    if (now - last_seen).total_seconds() >= 60:
        rec.last_seen_at = now
        session["tv_last_seen"] = now.isoformat()
        db.session.commit()
    return True


def list_user_sessions(user_id: int) -> list[dict]:
    cur_hash = current_session_hash()
    now = utcnow()
    rows = (
        UserSession.query.filter_by(user_id=user_id, is_revoked=False)
        .filter(UserSession.expires_at > now)
        .order_by(UserSession.last_seen_at.desc())
        .all()
    )
    return [r.to_dict(cur_hash) for r in rows]


def revoke_session_by_id(user_id: int, session_id: int) -> bool:
    rec = UserSession.query.filter_by(id=session_id, user_id=user_id).first()
    if not rec:
        return False
    rec.is_revoked = True
    db.session.commit()
    if current_session_hash() == rec.session_token_hash:
        logout_user()
        session.pop("tv_sid", None)
    return True


def revoke_other_sessions(user_id: int) -> int:
    cur_hash = current_session_hash()
    rows = UserSession.query.filter_by(user_id=user_id, is_revoked=False).all()
    count = 0
    for r in rows:
        if r.session_token_hash != cur_hash:
            r.is_revoked = True
            count += 1
    db.session.commit()
    return count


def revoke_current_session() -> None:
    cur_hash = current_session_hash()
    if cur_hash:
        rec = UserSession.query.filter_by(session_token_hash=cur_hash).first()
        if rec:
            rec.is_revoked = True
            db.session.commit()
    session.pop("tv_sid", None)
