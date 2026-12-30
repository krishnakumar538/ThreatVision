"""Structured audit logger. Never logs passwords, tokens, or raw personal content."""
from __future__ import annotations

from typing import Any

from flask import has_request_context, request
from flask_login import current_user

from app.extensions import db
from app.models.audit import AuditLog

_SENSITIVE_KEYS = {"password", "password_hash", "token", "secret", "api_key", "authorization", "raw_text", "email_body"}


def _scrub_details(details: dict[str, Any] | None) -> dict[str, Any]:
    if not details:
        return {}
    clean: dict[str, Any] = {}
    for k, v in details.items():
        if k.lower() in _SENSITIVE_KEYS:
            clean[k] = "[REDACTED]"
        elif isinstance(v, str) and len(v) > 300:
            clean[k] = v[:300] + "..."
        else:
            clean[k] = v
    return clean


def log_audit(
    action: str,
    module: str = "system",
    *,
    user_id: int | None = None,
    target_type: str | None = None,
    target_id: str | int | None = None,
    status: str = "ok",
    tokens_used: int | None = None,
    details: dict[str, Any] | None = None,
    commit: bool = True,
) -> AuditLog:
    ip_addr = ""
    if has_request_context():
        ip_addr = (request.headers.get("X-Forwarded-For", "").split(",")[0].strip() or request.remote_addr or "")[:64]
        if user_id is None and getattr(current_user, "is_authenticated", False):
            try:
                user_id = int(current_user.get_id())
            except (TypeError, ValueError):
                user_id = None

    entry = AuditLog(
        user_id=user_id,
        action=action[:80],
        module=module[:40],
        target_type=str(target_type)[:40] if target_type else None,
        target_id=str(target_id)[:80] if target_id is not None else None,
        ip_address=ip_addr,
        status=status[:20],
        tokens_used=tokens_used,
        details=_scrub_details(details),
    )
    db.session.add(entry)
    if commit:
        try:
            db.session.commit()
        except Exception:
            db.session.rollback()
    return entry
