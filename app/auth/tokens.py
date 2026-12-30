"""Signed, time-limited tokens for email verification and single-use password reset."""
from __future__ import annotations

import hashlib
from datetime import timedelta

from flask import current_app
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

from app.extensions import db
from app.models.base import utcnow
from app.models.user import UsedToken

_VERIFY_SALT = "threatvision-email-verify-v1"
_RESET_SALT = "threatvision-password-reset-v1"


def _serializer() -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(current_app.config["SECRET_KEY"])


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def generate_email_verification_token(user_id: int, email: str) -> str:
    return _serializer().dumps({"uid": user_id, "email": email.lower()}, salt=_VERIFY_SALT)


def verify_email_verification_token(token: str, consume: bool = True) -> dict | None:
    max_age = int(current_app.config.get("EMAIL_VERIFY_MAX_AGE", 86400))
    try:
        data = _serializer().loads(token, salt=_VERIFY_SALT, max_age=max_age)
    except (BadSignature, SignatureExpired):
        return None
    tok_hash = _hash_token(token)
    if UsedToken.query.filter_by(token_hash=tok_hash).first():
        return None
    if consume:
        db.session.add(
            UsedToken(
                token_hash=tok_hash,
                purpose="email_verify",
                expires_at=utcnow() + timedelta(seconds=max_age),
            )
        )
        db.session.commit()
    return data


def generate_password_reset_token(user_id: int, email: str, pwd_fingerprint: str) -> str:
    return _serializer().dumps(
        {"uid": user_id, "email": email.lower(), "fp": pwd_fingerprint[:16]},
        salt=_RESET_SALT,
    )


def verify_password_reset_token(token: str, *, consume: bool = False) -> dict | None:
    max_age = int(current_app.config.get("PASSWORD_RESET_MAX_AGE", 3600))
    try:
        data = _serializer().loads(token, salt=_RESET_SALT, max_age=max_age)
    except (BadSignature, SignatureExpired):
        return None
    tok_hash = _hash_token(token)
    if UsedToken.query.filter_by(token_hash=tok_hash).first():
        return None
    if consume:
        db.session.add(
            UsedToken(
                token_hash=tok_hash,
                purpose="password_reset",
                expires_at=utcnow() + timedelta(seconds=max_age),
            )
        )
        db.session.commit()
    return data


def mark_token_used(token: str, purpose: str, max_age: int = 3600) -> None:
    tok_hash = _hash_token(token)
    if not UsedToken.query.filter_by(token_hash=tok_hash).first():
        db.session.add(
            UsedToken(
                token_hash=tok_hash,
                purpose=purpose,
                expires_at=utcnow() + timedelta(seconds=max_age),
            )
        )
        db.session.commit()
