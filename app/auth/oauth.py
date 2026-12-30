"""Google OAuth 2.0 / OpenID Connect integration via Authlib."""
from __future__ import annotations

from authlib.integrations.flask_client import OAuth
from flask import Flask

from app.extensions import db
from app.models.base import utcnow
from app.models.user import OAuthAccount, User, UserPreference, UserProfile

oauth = OAuth()


def init_oauth(app: Flask) -> None:
    oauth.init_app(app)
    client_id = app.config.get("GOOGLE_CLIENT_ID")
    client_secret = app.config.get("GOOGLE_CLIENT_SECRET")
    if client_id and client_secret:
        oauth.register(
            name="google",
            client_id=client_id,
            client_secret=client_secret,
            server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
            client_kwargs={"scope": "openid email profile"},
        )


def is_google_oauth_configured(app: Flask) -> bool:
    return bool(
        (app.config.get("GOOGLE_CLIENT_ID") or "").strip()
        and (app.config.get("GOOGLE_CLIENT_SECRET") or "").strip()
        and oauth.create_client("google") is not None
    )


def link_or_create_google_user(userinfo: dict) -> User:
    """Link Google OIDC account by verified email or create a new user account."""
    subject = str(userinfo.get("sub") or "").strip()
    email = str(userinfo.get("email") or "").strip().lower()
    email_verified = bool(userinfo.get("email_verified"))
    full_name = str(userinfo.get("name") or "").strip()[:160]

    if not subject or not email:
        raise ValueError("Google profile did not include required subject or email.")
    if not email_verified:
        raise ValueError("Google email address must be verified before linking or sign-in.")

    existing_link = OAuthAccount.query.filter_by(provider="google", provider_subject=subject).first()
    if existing_link:
        user = existing_link.user
        if user.is_deleted or not user.is_active_account:
            raise ValueError("This account is deactivated.")
        user.last_login_at = utcnow()
        if not user.is_email_verified:
            user.is_email_verified = True
            user.email_verified_at = utcnow()
        db.session.commit()
        return user

    # Link by verified email if account already exists
    user = User.query.filter_by(email=email).filter(User.deleted_at.is_(None)).first()
    if not user:
        user = User(
            email=email,
            password_hash=None,
            role="user",
            is_email_verified=True,
            email_verified_at=utcnow(),
            last_login_at=utcnow(),
        )
        db.session.add(user)
        db.session.flush()
        db.session.add(UserProfile(user_id=user.id, full_name=full_name or email.split("@")[0]))
        db.session.add(UserPreference(user_id=user.id))
    else:
        if not user.is_active_account:
            raise ValueError("This account is deactivated.")
        user.is_email_verified = True
        if not user.email_verified_at:
            user.email_verified_at = utcnow()
        user.last_login_at = utcnow()

    db.session.add(
        OAuthAccount(
            user_id=user.id,
            provider="google",
            provider_subject=subject,
            email=email,
            email_verified=True,
        )
    )
    db.session.commit()
    return user
