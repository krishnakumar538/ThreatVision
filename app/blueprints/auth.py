"""Authentication blueprint: registration, login, Google OAuth, email verify, password reset, logout."""
from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timedelta, timezone

from flask import (
    Blueprint,
    current_app,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_login import current_user, login_required, login_user, logout_user
from pydantic import ValidationError

from app.auth.oauth import is_google_oauth_configured, link_or_create_google_user, oauth
from app.auth.passwords import hash_password, needs_rehash, verify_password
from app.auth.sessions import create_user_session, revoke_current_session
from app.auth.tokens import (
    generate_email_verification_token,
    generate_password_reset_token,
    mark_token_used,
    verify_email_verification_token,
    verify_password_reset_token,
)
from app.extensions import db, limiter
from app.i18n.loader import resolve_request_language
from app.models.base import utcnow
from app.models.user import EmailOTP, User, UserPreference, UserProfile
from app.security.audit import log_audit
from app.security.sanitizers import sanitize_plain_text
from app.security.validators import LoginSchema, RegisterSchema, is_valid_email, validate_password_strength
from app.services.email import send_otp_email_result, send_password_reset_email, send_verification_email

bp = Blueprint("auth", __name__, url_prefix="/auth")


def _safe_next_url(target: str | None) -> str:
    if target and target.startswith("/") and not target.startswith("//"):
        return target
    return url_for("overview.page")


@bp.route("/login", methods=["GET", "POST"])
@limiter.limit("15 per minute", methods=["POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("overview.page"))

    if request.method == "POST":
        raw = request.get_json(silent=True) if request.is_json else request.form.to_dict()
        try:
            payload = LoginSchema.model_validate(raw or {})
        except ValidationError as exc:
            msg = exc.errors()[0]["msg"]
            if request.is_json:
                return jsonify({"error": msg}), 400
            flash(msg, "error")
            return render_template("auth/login.html", google_enabled=is_google_oauth_configured(current_app)), 400

        email = payload.email.lower()
        user = User.query.filter_by(email=email).filter(User.deleted_at.is_(None)).first()

        locked_until = user.locked_until if user else None
        if locked_until and locked_until.tzinfo is None:
            locked_until = locked_until.replace(tzinfo=timezone.utc)
        if user and locked_until and locked_until > utcnow():
            log_audit("login_locked", module="auth", user_id=user.id, status="denied")
            msg = "Account temporarily locked after repeated failed attempts. Try again later."
            if request.is_json:
                return jsonify({"error": msg}), 429
            flash(msg, "error")
            return render_template("auth/login.html", google_enabled=is_google_oauth_configured(current_app)), 429

        if not user or not verify_password(user.password_hash, payload.password):
            if user:
                user.failed_login_attempts = (user.failed_login_attempts or 0) + 1
                if user.failed_login_attempts >= 5:
                    user.locked_until = utcnow() + timedelta(minutes=15)
                db.session.commit()
            log_audit("login_failed", module="auth", target_type="email", target_id=email[:80], status="denied")
            msg = "Invalid email or password."
            if request.is_json:
                return jsonify({"error": msg}), 401
            flash(msg, "error")
            return render_template("auth/login.html", google_enabled=is_google_oauth_configured(current_app)), 401

        if not user.is_active_account:
            msg = "This account is deactivated."
            if request.is_json:
                return jsonify({"error": msg}), 403
            flash(msg, "error")
            return render_template("auth/login.html", google_enabled=is_google_oauth_configured(current_app)), 403

        if user.password_hash and needs_rehash(user.password_hash):
            user.password_hash = hash_password(payload.password)
        user.failed_login_attempts = 0
        user.locked_until = None
        user.last_login_at = utcnow()
        db.session.commit()

        login_user(user, remember=payload.remember)
        create_user_session(user.id)
        log_audit("login_success", module="auth", user_id=user.id, status="ok")

        next_url = _safe_next_url(request.args.get("next") or (raw or {}).get("next"))
        if request.is_json:
            return jsonify({"ok": True, "user": user.to_safe_dict(), "redirect": next_url})
        return redirect(next_url)

    return render_template("auth/login.html", google_enabled=is_google_oauth_configured(current_app))


@bp.route("/register", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("overview.page"))

    if request.method == "POST":
        raw = request.get_json(silent=True) if request.is_json else request.form.to_dict()
        try:
            payload = RegisterSchema.model_validate(raw or {})
        except ValidationError as exc:
            msg = exc.errors()[0]["msg"]
            if request.is_json:
                return jsonify({"error": msg}), 400
            flash(msg, "error")
            return render_template("auth/register.html", google_enabled=is_google_oauth_configured(current_app)), 400

        ok_pwd, pwd_err = validate_password_strength(payload.password)
        if not ok_pwd:
            if request.is_json:
                return jsonify({"error": pwd_err}), 400
            flash(pwd_err, "error")
            return render_template("auth/register.html", google_enabled=is_google_oauth_configured(current_app)), 400

        if User.query.filter_by(email=payload.email).first():
            msg = "An account with this email already exists."
            if request.is_json:
                return jsonify({"error": msg}), 409
            flash(msg, "error")
            return render_template("auth/register.html", google_enabled=is_google_oauth_configured(current_app)), 409

        user = User(
            email=payload.email,
            password_hash=hash_password(payload.password),
            role="user",
            is_email_verified=False,
        )
        db.session.add(user)
        db.session.flush()
        db.session.add(UserProfile(user_id=user.id, full_name=sanitize_plain_text(payload.full_name)[:160]))
        db.session.add(UserPreference(user_id=user.id, language=resolve_request_language(), theme="light"))
        db.session.commit()

        token = generate_email_verification_token(user.id, user.email)
        verify_url = f"{current_app.config['APP_BASE_URL']}{url_for('auth.verify_email', token=token)}"
        send_verification_email(user.email, payload.full_name, verify_url)

        login_user(user)
        create_user_session(user.id)
        log_audit("register", module="auth", user_id=user.id, status="ok")

        if request.is_json:
            return jsonify({"ok": True, "user": user.to_safe_dict(), "redirect": url_for("auth.verify_pending")}), 201
        flash("Account created! Please check your email to verify your address.", "success")
        return redirect(url_for("auth.verify_pending"))

    return render_template("auth/register.html", google_enabled=is_google_oauth_configured(current_app))


def _hash_otp(user_id: int, code: str) -> str:
    secret = str(current_app.config.get("SECRET_KEY", ""))
    return hashlib.sha256(f"{secret}:{user_id}:{code.strip()}".encode("utf-8")).hexdigest()


@bp.route("/otp/send", methods=["POST"])
@login_required
@limiter.limit("5 per minute")
def send_email_otp():
    if current_user.is_email_verified:
        return jsonify({"ok": True, "already_verified": True, "message": "Email is already verified."})

    # Invalidate any previously issued unused OTPs for this user
    EmailOTP.query.filter_by(user_id=current_user.id, is_used=False).update({"is_used": True})
    code = f"{secrets.randbelow(1_000_000):06d}"
    expires_at = utcnow() + timedelta(minutes=10)
    db.session.add(
        EmailOTP(
            user_id=current_user.id,
            email=current_user.email.lower(),
            otp_hash=_hash_otp(current_user.id, code),
            expires_at=expires_at,
            attempts=0,
            is_used=False,
        )
    )
    db.session.commit()

    full_name = current_user.profile.full_name if current_user.profile else ""
    sent, smtp_status = send_otp_email_result(current_user.email, full_name, code, minutes=10)
    log_audit(
        "email_otp_sent",
        module="auth",
        user_id=current_user.id,
        details={"smtp_sent": sent, "smtp_status": smtp_status},
    )

    is_prod = current_app.config.get("APP_ENV") == "production"
    if sent:
        message = f"A 6-digit OTP has been sent to {current_user.email}. Check your inbox and Spam/Junk folder."
    elif smtp_status == "auth_failed":
        message = (
            "SMTP login failed. For Gmail, use your full Gmail address as MAIL_USERNAME "
            "and a 16-character Google App Password (with 2-Step Verification enabled) as MAIL_PASSWORD."
        )
    elif smtp_status == "connection_failed":
        message = (
            "Could not connect to the SMTP server. Verify MAIL_SERVER (smtp.gmail.com), "
            "MAIL_PORT (587 with TLS or 465 with SSL), and try again."
        )
    elif smtp_status == "not_configured" and not is_prod:
        message = f"OTP generated for {current_user.email} (SMTP not configured in dev mode)."
    elif smtp_status == "not_configured" and is_prod:
        message = (
            "Email delivery (SMTP) is not configured on the server yet. "
            "Set MAIL_SERVER, MAIL_USERNAME, and MAIL_PASSWORD (Gmail App Password) "
            "in your deployment Environment Variables and redeploy."
        )
    elif smtp_status == "suppressed":
        message = f"OTP generated for {current_user.email} (mail sending suppressed)."
    else:
        message = "Could not deliver OTP email via SMTP. Check your server logs and SMTP settings."

    resp = {
        "ok": True,
        "smtp_sent": sent,
        "smtp_status": smtp_status,
        "expires_in_minutes": 10,
        "message": message,
    }
    # Only surface dev preview code when NOT in production AND SMTP is unconfigured/suppressed
    if (not sent) and (not is_prod) and (not current_app.config.get("MAIL_SERVER") or smtp_status == "suppressed"):
        resp["dev_otp"] = code
    return jsonify(resp)


@bp.route("/otp/verify", methods=["POST"])
@login_required
@limiter.limit("10 per minute")
def verify_email_otp():
    if current_user.is_email_verified:
        return jsonify({"ok": True, "message": "Email is already verified."})

    raw = request.get_json(silent=True) if request.is_json else request.form.to_dict()
    code = str((raw or {}).get("otp") or "").strip().replace(" ", "")
    if not (len(code) == 6 and code.isdigit()):
        return jsonify({"error": "Please enter a valid 6-digit OTP code."}), 400

    rec = (
        EmailOTP.query.filter_by(user_id=current_user.id, is_used=False)
        .order_by(EmailOTP.created_at.desc())
        .first()
    )
    if not rec:
        return jsonify({"error": "No active OTP found. Click 'Send OTP' to request a new code."}), 400

    exp = rec.expires_at
    if exp and exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    if exp and utcnow() > exp:
        rec.is_used = True
        db.session.commit()
        return jsonify({"error": "This OTP has expired. Please request a new code."}), 400

    if rec.attempts >= 5:
        rec.is_used = True
        db.session.commit()
        return jsonify({"error": "Too many incorrect attempts. Please request a new OTP."}), 429

    expected = _hash_otp(current_user.id, code)
    if not secrets.compare_digest(rec.otp_hash, expected):
        rec.attempts += 1
        remaining = max(0, 5 - rec.attempts)
        if remaining == 0:
            rec.is_used = True
        db.session.commit()
        log_audit("email_otp_failed", module="auth", user_id=current_user.id, status="denied")
        return jsonify({"error": f"Invalid OTP code. {remaining} attempt(s) remaining."}), 400

    rec.is_used = True
    current_user.is_email_verified = True
    current_user.email_verified_at = utcnow()
    db.session.commit()
    log_audit("email_verified_otp", module="auth", user_id=current_user.id, status="ok")
    return jsonify({"ok": True, "message": "Email verified successfully!"})


@bp.route("/verify-pending")
@login_required
def verify_pending():
    if current_user.is_email_verified:
        return redirect(url_for("overview.page"))
    return render_template("auth/verify_pending.html")


@bp.route("/resend-verification", methods=["POST"])
@login_required
@limiter.limit("3 per minute")
def resend_verification():
    if current_user.is_email_verified:
        return jsonify({"ok": True, "message": "Email already verified."}) if request.is_json else redirect(url_for("overview.page"))
    token = generate_email_verification_token(current_user.id, current_user.email)
    verify_url = f"{current_app.config['APP_BASE_URL']}{url_for('auth.verify_email', token=token)}"
    send_verification_email(
        current_user.email,
        current_user.profile.full_name if current_user.profile else "",
        verify_url,
    )
    log_audit("resend_verification", module="auth", user_id=current_user.id)
    if request.is_json:
        return jsonify({"ok": True, "message": "Verification email sent."})
    flash("Verification link sent. Check your inbox (or server log in dev mode).", "success")
    return redirect(url_for("auth.verify_pending"))


@bp.route("/verify/<token>")
def verify_email(token: str):
    data = verify_email_verification_token(token, consume=True)
    if not data:
        flash("Verification link is invalid or has expired.", "error")
        return redirect(url_for("auth.login"))
    user = db.session.get(User, int(data.get("uid", 0)))
    if not user or user.email.lower() != str(data.get("email", "")).lower():
        flash("Verification link does not match an active account.", "error")
        return redirect(url_for("auth.login"))
    user.is_email_verified = True
    user.email_verified_at = utcnow()
    db.session.commit()
    log_audit("email_verified", module="auth", user_id=user.id)
    flash("Your email has been verified. Welcome to ThreatVision!", "success")
    return redirect(url_for("overview.page") if current_user.is_authenticated else url_for("auth.login"))


@bp.route("/forgot-password", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def forgot_password():
    if request.method == "POST":
        raw = request.get_json(silent=True) if request.is_json else request.form.to_dict()
        email = str((raw or {}).get("email", "")).strip().lower()
        if is_valid_email(email):
            user = User.query.filter_by(email=email).filter(User.deleted_at.is_(None)).first()
            if user:
                fp = (user.password_hash or "oauth")[-16:]
                token = generate_password_reset_token(user.id, user.email, fp)
                reset_url = f"{current_app.config['APP_BASE_URL']}{url_for('auth.reset_password', token=token)}"
                send_password_reset_email(user.email, reset_url)
                log_audit("password_reset_requested", module="auth", user_id=user.id)
        # Always return generic message to prevent email enumeration
        msg = "If an account exists for that email, a password reset link has been sent."
        if request.is_json:
            return jsonify({"ok": True, "message": msg})
        flash(msg, "info")
        return redirect(url_for("auth.login"))
    return render_template("auth/forgot_password.html")


@bp.route("/reset-password/<token>", methods=["GET", "POST"])
@limiter.limit("8 per minute", methods=["POST"])
def reset_password(token: str):
    data = verify_password_reset_token(token, consume=False)
    if not data:
        flash("Password reset link is invalid, expired, or already used.", "error")
        return redirect(url_for("auth.forgot_password"))

    if request.method == "POST":
        raw = request.get_json(silent=True) if request.is_json else request.form.to_dict()
        new_pwd = str((raw or {}).get("password", ""))
        ok_pwd, pwd_err = validate_password_strength(new_pwd)
        if not ok_pwd:
            if request.is_json:
                return jsonify({"error": pwd_err}), 400
            flash(pwd_err, "error")
            return render_template("auth/reset_password.html", token=token), 400

        user = db.session.get(User, int(data.get("uid", 0)))
        if not user or user.is_deleted:
            flash("Account not found.", "error")
            return redirect(url_for("auth.login"))

        expected_fp = (user.password_hash or "oauth")[-16:]
        if data.get("fp") != expected_fp[:16]:
            flash("Password reset link has already been invalidated.", "error")
            return redirect(url_for("auth.forgot_password"))

        user.password_hash = hash_password(new_pwd)
        user.failed_login_attempts = 0
        user.locked_until = None
        db.session.commit()
        mark_token_used(token, "password_reset", max_age=int(current_app.config.get("PASSWORD_RESET_MAX_AGE", 3600)))
        log_audit("password_reset_completed", module="auth", user_id=user.id)

        if request.is_json:
            return jsonify({"ok": True, "redirect": url_for("auth.login")})
        flash("Password updated. Please sign in with your new password.", "success")
        return redirect(url_for("auth.login"))

    return render_template("auth/reset_password.html", token=token)


@bp.route("/google")
def google_login():
    callback_url = url_for("auth.google_callback", _external=True)
    if not is_google_oauth_configured(current_app):
        flash(
            f"Google OAuth needs credentials in threatvision/.env (GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET). "
            f"Add this Authorized Redirect URI in Google Cloud Console: {callback_url}",
            "warning",
        )
        return redirect(url_for("auth.login"))
    return oauth.google.authorize_redirect(callback_url)


@bp.route("/google/callback")
def google_callback():
    if not is_google_oauth_configured(current_app):
        flash("Google sign-in is not configured yet. Add GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET to threatvision/.env.", "error")
        return redirect(url_for("auth.login"))
    try:
        token = oauth.google.authorize_access_token()
        userinfo = token.get("userinfo")
        if not userinfo:
            userinfo = oauth.google.userinfo(token=token)
        user = link_or_create_google_user(dict(userinfo))
        login_user(user)
        create_user_session(user.id)
        log_audit("login_google", module="auth", user_id=user.id)
        return redirect(url_for("overview.page"))
    except ValueError as exc:
        log_audit("login_google_denied", module="auth", status="denied", details={"reason": str(exc)[:120]})
        flash(str(exc), "error")
        return redirect(url_for("auth.login"))
    except Exception as exc:
        log_audit("login_google_failed", module="auth", status="error", details={"reason": type(exc).__name__})
        flash("Google sign-in could not be completed. Verify your Client ID, Secret, and Redirect URI in .env.", "error")
        return redirect(url_for("auth.login"))


@bp.route("/logout", methods=["POST"])
@login_required
def logout():
    uid = current_user.id
    revoke_current_session()
    logout_user()
    session.clear()
    g.pop("csrf_token", None)
    log_audit("logout", module="auth", user_id=uid)
    if request.is_json:
        return jsonify({"ok": True, "redirect": url_for("auth.login")})
    return redirect(url_for("auth.login"))
