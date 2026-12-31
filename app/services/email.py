"""Email delivery service using Flask-Mail with safe status reporting and dev logging fallback."""
from __future__ import annotations

import smtplib

from flask import current_app
from flask_mail import Message

from app.extensions import mail


def _resolve_sender() -> str:
    sender = (current_app.config.get("MAIL_DEFAULT_SENDER") or "").strip()
    username = (current_app.config.get("MAIL_USERNAME") or "").strip()
    if (not sender or sender == "noreply@threatvision.local") and username:
        return username
    return sender or "noreply@threatvision.local"


def send_email_result(
    to: str,
    subject: str,
    text_body: str,
    html_body: str | None = None,
) -> tuple[bool, str]:
    """Send an email via configured SMTP and return (sent, status_code)."""
    if not to:
        return False, "empty_recipient"

    server = (current_app.config.get("MAIL_SERVER") or "").strip()
    suppress = current_app.config.get("MAIL_SUPPRESS_SEND", False)

    msg = Message(
        subject=f"[ThreatVision] {subject}",
        recipients=[to],
        body=text_body,
        html=html_body,
        sender=_resolve_sender(),
    )

    if suppress:
        current_app.logger.info(
            "Email suppressed (testing/dev) | to=%s | subject=%s",
            to,
            subject,
        )
        return False, "suppressed"

    if not server:
        current_app.logger.info(
            "Email queued (SMTP not configured) | to=%s | subject=%s | preview=%s",
            to,
            subject,
            text_body.replace("\n", " ")[:180],
        )
        return False, "not_configured"

    try:
        mail.send(msg)
        return True, "sent"
    except smtplib.SMTPAuthenticationError as exc:
        current_app.logger.warning(
            "SMTP authentication failed for %s (code=%s)", to, getattr(exc, "smtp_code", "unknown")
        )
        return False, "auth_failed"
    except (smtplib.SMTPConnectError, smtplib.SMTPServerDisconnected, TimeoutError, OSError) as exc:
        current_app.logger.warning("SMTP connection failed for %s: %s", to, type(exc).__name__)
        return False, "connection_failed"
    except Exception as exc:
        current_app.logger.warning("Email send failed for %s: %s", to, type(exc).__name__)
        return False, "send_failed"


def send_email(to: str, subject: str, text_body: str, html_body: str | None = None) -> bool:
    """Send an email via configured SMTP; returns True if delivered to SMTP."""
    sent, _status = send_email_result(to, subject, text_body, html_body=html_body)
    return sent


def send_verification_email(email: str, full_name: str, verify_url: str) -> bool:
    body = (
        f"Hello {full_name or 'Analyst'},\n\n"
        f"Please verify your ThreatVision email address by opening the link below:\n{verify_url}\n\n"
        "This link expires in 24 hours. If you did not create this account, you can ignore this email.\n"
    )
    return send_email(email, "Verify your email address", body)


def send_otp_email_result(email: str, full_name: str, otp_code: str, minutes: int = 10) -> tuple[bool, str]:
    body = (
        f"Hello {full_name or 'Analyst'},\n\n"
        f"Your ThreatVision email verification OTP code is: {otp_code}\n\n"
        f"This code expires in {minutes} minutes. Do not share it with anyone.\n"
    )
    html = (
        f"<p>Hello {full_name or 'Analyst'},</p>"
        f"<p>Your ThreatVision email verification OTP code is:</p>"
        f"<p style='font-size:26px;font-weight:700;letter-spacing:6px;color:#164E9B'>{otp_code}</p>"
        f"<p>This code expires in {minutes} minutes. Do not share it with anyone.</p>"
    )
    return send_email_result(email, "Your email verification OTP code", body, html_body=html)


def send_otp_email(email: str, full_name: str, otp_code: str, minutes: int = 10) -> bool:
    sent, _status = send_otp_email_result(email, full_name, otp_code, minutes=minutes)
    return sent


def send_password_reset_email(email: str, reset_url: str) -> bool:
    body = (
        "A password reset was requested for your ThreatVision account.\n\n"
        f"Use this single-use link (valid for 1 hour):\n{reset_url}\n\n"
        "If you did not request this reset, no action is needed.\n"
    )
    return send_email(email, "Password reset request", body)


def send_advisory_alert_email(email: str, title: str, severity: str, summary: str, ref_url: str | None) -> bool:
    body = (
        f"Severity: {severity.upper()}\n"
        f"Alert: {title}\n\n"
        f"{summary}\n\n"
        + (f"Official reference: {ref_url}\n\n" if ref_url else "")
        + "Manage your alert preferences in ThreatVision Settings."
    )
    return send_email(email, f"[{severity.upper()}] {title}", body)
