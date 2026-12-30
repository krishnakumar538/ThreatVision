"""Authorization decorators for role-based access control and API authentication."""
from __future__ import annotations

from functools import wraps

from flask import flash, jsonify, redirect, request, url_for
from flask_login import current_user

from app.security.audit import log_audit


def _wants_json() -> bool:
    if request.path.startswith("/api/"):
        return True
    best = request.accept_languages
    _ = best
    accept = request.headers.get("Accept", "")
    return "application/json" in accept and "text/html" not in accept


def api_login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not getattr(current_user, "is_authenticated", False):
            return jsonify({"error": "Authentication required."}), 401
        return fn(*args, **kwargs)

    return wrapper


def verified_email_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not getattr(current_user, "is_authenticated", False):
            if _wants_json():
                return jsonify({"error": "Authentication required."}), 401
            return redirect(url_for("auth.login", next=request.path))
        if not current_user.is_email_verified:
            if _wants_json():
                return jsonify({"error": "Email verification required before full access."}), 403
            flash("Please verify your email address to access this feature.", "warning")
            return redirect(url_for("auth.verify_pending"))
        return fn(*args, **kwargs)

    return wrapper


def role_required(*allowed_roles: str):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if not getattr(current_user, "is_authenticated", False):
                if _wants_json():
                    return jsonify({"error": "Authentication required."}), 401
                return redirect(url_for("auth.login", next=request.path))
            if not current_user.has_role(*allowed_roles):
                log_audit(
                    "access_denied",
                    module="auth",
                    target_type="endpoint",
                    target_id=request.path,
                    status="denied",
                    details={"required_roles": list(allowed_roles), "actual_role": current_user.role},
                )
                if _wants_json():
                    return jsonify({"error": "Insufficient permissions."}), 403
                flash("You do not have permission to view that resource.", "error")
                return redirect(url_for("overview.page"))
            return fn(*args, **kwargs)

        return wrapper

    return decorator
