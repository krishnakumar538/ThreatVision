"""Shared Flask extensions initialized without binding to an app instance."""
from __future__ import annotations

from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_login import LoginManager
from flask_mail import Mail
from flask_migrate import Migrate
from flask_socketio import SocketIO
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect


def _rate_limit_key() -> str:
    """Rate limit key combining authenticated user id (when available) and IP."""
    from flask_login import current_user

    if getattr(current_user, "is_authenticated", False):
        return f"user:{current_user.get_id()}:{get_remote_address()}"
    return f"ip:{get_remote_address()}"


db = SQLAlchemy()
login_manager = LoginManager()
csrf = CSRFProtect()
limiter = Limiter(key_func=_rate_limit_key, default_limits=["300 per minute"])
mail = Mail()
migrate = Migrate()
socketio = SocketIO(cors_allowed_origins=[])
