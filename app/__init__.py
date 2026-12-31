"""ThreatVision Flask Application Factory."""
from __future__ import annotations

import logging
from pathlib import Path

from flask import Flask, g, jsonify, redirect, render_template, request, session, url_for
from flask_login import current_user
from flask_socketio import join_room
from flask_wtf.csrf import CSRFError, generate_csrf

from app.auth.oauth import init_oauth
from app.auth.sessions import enforce_session_validity
from app.extensions import csrf, db, limiter, login_manager, mail, migrate, socketio
from app.i18n.loader import (
    get_translations,
    is_rtl,
    resolve_request_language,
    supported_languages_list,
)
from app.security.headers import apply_security_headers
from app.services.scheduler import init_scheduler
from config import get_config


def create_app(config_name: str | None = None) -> Flask:
    import os

    cfg = get_config(config_name)
    if hasattr(cfg, "validate"):
        cfg.validate()

    is_vercel = bool(os.getenv("VERCEL") or os.getenv("VERCEL_ENV") or (config_name == "vercel"))
    instance_dir = (
        "/tmp/threatvision/instance"
        if (is_vercel and os.name != "nt")
        else (
            str(Path(os.getenv("TEMP", ".")) / "threatvision_instance")
            if is_vercel
            else None
        )
    )

    app_kwargs = {
        "template_folder": "templates",
        "static_folder": "static",
    }
    if instance_dir:
        Path(instance_dir).mkdir(parents=True, exist_ok=True)
        app_kwargs["instance_path"] = instance_dir

    app = Flask(__name__, **app_kwargs)
    app.config.from_object(cfg)

    # Trust reverse-proxy headers (Vercel / Render / Nginx) so HTTPS scheme, cookies,
    # Flask-WTF CSRF Referer checks, and OAuth external redirect URIs match correctly.
    from werkzeug.middleware.proxy_fix import ProxyFix

    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)  # type: ignore[method-assign]

    # Ensure instance & upload directories exist (outside static web root)
    Path(app.instance_path).mkdir(parents=True, exist_ok=True)
    try:
        Path(app.config["UPLOAD_DIR"]).mkdir(parents=True, exist_ok=True)
    except OSError:
        fallback_uploads = Path(app.instance_path) / "uploads"
        fallback_uploads.mkdir(parents=True, exist_ok=True)
        app.config["UPLOAD_DIR"] = str(fallback_uploads)

    # Logging
    logging.basicConfig(
        level=getattr(logging, str(app.config.get("LOG_LEVEL", "INFO")).upper(), logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    # Bind extensions
    db.init_app(app)
    migrate.init_app(app, db)
    login_manager.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)
    mail.init_app(app)
    socketio.init_app(
        app,
        async_mode=app.config.get("SOCKETIO_ASYNC_MODE", "threading"),
        message_queue=app.config.get("SOCKETIO_MESSAGE_QUEUE"),
        cors_allowed_origins=[app.config["APP_BASE_URL"]] if app.config.get("APP_ENV") == "production" else "*",
    )
    init_oauth(app)

    # Import models so SQLAlchemy & Alembic discover all tables
    from app import models  # noqa: F401
    from app.models.user import User

    login_manager.login_view = "auth.login"
    login_manager.login_message_category = "info"

    @login_manager.user_loader
    def load_user(user_id: str):
        try:
            u = db.session.get(User, int(user_id))
        except (TypeError, ValueError):
            return None
        if u and u.is_active:
            return u
        return None

    @login_manager.unauthorized_handler
    def unauthorized():
        if request.path.startswith("/api/"):
            return jsonify({"error": "Authentication required."}), 401
        return redirect(url_for("auth.login", next=request.path))

    # Enforce server-side session timeouts & revocation before requests
    @app.before_request
    def _check_session():
        if request.endpoint and request.endpoint.startswith("static"):
            return None
        enforce_session_validity()
        return None

    # Security headers & CSP on every response
    @app.after_request
    def _add_headers(response):
        return apply_security_headers(app, response)

    # Jinja2 template context helpers (i18n, RTL, theme, CSRF token)
    @app.context_processor
    def _inject_globals():
        lang = resolve_request_language()
        theme = "light"
        if getattr(current_user, "is_authenticated", False) and getattr(current_user, "preferences", None):
            theme = current_user.preferences.theme or "light"
        if "csrf_token" not in session:
            g.pop("csrf_token", None)
        return {
            "app_name": app.config["APP_NAME"],
            "app_full_name": app.config["APP_FULL_NAME"],
            "current_lang": lang,
            "is_rtl": is_rtl(lang),
            "current_theme": theme,
            "languages": supported_languages_list(),
            "i18n": get_translations(lang),
            "csrf_token_value": generate_csrf(),
        }

    # Register all 15 blueprints (13 modules + profile + auth)
    from app.blueprints.actors import bp as actors_bp
    from app.blueprints.ai import bp as ai_bp
    from app.blueprints.analytics import bp as analytics_bp
    from app.blueprints.auth import bp as auth_bp
    from app.blueprints.breaches import bp as breaches_bp
    from app.blueprints.cves import bp as cves_bp
    from app.blueprints.malware import bp as malware_bp
    from app.blueprints.map import bp as map_bp
    from app.blueprints.news import bp as news_bp
    from app.blueprints.notifications import bp as notifications_bp
    from app.blueprints.overview import bp as overview_bp
    from app.blueprints.phishing import bp as phishing_bp
    from app.blueprints.profile import bp as profile_bp
    from app.blueprints.reports import bp as reports_bp
    from app.blueprints.settings import bp as settings_bp

    for blueprint in (
        auth_bp,
        overview_bp,
        map_bp,
        news_bp,
        malware_bp,
        breaches_bp,
        cves_bp,
        actors_bp,
        phishing_bp,
        analytics_bp,
        ai_bp,
        notifications_bp,
        reports_bp,
        settings_bp,
        profile_bp,
    ):
        app.register_blueprint(blueprint)

    # Error handlers
    @app.errorhandler(CSRFError)
    def handle_csrf_error(err):
        if request.path.startswith("/api/"):
            return jsonify({"error": f"CSRF validation failed: {err.description}"}), 400
        return render_template("errors/error.html", code=400, message="Security token expired. Please refresh and try again."), 400

    @app.errorhandler(404)
    def handle_404(_err):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Endpoint or resource not found."}), 404
        return render_template("errors/error.html", code=404, message="The requested page could not be found."), 404

    @app.errorhandler(429)
    def handle_429(_err):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Rate limit exceeded. Please wait before retrying."}), 429
        return render_template("errors/error.html", code=429, message="Too many requests. Please slow down."), 429

    @app.errorhandler(500)
    def handle_500(err):
        app.logger.exception("Unhandled 500 error on %s %s: %s", request.method, request.path, err)
        db.session.rollback()
        if request.path.startswith("/api/"):
            return jsonify({"error": "An internal server error occurred."}), 500
        return render_template("errors/error.html", code=500, message="Something went wrong on our end."), 500

    # Health endpoint (reports DB connectivity safely without exposing secrets)
    @app.route("/health")
    def health():
        from sqlalchemy import inspect, text

        db_uri = app.config["SQLALCHEMY_DATABASE_URI"]
        dialect = "sqlite" if db_uri.startswith("sqlite") else "postgresql"
        db_ok = False
        tables_ready = False
        db_err = None
        try:
            db.session.execute(text("SELECT 1"))
            db_ok = True
            tables_ready = "users" in inspect(db.engine).get_table_names()
        except Exception as exc:
            db_err = type(exc).__name__
            app.logger.warning("Health DB check failed: %s", exc)
        return jsonify({
            "status": "ok" if (db_ok and tables_ready) else "degraded",
            "app": "ThreatVision",
            "env": app.config["APP_ENV"],
            "db_dialect": dialect,
            "db_ok": db_ok,
            "tables_ready": tables_ready,
            "db_error": db_err,
            "smtp_configured": bool(
                (app.config.get("MAIL_SERVER") or "").strip()
                and (app.config.get("MAIL_USERNAME") or "").strip()
                and (app.config.get("MAIL_PASSWORD") or "").strip()
            ),
        })

    # Socket.IO user-scoped room join
    @socketio.on("connect")
    def _socket_connect():
        if getattr(current_user, "is_authenticated", False):
            join_room(f"user:{current_user.id}")

    # Ensure database schema exists in SQLite dev/testing/Vercel fallback AND fresh serverless Postgres
    with app.app_context():
        db_uri = app.config["SQLALCHEMY_DATABASE_URI"]
        if db_uri.startswith("sqlite"):
            Path(db_uri.replace("sqlite:///", "", 1)).parent.mkdir(parents=True, exist_ok=True) if ":memory:" not in db_uri else None
            from sqlalchemy import event

            @event.listens_for(db.engine, "connect")
            def _enable_sqlite_fk(dbapi_conn, _conn_record):
                cursor = dbapi_conn.cursor()
                cursor.execute("PRAGMA foreign_keys=ON")
                cursor.close()

            db.create_all()
        elif is_vercel or os.getenv("AUTO_CREATE_TABLES", "").lower() == "true":
            try:
                from sqlalchemy import inspect, text

                if "users" not in inspect(db.engine).get_table_names():
                    db.create_all()
                    app.logger.info("Initialized missing tables on serverless database.")
                else:
                    # Upgrade cyber_news URL columns from VARCHAR(600) to TEXT for long Google News RSS URLs
                    for col_name in ("url", "normalized_url"):
                        try:
                            db.session.execute(text(f"ALTER TABLE cyber_news ALTER COLUMN {col_name} TYPE TEXT"))
                            db.session.commit()
                        except Exception:
                            db.session.rollback()
            except Exception as exc:
                db.session.rollback()
                app.logger.warning("Serverless DB schema check skipped: %s", type(exc).__name__)

    if not is_vercel:
        init_scheduler(app)
    return app
