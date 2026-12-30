"""ThreatVision: Global Threat Intelligence - Application Entry Point."""
from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parent / ".env")

from app import create_app
from app.extensions import socketio

app = create_app(os.getenv("APP_ENV", "development"))

if __name__ == "__main__":
    host = os.getenv("FLASK_HOST", "127.0.0.1")
    port = int(os.getenv("FLASK_PORT", "5000"))
    debug = bool(app.config.get("DEBUG", False))
    socketio.run(app, host=host, port=port, debug=debug, allow_unsafe_werkzeug=debug)
