"""Vercel serverless WSGI entrypoint for ThreatVision.

Uses sys.path setup so importing the `app` package never collides with `app.py`,
and defaults to serverless-safe /tmp storage when DATABASE_URL is not configured.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

os.environ.setdefault("SCHEDULER_ENABLED", "false")

from app import create_app

env_name = "vercel" if os.getenv("VERCEL") else os.getenv("APP_ENV", "production")
app = create_app(env_name)
