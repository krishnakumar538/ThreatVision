"""Resilient httpx client with retry, exponential backoff, 429 handling, and persistent TTL caching."""
from __future__ import annotations

import json
import time
from datetime import timedelta, timezone
from typing import Any

import httpx
from flask import current_app

from app.extensions import db
from app.models.base import utcnow
from app.models.source import ExternalCache


class IntelFetchError(RuntimeError):
    """Raised when an upstream intelligence API fails after retries."""

    def __init__(self, message: str, status_code: int | None = None):
        super().__init__(message)
        self.status_code = status_code


def _as_utc(dt):
    return dt.replace(tzinfo=timezone.utc) if dt and dt.tzinfo is None else dt


def get_cached_payload(cache_key: str, *, allow_stale: bool = False) -> tuple[Any | None, str | None]:
    row = ExternalCache.query.filter_by(cache_key=cache_key).first()
    if not row:
        return None, None
    now = utcnow()
    exp = _as_utc(row.expires_at)
    if not allow_stale and exp and exp < now:
        return None, None
    try:
        return json.loads(row.payload_json), _as_utc(row.fetched_at).isoformat()
    except ValueError:
        return None, None


def set_cached_payload(cache_key: str, source_name: str, payload: Any, ttl_seconds: int = 900) -> None:
    now = utcnow()
    serialized = json.dumps(payload, default=str)
    row = ExternalCache.query.filter_by(cache_key=cache_key).first()
    if not row:
        row = ExternalCache(
            cache_key=cache_key,
            source_name=source_name,
            payload_json=serialized,
            fetched_at=now,
            expires_at=now + timedelta(seconds=ttl_seconds),
        )
        db.session.add(row)
    else:
        row.payload_json = serialized
        row.fetched_at = now
        row.expires_at = now + timedelta(seconds=ttl_seconds)
    db.session.commit()


def fetch_with_retry(
    url: str,
    *,
    method: str = "GET",
    params: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
    expect_json: bool = True,
    timeout: float | None = None,
    max_retries: int | None = None,
) -> Any:
    """Perform an outbound request to a trusted configured source with retry/backoff."""
    req_timeout = timeout or float(current_app.config.get("HTTP_TIMEOUT_SECONDS", 12.0))
    retries = max_retries if max_retries is not None else int(current_app.config.get("HTTP_MAX_RETRIES", 3))
    req_headers = {"User-Agent": "ThreatVision/1.0 (Defensive Threat Intelligence Platform)"}
    if headers:
        req_headers.update(headers)

    last_err: Exception | None = None
    for attempt in range(retries):
        try:
            with httpx.Client(timeout=req_timeout, follow_redirects=True) as client:
                resp = client.request(method, url, params=params, headers=req_headers, json=json_body)
            if resp.status_code == 429:
                retry_after = min(float(resp.headers.get("Retry-After", 1.0) or 1.0), 5.0)
                if attempt < retries - 1:
                    time.sleep(retry_after * (2**attempt))
                    continue
                raise IntelFetchError(f"Rate limited (HTTP 429) by upstream source.", status_code=429)
            if resp.status_code >= 500:
                if attempt < retries - 1:
                    time.sleep(0.4 * (2**attempt))
                    continue
                raise IntelFetchError(f"Upstream server error (HTTP {resp.status_code}).", status_code=resp.status_code)
            resp.raise_for_status()
            if expect_json:
                try:
                    return resp.json()
                except ValueError as exc:
                    raise IntelFetchError("Malformed JSON returned by upstream source.") from exc
            return resp.text
        except (httpx.TimeoutException, httpx.NetworkError) as exc:
            last_err = exc
            if attempt < retries - 1:
                time.sleep(0.35 * (2**attempt))
                continue
            raise IntelFetchError(f"Upstream request timed out or failed: {type(exc).__name__}") from exc
        except httpx.HTTPStatusError as exc:
            raise IntelFetchError(
                f"Upstream HTTP {exc.response.status_code} error.", status_code=exc.response.status_code
            ) from exc

    raise IntelFetchError(f"Upstream request failed: {last_err}")
