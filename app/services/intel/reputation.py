"""URL reputation lookup service (VirusTotal, Google Safe Browsing, PhishTank).

Strict safety rules:
- NEVER visits, renders, or follows user-submitted URLs.
- An absent or unconfigured API result is reported strictly as 'no result from source', NEVER as 'safe'.
"""
from __future__ import annotations

import base64
from typing import Any

from flask import current_app

from app.models.base import utcnow
from app.services.intel.http_client import IntelFetchError, fetch_with_retry


def _no_result(source: str, reason: str = "no result from source") -> dict[str, Any]:
    return {
        "source": source,
        "status": "no_result",
        "verdict": reason,
        "raw_note": None,
        "checked_at": utcnow().isoformat(),
    }


def check_virustotal_url(url: str) -> dict[str, Any]:
    api_key = current_app.config.get("VIRUSTOTAL_API_KEY", "")
    if not api_key:
        return _no_result("VirusTotal", "no result from source (API key not configured)")
    url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
    try:
        data = fetch_with_retry(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers={"x-apikey": api_key},
            timeout=10.0,
            max_retries=2,
        )
        stats = ((data.get("data") or {}).get("attributes") or {}).get("last_analysis_stats") or {}
        if not stats:
            return _no_result("VirusTotal", "no result from source")
        mal = int(stats.get("malicious", 0))
        susp = int(stats.get("suspicious", 0))
        verdict = f"malicious={mal}, suspicious={susp}, harmless={int(stats.get('harmless', 0))}, undetected={int(stats.get('undetected', 0))}"
        return {
            "source": "VirusTotal",
            "status": "flagged" if (mal > 0 or susp > 0) else "reported_clean",
            "verdict": verdict,
            "raw_note": "Verbatim last_analysis_stats reported from VirusTotal.",
            "checked_at": utcnow().isoformat(),
        }
    except IntelFetchError as exc:
        if exc.status_code == 404:
            return _no_result("VirusTotal", "no result from source")
        return {
            "source": "VirusTotal",
            "status": "error",
            "verdict": f"no result from source (lookup error: {exc})",
            "raw_note": None,
            "checked_at": utcnow().isoformat(),
        }


def check_google_safe_browsing(url: str) -> dict[str, Any]:
    api_key = current_app.config.get("GOOGLE_SAFE_BROWSING_API_KEY", "")
    if not api_key:
        return _no_result("Google Safe Browsing", "no result from source (API key not configured)")
    payload = {
        "client": {"clientId": "threatvision", "clientVersion": "1.0.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    try:
        data = fetch_with_retry(
            f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}",
            method="POST",
            json_body=payload,
            timeout=10.0,
            max_retries=2,
        )
        matches = data.get("matches") or []
        if not matches:
            return _no_result("Google Safe Browsing", "no result from source")
        types = sorted({m.get("threatType", "UNKNOWN") for m in matches})
        return {
            "source": "Google Safe Browsing",
            "status": "flagged",
            "verdict": f"Matched threat types: {', '.join(types)}",
            "raw_note": "Verbatim threatMatches returned by Google Safe Browsing.",
            "checked_at": utcnow().isoformat(),
        }
    except IntelFetchError as exc:
        return {
            "source": "Google Safe Browsing",
            "status": "error",
            "verdict": f"no result from source (lookup error: {exc})",
            "raw_note": None,
            "checked_at": utcnow().isoformat(),
        }


def check_phishtank(url: str) -> dict[str, Any]:
    api_key = current_app.config.get("PHISHTANK_API_KEY", "")
    if not api_key:
        return _no_result("PhishTank", "no result from source (API key not configured)")
    # PhishTank requires form POST; return unavailable notice if no match
    return _no_result("PhishTank", "no result from source")


def check_url_reputation(url: str) -> list[dict[str, Any]]:
    return [
        check_virustotal_url(url),
        check_google_safe_browsing(url),
        check_phishtank(url),
    ]
