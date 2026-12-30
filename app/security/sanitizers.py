"""HTML sanitization, text escaping, IOC extraction, defanging, and PII redaction."""
from __future__ import annotations

import hashlib
import html
import re

import bleach

ALLOWED_RICH_TAGS = ["p", "br", "strong", "em", "ul", "ol", "li", "code", "blockquote"]
ALLOWED_RICH_ATTRS: dict[str, list[str]] = {}

# PII redaction patterns (redacted before sending imported text to external AI providers)
_EMAIL_PII_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_PHONE_PII_RE = re.compile(r"(?<!\d)(?:\+?\d{1,3}[\s.\-]?)?(?:\(?\d{3}\)?[\s.\-]?)\d{3}[\s.\-]?\d{4}(?!\d)")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_AADHAAR_RE = re.compile(r"\b\d{4}\s\d{4}\s\d{4}\b")
_CARD_RE = re.compile(r"\b(?:\d{4}[\s\-]?){3}\d{4}\b")

# Defensive IOC extraction patterns (validated regex, NEVER contacted or resolved)
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
SHA1_RE = re.compile(r"\b[a-fA-F0-9]{40}\b")
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|io|gov|edu|in|co|uk|de|ru|cn|xyz|top|info|biz|site|online|zip|mov|click|shop|support)\b",
    re.IGNORECASE,
)


def sanitize_plain_text(value: str | None) -> str:
    """Strip all HTML tags and return plain text."""
    if not value:
        return ""
    stripped = bleach.clean(str(value), tags=[], attributes={}, strip=True)
    return html.unescape(stripped).strip()


def sanitize_rich_html(value: str | None) -> str:
    """Allow only safe formatting tags, stripping all scripts/attributes/links."""
    if not value:
        return ""
    return bleach.clean(
        str(value),
        tags=ALLOWED_RICH_TAGS,
        attributes=ALLOWED_RICH_ATTRS,
        protocols=[],
        strip=True,
    )


def escape_html(value: str | None) -> str:
    return html.escape(str(value or ""), quote=True)


def defang_indicator(value: str) -> str:
    """Defang URLs/domains/IPs so they are never accidentally clickable or auto-visited."""
    out = (value or "").strip()
    out = re.sub(r"^http://", "hxxp://", out, flags=re.IGNORECASE)
    out = re.sub(r"^https://", "hxxps://", out, flags=re.IGNORECASE)
    out = out.replace(".", "[.]")
    return out


def title_hash(title: str) -> str:
    normalized = re.sub(r"\s+", " ", (title or "").strip().lower())
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def content_hash(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8")).hexdigest()


def redact_pii(text: str) -> tuple[str, int]:
    """Redact detectable emails, phone numbers, national IDs, and card-like numbers."""
    redactions = 0

    def _sub(pattern: re.Pattern[str], label: str, s: str) -> str:
        nonlocal redactions
        s, n = pattern.subn(label, s)
        redactions += n
        return s

    out = text or ""
    out = _sub(_EMAIL_PII_RE, "[REDACTED_EMAIL]", out)
    out = _sub(_SSN_RE, "[REDACTED_ID]", out)
    out = _sub(_AADHAAR_RE, "[REDACTED_NATIONAL_ID]", out)
    out = _sub(_CARD_RE, "[REDACTED_CARD]", out)
    out = _sub(_PHONE_PII_RE, "[REDACTED_PHONE]", out)
    return out, redactions


def extract_iocs_safe(text: str, max_per_type: int = 30) -> dict[str, list[str]]:
    """Extract defensive indicators from text using validated regex. Never resolves or contacts them."""
    src = text or ""
    cves = sorted({m.upper() for m in CVE_RE.findall(src)})[:max_per_type]
    sha256s = sorted({m.lower() for m in SHA256_RE.findall(src)})[:max_per_type]
    # Avoid matching substrings of SHA-256 as SHA-1/MD5
    remaining = SHA256_RE.sub(" ", src)
    sha1s = sorted({m.lower() for m in SHA1_RE.findall(remaining)})[:max_per_type]
    remaining = SHA1_RE.sub(" ", remaining)
    md5s = sorted({m.lower() for m in MD5_RE.findall(remaining)})[:max_per_type]
    ips = sorted(set(IPV4_RE.findall(src)))[:max_per_type]
    domains = sorted({m.lower() for m in DOMAIN_RE.findall(src)})[:max_per_type]
    return {
        "cves": cves,
        "ipv4": [defang_indicator(ip) for ip in ips],
        "domains": [defang_indicator(d) for d in domains],
        "sha256": sha256s,
        "sha1": sha1s,
        "md5": md5s,
    }
