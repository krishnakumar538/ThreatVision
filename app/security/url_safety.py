"""URL validation, normalization, and string-only phishing indicator analysis (never visits URLs)."""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

ALLOWED_SCHEMES = {"http", "https"}
TRACKING_PARAMS = {
    "utm_source",
    "utm_medium",
    "utm_campaign",
    "utm_term",
    "utm_content",
    "fbclid",
    "gclid",
    "ref",
}
SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rebrand.ly",
    "shorturl.at",
    "rb.gy",
}
SUSPICIOUS_TLDS = {
    "zip",
    "mov",
    "click",
    "top",
    "xyz",
    "gq",
    "tk",
    "ml",
    "cf",
    "ga",
    "work",
    "support",
    "shop",
    "country",
    "stream",
}
URGENCY_TERMS = [
    "urgent",
    "immediately",
    "suspended",
    "verify your account",
    "action required",
    "expires in 24",
    "final warning",
    "locked",
    "unauthorized login",
    "confirm your identity",
]
CREDENTIAL_TERMS = [
    "password",
    "passcode",
    "one-time code",
    "otp",
    "credit card",
    "bank account",
    "social security",
    "login here",
    "sign in to confirm",
    "reset your password immediately",
    "seed phrase",
    "wallet recovery",
]
BRAND_LOOKALIKES = ["paypal", "microsoft", "google", "apple", "amazon", "chase", "bank", "netflix", "docusign", "office365"]


def is_safe_http_url(raw_url: str | None) -> bool:
    """Validate that a URL uses only http/https and has a valid host (no javascript:, data:, file:)."""
    if not raw_url or not isinstance(raw_url, str):
        return False
    candidate = raw_url.strip()
    if len(candidate) > 2048 or any(ch in candidate for ch in ("\r", "\n", "\x00")):
        return False
    try:
        parsed = urlsplit(candidate)
    except ValueError:
        return False
    return parsed.scheme.lower() in ALLOWED_SCHEMES and bool(parsed.hostname)


def normalize_url(raw_url: str) -> str:
    """Normalize URL for deduplication (lowercase scheme/host, strip fragment & tracking params)."""
    if not raw_url:
        return ""
    parsed = urlsplit(raw_url.strip())
    scheme = parsed.scheme.lower()
    netloc = (parsed.hostname or "").lower()
    if parsed.port and not (
        (scheme == "http" and parsed.port == 80) or (scheme == "https" and parsed.port == 443)
    ):
        netloc = f"{netloc}:{parsed.port}"
    path = parsed.path.rstrip("/") or "/"
    filtered_q = [
        (k, v) for k, v in parse_qsl(parsed.query, keep_blank_values=False) if k.lower() not in TRACKING_PARAMS
    ]
    query = urlencode(sorted(filtered_q))
    return urlunsplit((scheme, netloc, path, query, ""))


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def analyze_url_indicators(raw_url: str) -> dict:
    """Analyze a URL purely as text. NEVER resolves DNS, visits, renders, or follows redirects."""
    url = (raw_url or "").strip()
    indicators: list[dict] = []
    score = 0

    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+\-.]*://", url):
        candidate = "http://" + url
        has_explicit_scheme = False
    else:
        candidate = url
        has_explicit_scheme = True

    try:
        parsed = urlsplit(candidate)
    except ValueError:
        return {
            "valid_syntax": False,
            "hostname": "",
            "score": 40,
            "risk_level": "medium",
            "indicators": [{"code": "malformed_url", "severity": "medium", "detail": "URL syntax could not be parsed cleanly."}],
        }

    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").lower()

    if scheme not in ALLOWED_SCHEMES:
        indicators.append({"code": "non_http_scheme", "severity": "high", "detail": f"Unusual scheme '{scheme}:' detected."})
        score += 35
    elif has_explicit_scheme and scheme == "http":
        indicators.append({"code": "unencrypted_http", "severity": "low", "detail": "Uses HTTP rather than HTTPS."})
        score += 10

    if "@" in parsed.netloc:
        indicators.append({"code": "userinfo_at_symbol", "severity": "high", "detail": "Contains '@' in authority section, which can obscure the true destination host."})
        score += 30

    if hostname:
        if "xn--" in hostname:
            indicators.append({"code": "punycode_idn", "severity": "high", "detail": "Punycode / internationalized domain label detected (possible homograph attack)."})
            score += 30

        if _is_ip_literal(hostname):
            indicators.append({"code": "raw_ip_host", "severity": "high", "detail": "Uses a raw IP address instead of a registered domain name."})
            score += 30

        if hostname in SHORTENERS:
            indicators.append({"code": "url_shortener", "severity": "medium", "detail": f"Known URL shortener ({hostname}); true destination is hidden."})
            score += 20

        labels = [lbl for lbl in hostname.split(".") if lbl]
        if len(labels) >= 5:
            indicators.append({"code": "excessive_subdomains", "severity": "medium", "detail": f"Hostname has {len(labels)} labels (excessive subdomain nesting)."})
            score += 20
        elif len(labels) == 4 and not _is_ip_literal(hostname):
            indicators.append({"code": "deep_subdomains", "severity": "low", "detail": "Hostname contains multiple subdomains."})
            score += 8

        tld = labels[-1] if labels else ""
        if tld in SUSPICIOUS_TLDS:
            indicators.append({"code": "suspicious_tld", "severity": "medium", "detail": f"Uses a TLD frequently abused in phishing campaigns (.{tld})."})
            score += 15

        # Brand lookalike check (e.g. brand keyword in subdomain or hyphenated spoof)
        registered_label = labels[-2] if len(labels) >= 2 else hostname
        for brand in BRAND_LOOKALIKES:
            if brand in hostname and not registered_label == brand:
                if brand in parsed.netloc and f"{brand}.com" not in hostname and f"{brand}.org" not in hostname:
                    indicators.append({
                        "code": "possible_lookalike",
                        "severity": "medium",
                        "detail": f"Contains brand keyword '{brand}' outside its canonical primary domain pattern.",
                    })
                    score += 20
                    break

        if hostname.count("-") >= 3:
            indicators.append({"code": "many_hyphens", "severity": "low", "detail": "Hostname uses multiple hyphens, common in throwaway domains."})
            score += 10

    if len(url) > 120:
        indicators.append({"code": "long_url", "severity": "low", "detail": "Unusually long URL string."})
        score += 10

    if re.search(r"(login|signin|verify|account|secure|update|billing|password)", (parsed.path + "?" + parsed.query).lower()):
        indicators.append({"code": "credential_path_keywords", "severity": "medium", "detail": "URL path or query contains authentication/account keywords."})
        score += 12

    if "%" in url and len(re.findall(r"%[0-9a-fA-F]{2}", url)) >= 5:
        indicators.append({"code": "heavy_percent_encoding", "severity": "low", "detail": "Heavy percent-encoding may obfuscate the destination."})
        score += 10

    score = min(100, score)
    if score >= 70:
        risk = "critical"
    elif score >= 45:
        risk = "high"
    elif score >= 25:
        risk = "medium"
    elif score > 0:
        risk = "low"
    else:
        risk = "info"

    return {
        "valid_syntax": True,
        "hostname": hostname,
        "score": score,
        "risk_level": risk,
        "indicators": indicators,
    }


def analyze_email_text_indicators(raw_text: str) -> dict:
    """Analyze pasted email body text for phishing indicators without rendering HTML or visiting links."""
    text = (raw_text or "")[:15000]
    low = text.lower()
    indicators: list[dict] = []
    score = 0

    urgency_hits = [t for t in URGENCY_TERMS if t in low]
    if urgency_hits:
        indicators.append({
            "code": "urgency_language",
            "severity": "medium",
            "detail": f"Urgency/pressure language detected: {', '.join(urgency_hits[:4])}.",
        })
        score += min(30, 10 + 7 * len(urgency_hits))

    cred_hits = [t for t in CREDENTIAL_TERMS if t in low]
    if cred_hits:
        indicators.append({
            "code": "credential_request",
            "severity": "high",
            "detail": f"Credential or sensitive data request terms found: {', '.join(cred_hits[:4])}.",
        })
        score += min(40, 15 + 8 * len(cred_hits))

    # Mismatched HTML anchor text vs href (inspected purely as text, never rendered)
    for href, label in re.findall(r'<a[^>]+href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', text, flags=re.IGNORECASE | re.DOTALL):
        label_clean = re.sub(r"<[^>]+>", "", label).strip()
        if re.match(r"https?://", label_clean, flags=re.IGNORECASE):
            href_host = (urlsplit(href).hostname or "").lower()
            label_host = (urlsplit(label_clean).hostname or "").lower()
            if href_host and label_host and href_host != label_host:
                indicators.append({
                    "code": "mismatched_link_text",
                    "severity": "high",
                    "detail": f"Visible link text points to '{label_host}', but href targets '{href_host}'.",
                })
                score += 35

    # Inspect embedded URLs purely as strings
    embedded_urls = re.findall(r"https?://[^\s<>\"'\)\]]+", text)[:10]
    for u in embedded_urls:
        u_res = analyze_url_indicators(u)
        if u_res["score"] >= 25:
            for ind in u_res["indicators"][:2]:
                indicators.append({
                    "code": f"embedded_{ind['code']}",
                    "severity": ind["severity"],
                    "detail": f"Embedded link indicator ({u_res['hostname']}): {ind['detail']}",
                })
            score += min(25, u_res["score"] // 3)

    score = min(100, score)
    if score >= 70:
        risk = "critical"
    elif score >= 45:
        risk = "high"
    elif score >= 25:
        risk = "medium"
    elif score > 0:
        risk = "low"
    else:
        risk = "info"

    return {
        "valid_syntax": True,
        "embedded_url_count": len(embedded_urls),
        "score": score,
        "risk_level": risk,
        "indicators": indicators,
    }
