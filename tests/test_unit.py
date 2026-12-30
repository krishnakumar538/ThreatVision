"""Unit tests: validators, severity mapping, URL safety, PII redaction, IOC extraction, i18n, RAG chunking."""
from __future__ import annotations

from app.i18n.loader import SUPPORTED_CODES, detect_message_language, get_translations, is_rtl
from app.rag.chunking import chunk_text
from app.rag.embeddings import cosine_similarity, local_embed_text
from app.security.sanitizers import defang_indicator, extract_iocs_safe, redact_pii, sanitize_plain_text
from app.security.url_safety import (
    analyze_email_text_indicators,
    analyze_url_indicators,
    is_safe_http_url,
    normalize_url,
)
from app.security.validators import (
    is_valid_cve_id,
    severity_from_cvss,
    strip_control_chars,
    validate_password_strength,
)


def test_severity_mapping():
    assert severity_from_cvss(9.8) == "critical"
    assert severity_from_cvss(7.5) == "high"
    assert severity_from_cvss(5.0) == "medium"
    assert severity_from_cvss(2.1) == "low"
    assert severity_from_cvss(0.0) == "info"
    assert severity_from_cvss(None) == "info"


def test_cve_and_password_validators():
    assert is_valid_cve_id("CVE-2024-12345")
    assert not is_valid_cve_id("NOT-A-CVE")
    assert validate_password_strength("StrongPass123!")[0] is True
    assert validate_password_strength("short")[0] is False
    assert strip_control_chars("abc\x00def\x07") == "abcdef"


def test_url_safety_and_phishing_indicators():
    assert is_safe_http_url("https://www.cisa.gov/advisory")
    assert not is_safe_http_url("javascript:alert(1)")
    assert not is_safe_http_url("file:///etc/passwd")
    assert normalize_url("HTTPS://Example.COM/path/?utm_source=x&a=1#frag") == "https://example.com/path?a=1"

    suspicious = analyze_url_indicators("http://xn--pple-43d.login.verify.account.evil.zip/signin?password=1")
    assert suspicious["score"] >= 45
    codes = {i["code"] for i in suspicious["indicators"]}
    assert "punycode_idn" in codes
    assert "suspicious_tld" in codes

    email_res = analyze_email_text_indicators(
        'Urgent! Your account is suspended. Verify your password immediately: '
        '<a href="http://evil.xyz/steal">https://bank.example.com/login</a>'
    )
    e_codes = {i["code"] for i in email_res["indicators"]}
    assert "urgency_language" in e_codes
    assert "credential_request" in e_codes
    assert "mismatched_link_text" in e_codes


def test_sanitization_pii_redaction_and_iocs():
    assert "<script>" not in sanitize_plain_text("<script>alert(1)</script>Hello")
    assert defang_indicator("https://bad.example.com") == "hxxps://bad[.]example[.]com"

    redacted, count = redact_pii("Contact john.doe@example.org or 555-123-4567 or SSN 123-45-6789.")
    assert count >= 3
    assert "john.doe@example.org" not in redacted
    assert "123-45-6789" not in redacted

    iocs = extract_iocs_safe("Saw CVE-2024-3094 from 198.51.100.42 and evil.xyz with hash " + "a" * 64)
    assert "CVE-2024-3094" in iocs["cves"]
    assert "198[.]51[.]100[.]42" in iocs["ipv4"]
    assert ("a" * 64) in iocs["sha256"]


def test_i18n_languages_and_rtl():
    assert len(SUPPORTED_CODES) == 17
    assert is_rtl("ar") is True
    assert is_rtl("en") is False
    assert detect_message_language("مرحبا ما هي الثغرة؟") == "ar"
    assert detect_message_language("வணக்கம் CVE என்றால் என்ன?") == "ta"
    assert detect_message_language("नमस्ते सुरक्षा सलाह") == "hi"
    assert detect_message_language("こんにちは、ランサムウェアとは") == "ja"
    assert detect_message_language("안녕하세요 피싱 방어") == "ko"
    for code in SUPPORTED_CODES:
        bundle = get_translations(code)
        assert "nav_overview" in bundle and bundle["nav_overview"]


def test_rag_chunking_and_embeddings():
    long_text = "Threat intelligence helps defenders prioritize patching. " * 40
    chunks = chunk_text(long_text, chunk_size=300, overlap=60)
    assert len(chunks) >= 3
    v1 = local_embed_text("ransomware CISA KEV gateway vulnerability")
    v2 = local_embed_text("CISA KEV ransomware advisory")
    v3 = local_embed_text("banana pancake recipe")
    assert cosine_similarity(v1, v2) > cosine_similarity(v1, v3)
