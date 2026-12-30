"""Multilingual dictionary loader, language detection, and RTL helpers for 17 languages."""
from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

from flask import current_app, request, session
from flask_login import current_user

I18N_DIR = Path(__file__).resolve().parent.parent / "static" / "i18n"

# Unicode script ranges for automatic message language detection
_SCRIPT_PATTERNS = [
    ("ta", re.compile(r"[\u0B80-\u0BFF]")),
    ("hi", re.compile(r"[\u0900-\u097F]")),  # Devanagari (shared with Marathi; refined below)
    ("te", re.compile(r"[\u0C00-\u0C7F]")),
    ("ml", re.compile(r"[\u0D00-\u0D7F]")),
    ("kn", re.compile(r"[\u0C80-\u0CFF]")),
    ("bn", re.compile(r"[\u0980-\u09FF]")),
    ("gu", re.compile(r"[\u0A80-\u0AFF]")),
    ("pa", re.compile(r"[\u0A00-\u0A7F]")),
    ("ar", re.compile(r"[\u0600-\u06FF]")),
    ("ja", re.compile(r"[\u3040-\u30FF]")),
    ("ko", re.compile(r"[\uAC00-\uD7AF\u1100-\u11FF]")),
    ("zh", re.compile(r"[\u4E00-\u9FFF]")),
]

LANGUAGE_NAMES = {
    "en": "English",
    "ta": "Tamil",
    "hi": "Hindi",
    "te": "Telugu",
    "ml": "Malayalam",
    "kn": "Kannada",
    "bn": "Bengali",
    "mr": "Marathi",
    "gu": "Gujarati",
    "pa": "Punjabi",
    "fr": "French",
    "de": "German",
    "es": "Spanish",
    "ar": "Arabic",
    "zh": "Chinese",
    "ja": "Japanese",
    "ko": "Korean",
}

TECHNICAL_GLOSSARY_NOTE = (
    "Keep recognized technical terms in English (e.g. CVE-2024-XXXX, ransomware, phishing, "
    "CVSS, zero-day, KEV, MITRE ATT&CK), accompanied by a clear explanation in the target language."
)

SUPPORTED_CODES = set(LANGUAGE_NAMES.keys())
RTL_CODES = {"ar"}


def is_valid_language(code: str | None) -> bool:
    return bool(code and code.strip().lower().split("-")[0] in SUPPORTED_CODES)


def normalize_language(code: str | None, fallback: str = "en") -> str:
    if not code:
        return fallback
    base = code.strip().lower().split("-")[0].split("_")[0]
    return base if base in SUPPORTED_CODES else fallback


def is_rtl(code: str | None) -> bool:
    return normalize_language(code) in RTL_CODES


def detect_message_language(text: str, default: str = "en") -> str:
    """Detect language of a user message using Unicode script ranges and common stopword cues."""
    sample = (text or "").strip()
    if not sample:
        return default

    # Japanese Hiragana/Katakana checked before Han (zh)
    if re.search(r"[\u3040-\u30FF]", sample):
        return "ja"

    for code, pattern in _SCRIPT_PATTERNS:
        if code == "ja":
            continue
        if pattern.search(sample):
            if code == "hi" and any(w in sample for w in ("आहे", "नाही", "काय", "कसे", "माहिती", "आणि")):
                return "mr"
            return code

    low = f" {sample.lower()} "
    if any(w in low for w in (" bonjour ", " merci ", " vulnérabilité ", " sécurité ", " qu'est-ce ")):
        return "fr"
    if any(w in low for w in (" hallo ", " danke ", " schwachstelle ", " sicherheit ", " erklär ")):
        return "de"
    if any(w in low for w in (" hola ", " gracias ", " vulnerabilidad ", " seguridad ", " explica ")):
        return "es"
    return default


def resolve_request_language() -> str:
    """Resolve UI language: explicit query -> user preference -> session -> Accept-Language -> en."""
    query_lang = request.args.get("lang")
    if query_lang and is_valid_language(query_lang):
        return normalize_language(query_lang)

    if getattr(current_user, "is_authenticated", False):
        prefs = getattr(current_user, "preferences", None)
        if prefs and is_valid_language(prefs.language):
            return normalize_language(prefs.language)

    sess_lang = session.get("language")
    if sess_lang and is_valid_language(sess_lang):
        return normalize_language(sess_lang)

    best = request.accept_languages.best_match(list(SUPPORTED_CODES))
    if best:
        return normalize_language(best)
    return "en"


@lru_cache(maxsize=32)
def _load_json_dict(code: str) -> dict[str, Any]:
    path = I18N_DIR / f"{code}.json"
    if not path.is_file():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}


def clear_i18n_cache() -> None:
    _load_json_dict.cache_clear()


def get_translations(code: str | None) -> dict[str, Any]:
    """Return merged dictionary (English fallback + selected language overrides)."""
    en_dict = _load_json_dict("en")
    norm = normalize_language(code)
    if norm == "en":
        return dict(en_dict)
    override = _load_json_dict(norm)
    merged = dict(en_dict)
    merged.update(override)
    return merged


def t(key: str, lang: str | None = None, default: str | None = None) -> str:
    if lang is None:
        try:
            lang = resolve_request_language()
        except RuntimeError:
            lang = "en"
    bundle = get_translations(lang)
    return str(bundle.get(key) or default or key)


def supported_languages_list() -> list[dict[str, Any]]:
    try:
        return list(current_app.config.get("SUPPORTED_LANGUAGES", []))
    except RuntimeError:
        return [{"code": k, "name": v, "native": v, "rtl": k in RTL_CODES} for k, v in LANGUAGE_NAMES.items()]
