"""Input validation, control-character stripping, and shared schema helpers."""
from __future__ import annotations

import re
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")

VALID_SEVERITIES = {"critical", "high", "medium", "low", "info"}
VALID_ROLES = {"user", "analyst", "admin"}
VALID_THEMES = {"light", "dark"}
VALID_ITEM_TYPES = {"news", "cve", "malware", "breach", "advisory", "actor"}
VALID_MODULES = {
    "overview",
    "map",
    "news",
    "malware",
    "breaches",
    "cves",
    "actors",
    "phishing",
    "analytics",
    "ai",
    "notifications",
    "reports",
    "settings",
    "profile",
}


def strip_control_chars(value: str, max_length: int | None = None) -> str:
    if not isinstance(value, str):
        return ""
    cleaned = CONTROL_CHARS_RE.sub("", value).strip()
    if max_length is not None and len(cleaned) > max_length:
        cleaned = cleaned[:max_length]
    return cleaned


def is_valid_cve_id(value: str) -> bool:
    return bool(CVE_ID_RE.match((value or "").strip()))


def normalize_cve_id(value: str) -> str:
    return (value or "").strip().upper()


def is_valid_email(value: str) -> bool:
    v = (value or "").strip()
    return 3 <= len(v) <= 254 and bool(EMAIL_RE.match(v))


def validate_password_strength(password: str) -> tuple[bool, str]:
    if not isinstance(password, str) or len(password) < 10:
        return False, "Password must be at least 10 characters long."
    if len(password) > 128:
        return False, "Password must not exceed 128 characters."
    if not re.search(r"[a-z]", password):
        return False, "Password must include at least one lowercase letter."
    if not re.search(r"[A-Z]", password):
        return False, "Password must include at least one uppercase letter."
    if not re.search(r"\d", password):
        return False, "Password must include at least one number."
    return True, ""


def severity_from_cvss(score: float | None) -> str:
    if score is None:
        return "info"
    try:
        s = float(score)
    except (TypeError, ValueError):
        return "info"
    if s >= 9.0:
        return "critical"
    if s >= 7.0:
        return "high"
    if s >= 4.0:
        return "medium"
    if s > 0.0:
        return "low"
    return "info"


def safe_int(value: Any, default: int = 0, min_val: int | None = None, max_val: int | None = None) -> int:
    try:
        n = int(value)
    except (TypeError, ValueError):
        return default
    if min_val is not None:
        n = max(min_val, n)
    if max_val is not None:
        n = min(max_val, n)
    return n


def validate_pagination(args: dict[str, Any], max_per_page: int = 50) -> tuple[int, int]:
    page = safe_int(args.get("page", 1), default=1, min_val=1, max_val=10000)
    per_page = safe_int(args.get("per_page", 15), default=15, min_val=1, max_val=max_per_page)
    return page, per_page


class StrictModel(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="ignore")


class RegisterSchema(StrictModel):
    full_name: str = Field(min_length=2, max_length=160)
    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=10, max_length=128)

    @field_validator("email")
    @classmethod
    def check_email(cls, v: str) -> str:
        low = v.lower()
        if not is_valid_email(low):
            raise ValueError("Invalid email address.")
        return low


class LoginSchema(StrictModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=128)
    remember: bool = False


class AIChatSchema(StrictModel):
    message: str = Field(min_length=1, max_length=4000)
    conversation_id: str | None = Field(default=None, max_length=64)
    module_context: str = Field(default="ai", max_length=40)
    language: str | None = Field(default=None, max_length=12)

    @field_validator("message")
    @classmethod
    def clean_msg(cls, v: str) -> str:
        cleaned = strip_control_chars(v, 4000)
        if not cleaned:
            raise ValueError("Message cannot be empty.")
        return cleaned

    @field_validator("module_context")
    @classmethod
    def check_mod(cls, v: str) -> str:
        low = v.lower()
        return low if low in VALID_MODULES else "ai"


class AIExplainSchema(StrictModel):
    module: str = Field(max_length=40)
    record_id: int = Field(gt=0)
    language: str | None = Field(default=None, max_length=12)

    @field_validator("module")
    @classmethod
    def check_mod(cls, v: str) -> str:
        low = v.lower()
        if low not in {"news", "malware", "breaches", "cves", "actors", "advisories", "phishing"}:
            raise ValueError("Unsupported module for AI explanation.")
        return low


class PhishingCheckSchema(StrictModel):
    input_type: str = Field(default="url", max_length=20)
    content: str = Field(min_length=3, max_length=15000)

    @field_validator("input_type")
    @classmethod
    def check_type(cls, v: str) -> str:
        low = v.lower()
        if low not in {"url", "email"}:
            raise ValueError("input_type must be 'url' or 'email'.")
        return low


class SaveReportSchema(StrictModel):
    item_type: str
    item_id: int = Field(gt=0)
    collection_id: int | None = Field(default=None, gt=0)
    notes: str = Field(default="", max_length=2000)

    @field_validator("item_type")
    @classmethod
    def check_type(cls, v: str) -> str:
        low = v.lower()
        if low not in VALID_ITEM_TYPES:
            raise ValueError("Unsupported item type.")
        return low
