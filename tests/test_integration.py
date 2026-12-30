"""Integration tests simulating external API failures (timeouts, 429, malformed JSON) & mocked AI provider."""
from __future__ import annotations

import httpx

from app.services.intel.feeds import fetch_live_cve
from app.services.intel.http_client import IntelFetchError, fetch_with_retry
from tests.conftest import login_client


def test_http_client_handles_timeout_and_429_and_malformed_json(app, monkeypatch):
    def raise_timeout(self, method, url, **kwargs):
        raise httpx.ReadTimeout("Simulated timeout")

    monkeypatch.setattr(httpx.Client, "request", raise_timeout)
    with app.app_context():
        try:
            fetch_with_retry("https://services.nvd.nist.gov/rest/json/cves/2.0", max_retries=1)
            assert False, "Should have raised IntelFetchError"
        except IntelFetchError as exc:
            assert "timed out" in str(exc).lower()

    def return_429(self, method, url, **kwargs):
        return httpx.Response(429, headers={"Retry-After": "0"}, request=httpx.Request(method, url))

    monkeypatch.setattr(httpx.Client, "request", return_429)
    with app.app_context():
        try:
            fetch_with_retry("https://services.nvd.nist.gov/rest/json/cves/2.0", max_retries=1)
            assert False, "Should have raised 429 IntelFetchError"
        except IntelFetchError as exc:
            assert exc.status_code == 429

    def return_bad_json(self, method, url, **kwargs):
        return httpx.Response(200, text="{not-json", request=httpx.Request(method, url))

    monkeypatch.setattr(httpx.Client, "request", return_bad_json)
    with app.app_context():
        try:
            fetch_with_retry("https://services.nvd.nist.gov/rest/json/cves/2.0", max_retries=1)
            assert False, "Should have raised malformed JSON error"
        except IntelFetchError as exc:
            assert "malformed json" in str(exc).lower()


def test_fetch_live_cve_degrades_gracefully(app, monkeypatch):
    def fail_req(*args, **kwargs):
        raise IntelFetchError("Upstream unavailable")

    monkeypatch.setattr("app.services.intel.feeds.fetch_with_retry", fail_req)
    with app.app_context():
        res = fetch_live_cve("CVE-2024-99999")
        assert res["cve_id"] == "CVE-2024-99999"
        assert len(res["errors"]) >= 1


def test_ai_chat_round_trip_with_mocked_provider(client, users, sample_intel, monkeypatch):
    def fake_provider(sys_prompt, messages):
        return {
            "text": "Sourced facts:\n- Gateway hardening advised by CISA [1].\n\nAI explanation:\nApply patches promptly and enforce MFA.",
            "tokens_used": 42,
            "provider": "mock_llm",
            "model": "mock-v1",
        }

    monkeypatch.setattr("app.services.ai.engine.call_ai_provider", fake_provider)
    csrf = login_client(client, "alice@threatvision.test", "StrongPass!2026")
    res = client.post(
        "/api/ai/chat",
        json={"message": "What did CISA advise about gateway hardening?", "module_context": "news"},
        headers={"X-CSRFToken": csrf},
    )
    assert res.status_code == 200
    assert res.json["provider"] == "mock_llm:mock-v1"
    assert res.json["tokens_used"] == 42
    assert len(res.json["citations"]) >= 1
    assert "Gateway hardening" in res.json["sourced_facts"]
