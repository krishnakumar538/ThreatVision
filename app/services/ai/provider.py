"""Provider-agnostic server-side AI client (OpenAI, Gemini, Anthropic, OpenAI-compatible, or none)."""
from __future__ import annotations

from typing import Any

import httpx
from flask import current_app


class AIProviderError(RuntimeError):
    """Raised when a configured external AI provider fails."""


def call_ai_provider(system_prompt: str, messages: list[dict[str, str]]) -> dict[str, Any]:
    """Call configured AI provider using server-side env keys only. Never called from browser."""
    provider = (current_app.config.get("AI_PROVIDER") or "none").lower().strip()
    api_key = (current_app.config.get("AI_API_KEY") or "").strip()
    model = (current_app.config.get("AI_MODEL") or "").strip()
    base_url = (current_app.config.get("AI_BASE_URL") or "").strip()
    timeout = float(current_app.config.get("AI_TIMEOUT_SECONDS", 25))

    if provider == "none" or not api_key:
        raise AIProviderError("External AI provider is not configured (set AI_PROVIDER and AI_API_KEY in .env).")

    try:
        with httpx.Client(timeout=timeout) as client:
            if provider in {"openai", "openai_compatible"}:
                url = (base_url.rstrip("/") if base_url else "https://api.openai.com/v1") + "/chat/completions"
                payload = {
                    "model": model or "gpt-4o-mini",
                    "messages": [{"role": "system", "content": system_prompt}, *messages],
                    "temperature": 0.2,
                }
                resp = client.post(url, headers={"Authorization": f"Bearer {api_key}"}, json=payload)
                resp.raise_for_status()
                data = resp.json()
                text = data["choices"][0]["message"]["content"]
                tokens = int((data.get("usage") or {}).get("total_tokens", 0))
                return {"text": text, "tokens_used": tokens, "provider": provider, "model": payload["model"]}

            if provider == "gemini":
                mdl = model or "gemini-2.0-flash"
                url = f"https://generativelanguage.googleapis.com/v1beta/models/{mdl}:generateContent"
                combined = system_prompt + "\n\n" + "\n".join(m["content"] for m in messages)
                resp = client.post(
                    url,
                    params={"key": api_key},
                    json={"contents": [{"parts": [{"text": combined}]}], "generationConfig": {"temperature": 0.2}},
                )
                resp.raise_for_status()
                data = resp.json()
                cands = data.get("candidates") or []
                parts = ((cands[0].get("content") or {}).get("parts") or []) if cands else []
                text = parts[0].get("text", "") if parts else ""
                tokens = int((data.get("usageMetadata") or {}).get("totalTokenCount", 0))
                return {"text": text, "tokens_used": tokens, "provider": "gemini", "model": mdl}

            if provider == "anthropic":
                mdl = model or "claude-3-5-sonnet-latest"
                resp = client.post(
                    "https://api.anthropic.com/v1/messages",
                    headers={
                        "x-api-key": api_key,
                        "anthropic-version": "2023-06-01",
                        "content-type": "application/json",
                    },
                    json={
                        "model": mdl,
                        "max_tokens": 1024,
                        "system": system_prompt,
                        "messages": messages,
                    },
                )
                resp.raise_for_status()
                data = resp.json()
                blocks = data.get("content") or []
                text = blocks[0].get("text", "") if blocks else ""
                usage = data.get("usage") or {}
                tokens = int(usage.get("input_tokens", 0)) + int(usage.get("output_tokens", 0))
                return {"text": text, "tokens_used": tokens, "provider": "anthropic", "model": mdl}

    except (httpx.HTTPError, KeyError, IndexError, ValueError) as exc:
        raise AIProviderError(f"AI provider '{provider}' failed: {type(exc).__name__}") from exc

    raise AIProviderError(f"Unsupported AI_PROVIDER '{provider}'.")
