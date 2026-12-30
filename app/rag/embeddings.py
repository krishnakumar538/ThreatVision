"""Embedding generation (deterministic local hashed-ngram vectors in dev; optional API in prod)."""
from __future__ import annotations

import hashlib
import math
import re

from flask import current_app

EMBED_DIM = 128
_TOKEN_RE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9\-_.]{1,}")


def local_embed_text(text: str, dim: int = EMBED_DIM) -> list[float]:
    """Deterministic L2-normalized feature-hashed vector (no external API needed for SQLite dev)."""
    vec = [0.0] * dim
    tokens = _TOKEN_RE.findall((text or "").lower())
    if not tokens:
        return vec
    for tok in tokens:
        h = int(hashlib.blake2b(tok.encode("utf-8"), digest_size=8).hexdigest(), 16)
        idx = h % dim
        sign = 1.0 if ((h >> 8) & 1) == 0 else -1.0
        vec[idx] += sign
        # Also include simple prefix weight for CVE/family matching
        if tok.startswith("cve-") or len(tok) >= 6:
            h2 = int(hashlib.blake2b((tok[:6] + ":p").encode("utf-8"), digest_size=8).hexdigest(), 16)
            vec[h2 % dim] += 0.5 * sign
    norm = math.sqrt(sum(v * v for v in vec))
    if norm > 0:
        vec = [round(v / norm, 6) for v in vec]
    return vec


def embed_text(text: str) -> list[float]:
    provider = "local"
    try:
        provider = current_app.config.get("EMBEDDING_PROVIDER", "local")
    except RuntimeError:
        pass
    if provider == "openai" and current_app.config.get("EMBEDDING_API_KEY"):
        # Uses OpenAI embeddings endpoint via httpx if configured; falls back cleanly to local vector
        try:
            import httpx

            resp = httpx.post(
                "https://api.openai.com/v1/embeddings",
                headers={"Authorization": f"Bearer {current_app.config['EMBEDDING_API_KEY']}"},
                json={"model": current_app.config.get("EMBEDDING_MODEL", "text-embedding-3-small"), "input": (text or "")[:6000]},
                timeout=12.0,
            )
            resp.raise_for_status()
            data = resp.json().get("data") or []
            if data and isinstance(data[0].get("embedding"), list):
                return data[0]["embedding"]
        except Exception:
            pass
    return local_embed_text(text)


def cosine_similarity(a: list[float], b: list[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return dot / (na * nb)
