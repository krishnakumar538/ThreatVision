"""Text chunking with overlap and metadata attachment for RAG ingestion."""
from __future__ import annotations

import re


def chunk_text(text: str, *, chunk_size: int = 700, overlap: int = 120) -> list[dict]:
    """Split text into overlapping character-bounded chunks on sentence/whitespace boundaries."""
    cleaned = re.sub(r"\s+", " ", (text or "").strip())
    if not cleaned:
        return []
    if chunk_size <= overlap:
        overlap = max(0, chunk_size // 4)

    chunks: list[dict] = []
    start = 0
    idx = 0
    n = len(cleaned)
    while start < n:
        end = min(n, start + chunk_size)
        if end < n:
            # Prefer breaking on a sentence boundary or space
            boundary = max(cleaned.rfind(". ", start, end), cleaned.rfind(" ", start, end))
            if boundary > start + chunk_size // 2:
                end = boundary + 1
        piece = cleaned[start:end].strip()
        if piece:
            chunks.append(
                {
                    "chunk_index": idx,
                    "content": piece,
                    "token_estimate": max(1, len(piece) // 4),
                }
            )
            idx += 1
        if end >= n:
            break
        start = max(start + 1, end - overlap)
    return chunks
