"""Safe document text extraction for AI Threat Analysis (PDF, DOCX, TXT, HTML)."""
from __future__ import annotations

import io
from pathlib import Path

from app.security.sanitizers import sanitize_plain_text

ALLOWED_DOC_EXTS = {".pdf", ".docx", ".txt", ".html", ".htm"}


def extract_document_text(filename: str, raw_bytes: bytes, max_chars: int = 20000) -> str:
    ext = Path(filename or "").suffix.lower()
    if ext not in ALLOWED_DOC_EXTS:
        raise ValueError(f"Unsupported file type '{ext}'. Allowed: PDF, DOCX, TXT, HTML.")
    if not raw_bytes:
        raise ValueError("Uploaded file is empty.")

    text = ""
    if ext in {".txt", ".html", ".htm"}:
        decoded = raw_bytes.decode("utf-8", errors="ignore")
        text = sanitize_plain_text(decoded)
    elif ext == ".pdf":
        from pypdf import PdfReader

        reader = PdfReader(io.BytesIO(raw_bytes))
        pages = []
        for page in reader.pages[:25]:
            pages.append(page.extract_text() or "")
        text = sanitize_plain_text("\n".join(pages))
    elif ext == ".docx":
        import docx

        document = docx.Document(io.BytesIO(raw_bytes))
        text = sanitize_plain_text("\n".join(p.text for p in document.paragraphs))

    return text[:max_chars].strip()
