"""CSV export builder with spreadsheet formula-injection neutralization."""
from __future__ import annotations

import csv
import io
from typing import Any

_DANGEROUS_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _safe_csv_cell(value: Any) -> str:
    s = str(value if value is not None else "")
    if s and s[0] in _DANGEROUS_PREFIXES:
        return "'" + s
    return s


def build_csv_bytes(headers: list[str], rows: list[list[Any]]) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([_safe_csv_cell(h) for h in headers])
    for row in rows:
        writer.writerow([_safe_csv_cell(v) for v in row])
    return buf.getvalue().encode("utf-8-sig")
