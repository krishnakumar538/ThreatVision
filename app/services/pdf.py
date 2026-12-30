"""PDF report generation service using ReportLab (clean light SOC styling)."""
from __future__ import annotations

import io
from datetime import datetime, timezone
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.security.sanitizers import escape_html

PRIMARY_BLUE = colors.HexColor("#164E9B")
SLATE_DARK = colors.HexColor("#0F172A")
SLATE_MUTED = colors.HexColor("#64748B")
BORDER_LIGHT = colors.HexColor("#E2E8F0")
BG_SOFT = colors.HexColor("#F5F8FC")


def _styles():
    base = getSampleStyleSheet()
    return {
        "title": ParagraphStyle(
            "TVTitle",
            parent=base["Heading1"],
            fontSize=20,
            textColor=PRIMARY_BLUE,
            spaceAfter=6,
        ),
        "subtitle": ParagraphStyle(
            "TVSubtitle",
            parent=base["Normal"],
            fontSize=10,
            textColor=SLATE_MUTED,
            spaceAfter=14,
        ),
        "h2": ParagraphStyle(
            "TVH2",
            parent=base["Heading2"],
            fontSize=13,
            textColor=SLATE_DARK,
            spaceBefore=12,
            spaceAfter=6,
        ),
        "body": ParagraphStyle(
            "TVBody",
            parent=base["Normal"],
            fontSize=9.5,
            leading=13.5,
            textColor=SLATE_DARK,
            spaceAfter=6,
        ),
        "meta": ParagraphStyle(
            "TVMeta",
            parent=base["Normal"],
            fontSize=8.5,
            textColor=SLATE_MUTED,
            spaceAfter=8,
        ),
    }


def _safe_p(text: Any) -> str:
    return escape_html(str(text or ""))


def build_saved_reports_pdf(user_name: str, reports: list[dict[str, Any]]) -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=1.8 * cm,
        rightMargin=1.8 * cm,
        topMargin=1.8 * cm,
        bottomMargin=1.8 * cm,
        title="ThreatVision Saved Intelligence Reports",
    )
    st = _styles()
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    story = [
        Paragraph("ThreatVision: Saved Intelligence Reports", st["title"]),
        Paragraph(f"Prepared for: {_safe_p(user_name)} &nbsp;|&nbsp; Generated: {now_str} &nbsp;|&nbsp; Items: {len(reports)}", st["subtitle"]),
    ]

    if not reports:
        story.append(Paragraph("No saved reports matched the selected filters.", st["body"]))
    else:
        for idx, r in enumerate(reports, start=1):
            label = " [DEMO DATA]" if r.get("is_demo") else ""
            story.append(Paragraph(f"{idx}. {_safe_p(r.get('title'))}{label}", st["h2"]))
            meta = (
                f"Type: {_safe_p(r.get('item_type')).upper()} | "
                f"Severity: {_safe_p(r.get('severity')).upper()} | "
                f"Source: {_safe_p(r.get('source_name'))}"
            )
            story.append(Paragraph(meta, st["meta"]))
            if r.get("summary"):
                story.append(Paragraph(_safe_p(r.get("summary")), st["body"]))
            if r.get("notes"):
                story.append(Paragraph(f"<b>Analyst Notes:</b> {_safe_p(r.get('notes'))}", st["body"]))
            if r.get("source_url"):
                story.append(Paragraph(f"<b>Reference:</b> {_safe_p(r.get('source_url'))}", st["meta"]))
            story.append(Spacer(1, 6))

    doc.build(story)
    return buf.getvalue()


def build_analytics_pdf(stats: dict[str, Any], ai_summary: dict[str, Any] | None = None) -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=1.8 * cm,
        rightMargin=1.8 * cm,
        topMargin=1.8 * cm,
        bottomMargin=1.8 * cm,
        title="ThreatVision Analytics Intelligence Summary",
    )
    st = _styles()
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    story = [
        Paragraph("ThreatVision: Intelligence Analytics Summary", st["title"]),
        Paragraph(f"Generated: {now_str} &nbsp;|&nbsp; Scope: Defensive Verified &amp; Labeled Intelligence", st["subtitle"]),
    ]

    counts = stats.get("counts", {})
    table_data = [
        ["Metric", "Count"],
        ["Cyber News Articles", str(counts.get("news", 0))],
        ["Malware Family Profiles", str(counts.get("malware", 0))],
        ["Public Breach Reports", str(counts.get("breaches", 0))],
        ["CVE Records", str(counts.get("cves", 0))],
        ["CISA KEV Entries", str(counts.get("kev", 0))],
        ["Security Advisories", str(counts.get("advisories", 0))],
        ["Threat Actor Profiles", str(counts.get("actors", 0))],
    ]
    tbl = Table(table_data, colWidths=[11 * cm, 5 * cm])
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), PRIMARY_BLUE),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9.5),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, BG_SOFT]),
                ("GRID", (0, 0), (-1, -1), 0.5, BORDER_LIGHT),
                ("ALIGN", (1, 0), (1, -1), "RIGHT"),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(Paragraph("Database Intelligence Counts", st["h2"]))
    story.append(tbl)
    story.append(Spacer(1, 10))

    sev = stats.get("severity_distribution", {})
    sev_data = [
        ["Severity", "Count"],
        ["Critical", str(sev.get("critical", 0))],
        ["High", str(sev.get("high", 0))],
        ["Medium", str(sev.get("medium", 0))],
        ["Low", str(sev.get("low", 0))],
        ["Info", str(sev.get("info", 0))],
    ]
    sev_tbl = Table(sev_data, colWidths=[11 * cm, 5 * cm])
    sev_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), SLATE_DARK),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9.5),
                ("GRID", (0, 0), (-1, -1), 0.5, BORDER_LIGHT),
                ("ALIGN", (1, 0), (1, -1), "RIGHT"),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(Paragraph("Severity Distribution", st["h2"]))
    story.append(sev_tbl)

    anomalies = stats.get("anomalies", [])
    if anomalies:
        story.append(Paragraph("Statistical Baseline Checks (Trailing 30-day Z-score)", st["h2"]))
        for a in anomalies:
            story.append(Paragraph(f"- {_safe_p(a.get('label'))}: z={_safe_p(a.get('z_score'))} ({_safe_p(a.get('status'))})", st["body"]))

    if ai_summary:
        story.append(Paragraph("Sourced Facts", st["h2"]))
        story.append(Paragraph(_safe_p(ai_summary.get("sourced_facts", "")).replace("\n", "<br/>"), st["body"]))
        story.append(Paragraph("AI Explanation (Generated Interpretation)", st["h2"]))
        story.append(Paragraph(_safe_p(ai_summary.get("ai_explanation", "")).replace("\n", "<br/>"), st["body"]))

    doc.build(story)
    return buf.getvalue()
