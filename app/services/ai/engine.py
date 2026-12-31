"""Central AI Intelligence Engine orchestrating RAG retrieval, guardrails, citations, and persistence."""
from __future__ import annotations

import uuid
from typing import Any

from app.extensions import db
from app.i18n.loader import LANGUAGE_NAMES, detect_message_language, normalize_language
from app.models.intel import (
    BreachReport,
    CVERecord,
    CyberNews,
    MalwareReport,
    SecurityAdvisory,
    ThreatActor,
)
from app.models.phishing import PhishingCheck
from app.models.workspace import ChatHistory
from app.rag.retrieval import retrieve_passages
from app.security.sanitizers import escape_html, extract_iocs_safe, redact_pii
from app.security.validators import strip_control_chars
from app.services.ai.guardrails import (
    audit_ai_request,
    build_prompt_messages,
    check_and_consume_quota,
)
from app.services.ai.knowledge import match_defensive_concepts
from app.services.ai.provider import AIProviderError, call_ai_provider
from app.services.intel.feeds import fetch_live_cve
from app.services.stats import get_analytics_data

# Brief multilingual framing note when external LLM is unconfigured
_NO_DATA_MSG = (
    "Verified information for this query is currently unavailable in the ThreatVision RAG index. "
    "No factual claims have been guessed or fabricated."
)


def _format_citations(passages: list[dict]) -> list[dict]:
    cits = []
    for idx, p in enumerate(passages, start=1):
        cits.append(
            {
                "index": idx,
                "title": p.get("title"),
                "source_name": p.get("source_name"),
                "source_url": p.get("source_url"),
                "source_type": p.get("source_type"),
                "trust_tier": p.get("trust_tier"),
                "retrieved_at": p.get("retrieved_at"),
            }
        )
    return cits


def _split_sections(raw_text: str, citations: list[dict], passages: list[dict]) -> tuple[str, str]:
    lower = raw_text.lower()
    if "ai explanation:" in lower and "sourced facts:" in lower:
        parts = raw_text.split("AI explanation:", 1) if "AI explanation:" in raw_text else raw_text.split("ai explanation:", 1)
        facts = parts[0].replace("Sourced facts:", "").replace("sourced facts:", "").strip()
        explanation = parts[1].strip() if len(parts) > 1 else ""
        return facts, explanation
    if passages:
        facts = "\n".join(
            f"- {p['title']}: {p['content'][:220].strip()} [{idx}]" for idx, p in enumerate(passages, start=1)
        )
        return facts, raw_text.strip()
    return _NO_DATA_MSG, raw_text.strip()


_GREETING_WORDS = {
    "hi", "hii", "hiii", "hello", "hey", "heyy", "yo", "hola", "namaste",
    "vanakkam", "good morning", "good afternoon", "good evening", "gm",
    "help", "who are you", "what can you do", "how are you", "thanks", "thank you", "bye",
}

_GREETING_REPLIES = {
    "en": "Hi! How do I help you today?\nAsk me about cyber news, CVEs, CISA KEV, malware families, phishing indicators, data breach defense, or dashboard statistics.",
    "ta": "வணக்கம்! இன்று நான் உங்களுக்கு எப்படி உதவ முடியும்?\nசைபர் செய்திகள், CVE, CISA KEV, தீம்பொருள், ஃபிஷிங் அல்லது ட্যাஷ்போர்டு புள்ளிவிவரங்கள் பற்றி கேளுங்கள்.",
    "hi": "नमस्ते! आज मैं आपकी कैसे मदद करूँ?\nआप मुझसे साइबर समाचार, CVE, CISA KEV, मैलवेयर, फ़िशिंग या डैशबोर्ड आँकड़ों के बारे में पूछ सकते हैं।",
    "te": "నమస్కారం! ఈరోజు నేను మీకు ఎలా సహాయం చేయగలను?",
    "ml": "നമസ്കാരം! ഇന്ന് ഞാൻ നിങ്ങളെ എങ്ങനെ സഹായിക്കാം?",
    "kn": "ನಮಸ್ಕಾರ! ಇಂದು ನಾನು ನಿಮಗೆ ಹೇಗೆ ಸಹಾಯ ಮಾಡಲಿ?",
    "bn": "নমস্কার! আজ আমি আপনাকে কীভাবে সাহায্য করতে পারি?",
    "mr": "नमस्कार! आज मी तुम्हाला कशी मदत करू?",
    "gu": "નમસ્તે! આજે હું તમને કેવી રીતે મદદ કરી શકું?",
    "pa": "ਸਤ ਸ੍ਰੀ ਅਕਾਲ! ਅੱਜ ਮੈਂ ਤੁਹਾਡੀ ਕਿਵੇਂ ਮਦਦ ਕਰਾਂ?",
    "fr": "Bonjour ! Comment puis-je vous aider aujourd'hui ?",
    "de": "Hallo! Wie kann ich Ihnen heute helfen?",
    "es": "¡Hola! ¿Cómo puedo ayudarte hoy?",
    "ar": "مرحباً! كيف يمكنني مساعدتك اليوم؟",
    "zh": "你好！今天我能如何帮助你？",
    "ja": "こんにちは！本日はどのようなご用件でしょうか？",
    "ko": "안녕하세요! 오늘 어떻게 도와드릴까요?",
}


def _greeting_reply(language: str) -> str:
    return _GREETING_REPLIES.get(normalize_language(language), _GREETING_REPLIES["en"])


def _match_greeting(query: str) -> bool:
    import re

    norm = re.sub(r"[^a-z\s]", "", (query or "").lower()).strip()
    if norm in _GREETING_WORDS:
        return True
    words = norm.split()
    return 1 <= len(words) <= 2 and words[0] in {"hi", "hii", "hello", "hey", "namaste", "vanakkam", "thanks"}


def _grounded_local_response(
    query: str,
    passages: list[dict],
    *,
    language: str,
    extra_title: str = "",
    extra_explanation: str = "",
) -> tuple[str, str, int]:
    """Deterministic grounded engine when no external LLM API key is configured.

    Uses verified RAG passages (is_demo=False) and curated official defensive reference
    guidance (CISA / NIST / MITRE / FIRST). Never guesses or fabricates live events.
    """
    lang_name = LANGUAGE_NAMES.get(language, "English")
    if not extra_explanation and _match_greeting(query):
        return (
            "ThreatVision AI is online and connected to the verified defensive threat intelligence corpus.",
            _greeting_reply(language),
            24,
        )

    concepts = match_defensive_concepts(f"{query} {extra_title}", max_hits=2)

    facts_lines = [
        f"[{idx}] ({p.get('source_name')}) {p.get('title')}: {p.get('content', '')[:280].strip()}"
        for idx, p in enumerate(passages, start=1)
    ]
    if not facts_lines and concepts:
        for idx, c in enumerate(concepts, start=1):
            facts_lines.append(f"[{idx}] ({c['source_name']}) {c['title']}: {c['facts']}")

    facts = "\n".join(facts_lines) if facts_lines else _NO_DATA_MSG

    if extra_explanation:
        explanation = extra_explanation
        if concepts and not passages:
            explanation += f"\n\nDefensive Checklist ({concepts[0]['title']}):\n{concepts[0]['guidance']}"
    elif concepts:
        explanation = (
            f"Generated defensive explanation ({lang_name}, ThreatVision Local Grounded AI):\n"
            + "\n\n".join(f"{c['title']}:\n{c['guidance']}" for c in concepts)
        )
    elif passages:
        explanation = (
            f"Generated defensive interpretation ({lang_name}, ThreatVision Local Grounded AI):\n"
            f"Found {len(passages)} verified source passage(s) matching '{extra_title or query[:80]}'. "
            "Review the cited official reports above, confirm whether affected technologies are present in your inventory, "
            "prioritize remediation using CVSS/KEV evidence, apply vendor patches, and enforce phishing-resistant MFA."
        )
    else:
        explanation = (
            f"No verified source passage or reference entry matched '{query[:80]}' in local grounded mode ({lang_name}). "
            "Try asking about ransomware, phishing, trojans, spyware, CVSS, CISA KEV, MITRE ATT&CK, data breaches, MFA, "
            "a synced news/advisory topic, or dashboard stats. Connect AI_PROVIDER + AI_API_KEY in .env for open-ended multilingual synthesis."
        )

    tokens_est = max(1, (len(facts) + len(explanation)) // 4)
    return facts, explanation, tokens_est


def _execute_ai_pipeline(
    *,
    user_id: int,
    query: str,
    module_context: str,
    language: str | None = None,
    passages: list[dict] | None = None,
    extra_context: str = "",
    extra_title: str = "",
    local_explanation: str = "",
) -> dict[str, Any]:
    allowed, used, limit = check_and_consume_quota(user_id)
    if not allowed:
        audit_ai_request(user_id, module_context, 0, "quota_exceeded", status="denied")
        return {
            "error": f"Daily AI quota reached ({used}/{limit}). Please try again tomorrow.",
            "status_code": 429,
        }

    detected = detect_message_language(query, default=normalize_language(language))
    target_lang = normalize_language(language or detected)
    retrieved = passages if passages is not None else retrieve_passages(query, top_k=5)
    citations = _format_citations(retrieved)

    sys_prompt, msgs = build_prompt_messages(
        query, retrieved, module_context=module_context, language=target_lang, extra_context=extra_context
    )

    provider_used = "local_grounded"
    provider_error = None
    tokens_used = 0
    try:
        llm_res = call_ai_provider(sys_prompt, msgs)
        sourced_facts, ai_explanation = _split_sections(llm_res["text"], citations, retrieved)
        tokens_used = int(llm_res.get("tokens_used", 0))
        provider_used = f"{llm_res.get('provider')}:{llm_res.get('model')}"
    except AIProviderError as exc:
        provider_error = str(exc)
        if not retrieved:
            concepts = match_defensive_concepts(f"{query} {extra_title}", max_hits=2)
            if concepts:
                citations = [
                    {
                        "index": idx,
                        "title": c["title"],
                        "source_name": c["source_name"],
                        "source_url": c["source_url"],
                        "source_type": "reference",
                        "trust_tier": 1,
                        "retrieved_at": None,
                    }
                    for idx, c in enumerate(concepts, start=1)
                ]
        sourced_facts, ai_explanation, tokens_used = _grounded_local_response(
            query, retrieved, language=target_lang, extra_title=extra_title, extra_explanation=local_explanation
        )

    audit_ai_request(user_id, module_context, tokens_used, provider_used, status="ok" if not provider_error else "degraded")

    return {
        "sourced_facts": escape_html(sourced_facts),
        "ai_explanation": escape_html(ai_explanation),
        "sourced_facts_raw": sourced_facts,
        "ai_explanation_raw": ai_explanation,
        "citations": citations,
        "language": target_lang,
        "language_name": LANGUAGE_NAMES.get(target_lang, "English"),
        "provider": provider_used,
        "provider_note": provider_error,
        "tokens_used": tokens_used,
        "grounded_passage_count": len(retrieved),
        "quota": {"used": used, "limit": limit},
    }


def handle_chat(
    *,
    user_id: int,
    message: str,
    conversation_id: str | None = None,
    module_context: str = "ai",
    language: str | None = None,
) -> dict[str, Any]:
    conv_id = (conversation_id or "").strip() or uuid.uuid4().hex
    clean_msg = strip_control_chars(message, 4000)
    detected_lang = normalize_language(language or detect_message_language(clean_msg, default="en"))

    # Add DB overview context when user asks about dashboard stats
    extra_ctx = ""
    stats_local_expl = ""
    if any(k in clean_msg.lower() for k in ("stat", "dashboard", "trend", "how many", "count", "summary", "overview")):
        stats = get_analytics_data(days=30, include_demo=False)
        c = stats["counts"]
        s = stats["severity_distribution"]
        extra_ctx = f"Verified DB counts (last 30d): {c}. Severity distribution: {s}."
        stats_local_expl = (
            f"Live ThreatVision Verified Database Summary (last 30 days, demo excluded):\n"
            f"- Cyber News articles: {c['news']}\n"
            f"- Security Advisories: {c['advisories']}\n"
            f"- CVE Records: {c['cves']} ({c['kev']} CISA KEV)\n"
            f"- Malware Profiles: {c['malware']}\n"
            f"- Breach Reports: {c['breaches']}\n"
            f"- Threat Actors: {c['actors']}\n"
            f"- Severity breakdown: Critical={s['critical']}, High={s['high']}, Medium={s['medium']}, Low={s['low']}, Info={s['info']}."
        )

    # Skip noisy RAG hits for pure greetings so users get an instant friendly reply (major & mini AI match)
    if _match_greeting(clean_msg):
        reply_text = _greeting_reply(detected_lang)
        res = _execute_ai_pipeline(
            user_id=user_id,
            query=clean_msg,
            module_context=module_context,
            language=detected_lang,
            passages=[],
            extra_context=extra_ctx,
            local_explanation=reply_text,
        )
        res["is_greeting"] = True
    else:
        res = _execute_ai_pipeline(
            user_id=user_id,
            query=clean_msg,
            module_context=module_context,
            language=detected_lang,
            extra_context=extra_ctx,
            local_explanation=stats_local_expl,
        )
        res["is_greeting"] = False
    if "error" in res:
        return res

    # Persist user message and assistant response scoped to user_id
    db.session.add(
        ChatHistory(
            user_id=user_id,
            conversation_id=conv_id,
            role="user",
            module_context=module_context,
            language=res["language"],
            content=clean_msg,
        )
    )
    combined = f"Sourced facts:\n{res['sourced_facts_raw']}\n\nAI explanation:\n{res['ai_explanation_raw']}"
    assistant_row = ChatHistory(
        user_id=user_id,
        conversation_id=conv_id,
        role="assistant",
        module_context=module_context,
        language=res["language"],
        content=combined,
        sourced_facts=res["sourced_facts_raw"],
        ai_explanation=res["ai_explanation_raw"],
        citations=res["citations"],
        provider=res["provider"],
        tokens_used=res["tokens_used"],
    )
    db.session.add(assistant_row)
    db.session.commit()

    return {
        "conversation_id": conv_id,
        "message_id": assistant_row.id,
        **res,
    }


def explain_record_by_id(*, user_id: int, module: str, record_id: int, language: str | None = None) -> dict[str, Any]:
    """'Explain with AI' action accepts a record ID ONLY (never arbitrary free text from module cards)."""
    mod = module.lower()
    passages: list[dict] = []
    extra_context = ""
    title = ""
    local_expl = ""

    if mod == "cves":
        rec = db.session.get(CVERecord, record_id)
        if not rec:
            return {"error": "CVE record not found.", "status_code": 404}
        live = fetch_live_cve(rec.cve_id)
        title = rec.cve_id
        kev_note = "Listed in CISA KEV (prioritize remediation)." if rec.is_kev else "Not currently marked in CISA KEV."
        extra_context = (
            f"CVE: {rec.cve_id}. CVSS {live.get('cvss_version') or rec.cvss_version}: "
            f"{live.get('cvss_score') or rec.cvss_score} ({live.get('cvss_vector') or rec.cvss_vector}). "
            f"{kev_note} Description: {live.get('description') or rec.description}. "
            f"Products: {', '.join(live.get('affected_products') or rec.affected_products or [])}."
        )
        if not rec.is_demo:
            passages.append({
                "title": rec.cve_id,
                "source_name": "NIST NVD / CVE.org",
                "source_url": rec.source_url or f"https://nvd.nist.gov/vuln/detail/{rec.cve_id}",
                "source_type": "cve",
                "trust_tier": 1,
                "content": (live.get("description") or rec.description or "")[:700],
            })
        local_expl = (
            f"Generated interpretation: {rec.cve_id} is rated {rec.severity.upper()} "
            f"(CVSS {rec.cvss_score if rec.cvss_score is not None else 'N/A'}). {kev_note} "
            "Validate whether listed CPE/affected products exist in your asset inventory and apply vendor patches or compensating controls."
        )
    elif mod == "news":
        rec = CyberNews.query.filter_by(id=record_id).filter(CyberNews.deleted_at.is_(None)).first()
        if not rec:
            return {"error": "News article not found.", "status_code": 404}
        title = rec.title
        if not rec.is_demo:
            passages.append({
                "title": rec.title,
                "source_name": rec.source_name,
                "source_url": rec.url,
                "source_type": "news",
                "trust_tier": rec.trust_tier or 2,
                "content": rec.summary[:700],
            })
        local_expl = f"Generated interpretation: This report from {rec.source_name} falls under '{rec.category}' ({rec.severity} severity). Assess organizational exposure against the linked source article."
    elif mod == "malware":
        rec = MalwareReport.query.filter_by(id=record_id).filter(MalwareReport.deleted_at.is_(None)).first()
        if not rec:
            return {"error": "Malware profile not found.", "status_code": 404}
        title = rec.name
        if not rec.is_demo:
            passages.append({
                "title": rec.name,
                "source_name": rec.source_name,
                "source_url": rec.source_url,
                "source_type": "malware",
                "trust_tier": 2,
                "content": f"{rec.description} {rec.behaviour_analysis}"[:700],
            })
        local_expl = (
            f"Family: {rec.name} | Category: {rec.category.upper()} | Severity: {rec.severity.upper()}\n"
            f"Overview: {rec.description}\n"
            f"Behaviour: {rec.behaviour_analysis or 'No behaviour notes recorded.'}\n"
            f"Target platforms: {', '.join(rec.target_platforms or ['Unspecified'])}\n"
            f"Target sectors: {', '.join(rec.target_sectors or ['Unspecified'])}\n"
            f"MITRE ATT&CK techniques: {', '.join(rec.mitre_techniques or ['None mapped'])}\n"
            f"Prevention controls: {rec.prevention_recommendations or 'Endpoint hardening, EDR monitoring, tested offline backups, and least privilege.'}"
        )
    elif mod == "breaches":
        rec = BreachReport.query.filter_by(id=record_id).filter(BreachReport.deleted_at.is_(None)).first()
        if not rec:
            return {"error": "Breach report not found.", "status_code": 404}
        title = rec.title
        if not rec.is_demo:
            passages.append({
                "title": f"{rec.organization}: {rec.title}",
                "source_name": rec.source_name,
                "source_url": rec.official_report_url,
                "source_type": "breach",
                "trust_tier": 2,
                "content": f"Categories: {', '.join(rec.affected_data_categories or [])}. {rec.description}"[:700],
            })
        local_expl = f"Generated interpretation: Affects data categories ({', '.join(rec.affected_data_categories or ['unspecified'])}). No stolen personal data is stored by ThreatVision. Recommend credential rotation, MFA review, and monitoring official notices."
    elif mod == "actors":
        rec = ThreatActor.query.filter_by(id=record_id).filter(ThreatActor.deleted_at.is_(None)).first()
        if not rec:
            return {"error": "Threat actor profile not found.", "status_code": 404}
        title = rec.name
        src_url = rec.official_sources[0].get("url") if rec.official_sources else None
        if not rec.is_demo:
            passages.append({
                "title": rec.name,
                "source_name": "MITRE ATT&CK / Public Reports",
                "source_url": src_url,
                "source_type": "actor",
                "trust_tier": 1,
                "content": f"{rec.description} Target sectors: {', '.join(rec.target_sectors or [])}."[:700],
            })
        local_expl = f"Generated interpretation: {rec.name} is documented defensively with target sectors including {', '.join(rec.target_sectors or ['multiple sectors'])}. Map associated MITRE ATT&CK techniques to detection engineering controls."
    elif mod == "advisories":
        rec = SecurityAdvisory.query.filter_by(id=record_id).filter(SecurityAdvisory.deleted_at.is_(None)).first()
        if not rec:
            return {"error": "Advisory not found.", "status_code": 404}
        title = rec.title
        if not rec.is_demo:
            passages.append({
                "title": rec.title,
                "source_name": rec.source_name,
                "source_url": rec.source_url,
                "source_type": "advisory",
                "trust_tier": 1,
                "content": f"{rec.summary} {rec.recommendations}"[:700],
            })
        local_expl = f"Generated interpretation: Issued by {rec.source_name} ({rec.severity.upper()}). Follow vendor and CSIRT remediation steps linked above."
    elif mod == "phishing":
        rec = PhishingCheck.query.filter_by(id=record_id, user_id=user_id).first()
        if not rec:
            return {"error": "Phishing check record not found.", "status_code": 404}
        title = rec.target_display
        extra_context = f"String heuristic score: {rec.heuristic_score}/100 ({rec.risk_level}). Indicators: {rec.indicators}. Reputation results: {rec.reputation_results}."
        local_expl = rec.safety_guidance or "Do not open untrusted links. Verify sender through an independent trusted channel."
    else:
        return {"error": "Unsupported module.", "status_code": 400}

    # Note clearly if record is demo data (excluded from factual RAG answers)
    if mod != "phishing" and getattr(rec, "is_demo", False):
        local_expl = "[Demo data record — excluded from verified factual answers.] " + local_expl

    rag_hits = retrieve_passages(title, top_k=3) if not passages else passages
    res = _execute_ai_pipeline(
        user_id=user_id,
        query=f"Provide a concise defensive explanation of {title}",
        module_context=mod,
        language=language,
        passages=rag_hits if not getattr(rec, "is_demo", False) else [],
        extra_context=extra_context,
        extra_title=title,
        local_explanation=local_expl,
    )
    if "error" not in res and mod != "phishing" and getattr(rec, "is_demo", False):
        res["is_demo_record"] = True
    return res


def analyze_threat_report_text(*, user_id: int, report_text: str, filename: str = "pasted_text", language: str | None = None) -> dict[str, Any]:
    redacted, redaction_count = redact_pii(strip_control_chars(report_text, 20000))
    iocs = extract_iocs_safe(redacted)
    rag_passages = retrieve_passages(
        " ".join(iocs.get("cves", [])[:4]) or redacted[:240],
        top_k=4,
    )
    local_expl = (
        f"Generated defensive summary of imported report '{filename}' ({redaction_count} PII item(s) redacted prior to analysis). "
        f"Extracted {len(iocs['cves'])} CVE ID(s), {len(iocs['ipv4'])} defanged IP(s), {len(iocs['domains'])} defanged domain(s), "
        f"and {len(iocs['sha256']) + len(iocs['sha1']) + len(iocs['md5'])} hash(es). "
        "All indicators are provided strictly for defensive blocking/search and are never resolved or contacted."
    )
    res = _execute_ai_pipeline(
        user_id=user_id,
        query=f"Analyze threat report {filename} defensively: summarize severity, key indicators, and recommendations.",
        module_context="ai_threat_analysis",
        language=language,
        passages=rag_passages,
        extra_context=redacted[:6000],
        extra_title=filename,
        local_explanation=local_expl,
    )
    if "error" in res:
        return res
    return {
        **res,
        "iocs": iocs,
        "pii_redacted_count": redaction_count,
        "filename": filename,
    }
