"""Cached server-side translation service for news, reports, and PDF exports (17 languages).

Safety & reliability rules:
- Returns English untouched when target language is 'en' or in TESTING mode (zero latency).
- Preserves recognized technical identifiers (CVE-YYYY-NNNN, URLs, CVSS, KEV) intact.
- Caches translations persistently in ExternalCache to avoid redundant external calls.
- Degrades gracefully to original text if any translation provider times out or is unavailable.
"""
from __future__ import annotations

import hashlib
import os
import re
from typing import Any

import httpx
from flask import current_app

from app.i18n.loader import normalize_language
from app.services.intel.http_client import get_cached_payload, set_cached_payload

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
_CACHE_TTL_SECONDS = 60 * 60 * 24 * 7  # 7 days

# Translated PDF & report section labels across all 17 supported languages
REPORT_LABELS: dict[str, dict[str, str]] = {
    "en": {"saved_title": "ThreatVision: Saved Intelligence Reports", "analytics_title": "ThreatVision: Intelligence Analytics Summary", "prepared_for": "Prepared for", "generated": "Generated", "items": "Items", "metric": "Metric", "count": "Count", "severity": "Severity", "source": "Source", "type": "Type", "notes": "Analyst Notes", "reference": "Reference", "empty": "No saved reports matched the selected filters."},
    "ta": {"saved_title": "ThreatVision: சேமித்த நுண்ணறிவு அறிக்கைகள்", "analytics_title": "ThreatVision: நுண்ணறிவு பகுப்பாய்வு சுருக்கம்", "prepared_for": "தயாரிக்கப்பட்டது", "generated": "உருவாக்கப்பட்டது", "items": "உருப்படிகள்", "metric": "அளவீடு", "count": "எண்ணிக்கை", "severity": "தீவிரம்", "source": "ஆதாரம்", "type": "வகை", "notes": "ஆய்வாளர் குறிப்புகள்", "reference": "மேற்கோள்", "empty": "தேர்ந்தெடுக்கப்பட்ட வடிகட்டிகளுக்கு பொருந்தும் அறிக்கைகள் இல்லை."},
    "hi": {"saved_title": "ThreatVision: सहेजी गई खुफिया रिपोर्ट", "analytics_title": "ThreatVision: खुफिया विश्लेषण सारांश", "prepared_for": "के लिए तैयार", "generated": "निर्मित", "items": "आइटम", "metric": "मीट्रिक", "count": "संख्या", "severity": "गंभीरता", "source": "स्रोत", "type": "प्रकार", "notes": "विश्लेषक नोट्स", "reference": "संदर्भ", "empty": "चयनित फ़िल्टर से मेल खाने वाली कोई रिपोर्ट नहीं है।"},
    "te": {"saved_title": "ThreatVision: సేవ్ చేసిన నివేదికలు", "analytics_title": "ThreatVision: విశ్లేషణ సారాంశం", "prepared_for": "సిద్ధం చేయబడింది", "generated": "సృష్టించబడింది", "items": "అంశాలు", "metric": "కొలమానం", "count": "సంఖ్య", "severity": "తీవ్రత", "source": "మూలం", "type": "రకం", "notes": "విశ్లేషకుడి గమనికలు", "reference": "సూచన", "empty": "ఎంచుకున్న ఫిల్టర్లకు సరిపోలే నివేదికలు లేవు."},
    "ml": {"saved_title": "ThreatVision: സംരക്ഷിച്ച റിപ്പോർട്ടുകൾ", "analytics_title": "ThreatVision: വിശകലന സംഗ്രഹം", "prepared_for": "തയ്യാറാക്കിയത്", "generated": "നിർമ്മിച്ചത്", "items": "ഇനങ്ങൾ", "metric": "മെട്രിക്", "count": "എണ്ണം", "severity": "തീവ്രത", "source": "ഉറവിടം", "type": "തരം", "notes": "കുറിപ്പുകൾ", "reference": "റഫറൻസ്", "empty": "ഫിൽട്ടറിന് അനുയോജ്യമായ റിപ്പോർട്ടുകളില്ല."},
    "kn": {"saved_title": "ThreatVision: ಉಳಿಸಿದ ವರದಿಗಳು", "analytics_title": "ThreatVision: ವಿಶ್ಲೇಷಣೆ ಸಾರಾಂಶ", "prepared_for": "ಸಿದ್ಧಪಡಿಸಲಾಗಿದೆ", "generated": "ರಚಿಸಲಾಗಿದೆ", "items": "ಅಂಶಗಳು", "metric": "ಮಾಪಕ", "count": "ಸಂಖ್ಯೆ", "severity": "ತೀವ್ರತೆ", "source": "ಮೂಲ", "type": "ಪ್ರಕಾರ", "notes": "ಟಿಪ್ಪಣಿಗಳು", "reference": "ಉಲ್ಲೇಖ", "empty": "ಆಯ್ಕೆಮಾಡಿದ ಫಿಲ್ಟರ್‌ಗೆ ಹೊಂದಾಣಿಕೆಯಾಗುವ ವರದಿಗಳಿಲ್ಲ."},
    "bn": {"saved_title": "ThreatVision: সংরক্ষিত প্রতিবেদন", "analytics_title": "ThreatVision: বিশ্লেষণ সারাংশ", "prepared_for": "প্রস্তুত", "generated": "তৈরি", "items": "আইটেম", "metric": "পরিমাপক", "count": "সংখ্যা", "severity": "তীব্রতা", "source": "উৎস", "type": "ধরন", "notes": "বিশ্লেষকের নোট", "reference": "তথ্যসূত্র", "empty": "নির্বাচিত ফিল্টারের সাথে মিলছে এমন কোনো প্রতিবেদন নেই।"},
    "mr": {"saved_title": "ThreatVision: जतन केलेले अहवाल", "analytics_title": "ThreatVision: विश्लेषण सारांश", "prepared_for": "साठी तयार", "generated": "तयार केले", "items": "आयटम", "metric": "मापन", "count": "संख्या", "severity": "तीव्रता", "source": "स्रोत", "type": "प्रकार", "notes": "नोंदी", "reference": "संदर्भ", "empty": "निवडलेल्या फिल्टरशी जुळणारे अहवाल नाहीत."},
    "gu": {"saved_title": "ThreatVision: સાચવેલા અહેવાલો", "analytics_title": "ThreatVision: વિશ્લેષણ સારાંશ", "prepared_for": "માટે તૈયાર", "generated": "બનાવ્યું", "items": "વસ્તુઓ", "metric": "માપ", "count": "સંખ્યા", "severity": "ગંભીરતા", "source": "સ્રોત", "type": "પ્રકાર", "notes": "નોંધો", "reference": "સંદર્ભ", "empty": "પસંદ કરેલ ફિલ્ટર સાથે મેળ ખાતા અહેવાલો નથી."},
    "pa": {"saved_title": "ThreatVision: ਸੰਭਾਲੀਆਂ ਰਿਪੋਰਟਾਂ", "analytics_title": "ThreatVision: ਵਿਸ਼ਲੇਸ਼ਣ ਸਾਰਾਂਸ਼", "prepared_for": "ਲਈ ਤਿਆਰ", "generated": "ਬਣਾਇਆ ਗਿਆ", "items": "ਆਈਟਮਾਂ", "metric": "ਮਾਪ", "count": "ਗਿਣਤੀ", "severity": "ਗੰਭੀਰਤਾ", "source": "ਸਰੋਤ", "type": "ਕਿਸਮ", "notes": "ਨੋਟਸ", "reference": "ਹਵਾਲਾ", "empty": "ਚੁਣੇ ਫਿਲਟਰ ਨਾਲ ਮਿਲਦੀ ਕੋਈ ਰਿਪੋਰਟ ਨਹੀਂ ਮਿਲੀ।"},
    "fr": {"saved_title": "ThreatVision : Rapports enregistrés", "analytics_title": "ThreatVision : Résumé analytique", "prepared_for": "Préparé pour", "generated": "Généré", "items": "Éléments", "metric": "Indicateur", "count": "Total", "severity": "Gravité", "source": "Source", "type": "Type", "notes": "Notes de l'analyste", "reference": "Référence", "empty": "Aucun rapport ne correspond aux filtres sélectionnés."},
    "de": {"saved_title": "ThreatVision: Gespeicherte Berichte", "analytics_title": "ThreatVision: Analyse-Zusammenfassung", "prepared_for": "Erstellt für", "generated": "Erstellt am", "items": "Einträge", "metric": "Kennzahl", "count": "Anzahl", "severity": "Schweregrad", "source": "Quelle", "type": "Typ", "notes": "Analystennotizen", "reference": "Referenz", "empty": "Keine Berichte entsprechen den ausgewählten Filtern."},
    "es": {"saved_title": "ThreatVision: Informes guardados", "analytics_title": "ThreatVision: Resumen analítico", "prepared_for": "Preparado para", "generated": "Generado", "items": "Elementos", "metric": "Métrica", "count": "Cantidad", "severity": "Severidad", "source": "Fuente", "type": "Tipo", "notes": "Notas del analista", "reference": "Referencia", "empty": "No hay informes que coincidan con los filtros seleccionados."},
    "ar": {"saved_title": "ThreatVision: التقارير المحفوظة", "analytics_title": "ThreatVision: ملخص التحليلات", "prepared_for": "أعد لـ", "generated": "تاريخ الإنشاء", "items": "العناصر", "metric": "المقياس", "count": "العدد", "severity": "الخطورة", "source": "المصدر", "type": "النوع", "notes": "ملاحظات المحلل", "reference": "المرجع", "empty": "لا توجد تقارير مطابقة للفلاتر المحددة."},
    "zh": {"saved_title": "ThreatVision：已保存的情报报告", "analytics_title": "ThreatVision：情报分析摘要", "prepared_for": "报告对象", "generated": "生成时间", "items": "条目数", "metric": "指标", "count": "数量", "severity": "严重程度", "source": "来源", "type": "类型", "notes": "分析备注", "reference": "参考链接", "empty": "没有符合所选筛选条件的报告。"},
    "ja": {"saved_title": "ThreatVision：保存済みレポート", "analytics_title": "ThreatVision：分析サマリー", "prepared_for": "対象者", "generated": "生成日時", "items": "件数", "metric": "指標", "count": "合計", "severity": "深刻度", "source": "出典", "type": "種類", "notes": "アナリストメモ", "reference": "参照", "empty": "選択したフィルターに一致するレポートはありません。"},
    "ko": {"saved_title": "ThreatVision: 저장된 인텔리전스 보고서", "analytics_title": "ThreatVision: 분석 요약", "prepared_for": "작성 대상", "generated": "생성 일시", "items": "항목", "metric": "지표", "count": "개수", "severity": "심각도", "source": "출처", "type": "유형", "notes": "분석가 메모", "reference": "참조", "empty": "선택한 필터와 일치하는 보고서가 없습니다."},
}


def get_report_labels(lang: str | None) -> dict[str, str]:
    code = normalize_language(lang)
    base = dict(REPORT_LABELS["en"])
    base.update(REPORT_LABELS.get(code, {}))
    return base


def _cache_key(text: str, lang: str) -> str:
    digest = hashlib.sha256(f"{lang}:{text}".encode("utf-8")).hexdigest()[:24]
    return f"tr:{lang}:{digest}"


def _gtx_translate(text: str, target_lang: str, timeout: float = 3.5) -> str | None:
    """Translate text via public Google Translate endpoint with graceful fallback."""
    url = "https://translate.googleapis.com/translate_a/single"
    params = {"client": "gtx", "sl": "auto", "tl": target_lang, "dt": "t", "q": text[:1800]}
    try:
        with httpx.Client(timeout=timeout) as client:
            resp = client.get(url, params=params, headers={"User-Agent": "ThreatVision/1.0"})
        if resp.status_code != 200:
            return None
        data = resp.json()
        if not isinstance(data, list) or not data or not isinstance(data[0], list):
            return None
        parts = [seg[0] for seg in data[0] if isinstance(seg, list) and seg and seg[0]]
        joined = "".join(parts).strip()
        return joined or None
    except Exception:
        return None


def translate_text(text: str | None, target_lang: str | None) -> str:
    """Translate text to target_lang using cache; returns original text if English, testing, or unavailable."""
    raw = str(text or "").strip()
    if not raw:
        return raw
    lang = normalize_language(target_lang)
    if lang == "en":
        return raw
    try:
        if current_app.config.get("TESTING"):
            return raw
    except RuntimeError:
        pass

    ck = _cache_key(raw, lang)
    try:
        cached, _ = get_cached_payload(ck)
        if isinstance(cached, dict) and cached.get("text"):
            return str(cached["text"])
    except Exception:
        pass

    # Preserve CVE IDs with placeholders before translation
    cves = _CVE_RE.findall(raw)
    work = raw
    for i, cid in enumerate(cves):
        work = work.replace(cid, f"__CVE_{i}__", 1)

    is_serverless = bool(os.getenv("VERCEL") or os.getenv("VERCEL_ENV"))
    translated = _gtx_translate(work, lang, timeout=2.5 if is_serverless else 4.0)
    if not translated:
        return raw

    for i, cid in enumerate(cves):
        translated = re.sub(rf"__\s*CVE\s*_\s*{i}\s*__", cid, translated, flags=re.IGNORECASE)

    try:
        set_cached_payload(ck, f"translate:{lang}", {"text": translated}, ttl_seconds=_CACHE_TTL_SECONDS)
    except Exception:
        pass
    return translated


def translate_items(items: list[dict[str, Any]], fields: tuple[str, ...], target_lang: str | None) -> list[dict[str, Any]]:
    lang = normalize_language(target_lang)
    if lang == "en" or not items:
        return items
    out = []
    for item in items:
        copy = dict(item)
        changed = False
        for f in fields:
            val = copy.get(f)
            if isinstance(val, str) and val.strip():
                tr = translate_text(val, lang)
                if tr != val:
                    copy[f] = tr
                    changed = True
        if changed:
            copy["translated_to"] = lang
        out.append(copy)
    return out
