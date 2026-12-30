# ThreatVision: Global Threat Intelligence

Defensive cybersecurity threat intelligence platform with an integrated RAG-grounded AI engine, interactive Three.js 3D threat globe, Chart.js analytics, Socket.IO real-time updates, and 17-language UI/AI support (including RTL Arabic).

## Scope & Safety Guarantees
- **Defensive intelligence only**: no offensive tools, exploitation steps, scanning, or sample downloads.
- **No stolen personal data**: breach reports store affected data categories only.
- **Safe URL handling**: phishing URLs are inspected strictly as strings and through configured reputation APIs (`no result from source` is never reported as `safe`).
- **Demo vs. Verified separation**: demo records are clearly badged `Demo data`, excluded from AI factual RAG answers, and `seed_demo.py` refuses to run when `APP_ENV=production`.
- **Prompt-injection & PII defenses**: untrusted text is wrapped in `<UNTRUSTED_DATA>` blocks, detectable PII is redacted before calling external LLMs, and model outputs are HTML-escaped.

## Architecture
- **Backend**: Python 3.12+, Flask (15 blueprints), SQLAlchemy ORM (SQLite dev / PostgreSQL + pgvector prod), Flask-Migrate, Flask-Login, Flask-WTF (CSRF), Flask-Limiter, Flask-Mail, Flask-SocketIO, APScheduler, Authlib (Google OAuth 2.0/OIDC), Argon2, ReportLab (PDF), Bleach, httpx (retry/backoff), Pydantic v2.
- **Frontend**: HTML5, CSS3 (glassmorphic light-default SOC theme + dark mode), vanilla JS ES modules (one per module page), Three.js (3D globe), Chart.js (analytics), Fetch API, Socket.IO client.
- **AI / RAG**: Provider-agnostic server-side AI client (`openai`, `gemini`, `anthropic`, `openai_compatible`, or grounded local fallback when `AI_PROVIDER=none`) with hybrid keyword + vector retrieval and numbered citations.

## Local Development Setup
```bash
cd threatvision
python -m venv .venv
# Windows: .venv\Scripts\activate   |   Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
python seed_demo.py
python app.py
# Or using Flask CLI:
flask --app app:create_app db upgrade
flask --app app:create_app run --port 5000
```
Open `http://127.0.0.1:5000` and sign in with the dev admin account printed by `seed_demo.py` (`admin@threatvision.local` / `ThreatVision!2026`), or register a new account.

## Production Deployment (Docker + PostgreSQL + pgvector + Redis)
```bash
cp .env.example .env
# Set APP_ENV=production, strong SECRET_KEY, POSTGRES_PASSWORD, AI_PROVIDER/AI_API_KEY, OAuth & SMTP keys
docker compose up --build -d
```

## Testing
```bash
pytest -v
```
Playwright E2E tests live in `tests/test_e2e_playwright.py` and run once browsers are installed (`playwright install chromium && pytest tests/test_e2e_playwright.py`).

## Deliverables & Verification Checklist
1. Every sidebar item routes to its own independent blueprint, template, REST API, and ES module JS file.
2. Auth: Argon2 hashing, Google OAuth 2.0 / OIDC (Authlib), email verification tokens, single-use password reset tokens, active session listing & revocation, cascading account deletion.
3. All 17 languages (`en, ta, hi, te, ml, kn, bn, mr, gu, pa, fr, de, es, ar, zh, ja, ko`) with RTL (`dir="rtl"`) for Arabic and AI output language instruction.
4. Hourly news refresh via APScheduler + Socket.IO `new_article` live pushes; manual rate-limited sync buttons.
5. Exports: CSV (formula-injection safe) and PDF (ReportLab) for Analytics and Saved Reports.
6. Graceful degradation when external APIs or AI providers fail or are unconfigured.
