"""API & module route tests: all 14 module pages, CRUD, auth, exports, preferences, sessions."""
from __future__ import annotations

from tests.conftest import extract_csrf, login_client

MODULE_PAGES = [
    "/",
    "/overview",
    "/map",
    "/news",
    "/malware",
    "/breaches",
    "/cves",
    "/actors",
    "/phishing",
    "/analytics",
    "/ai",
    "/notifications",
    "/reports",
    "/settings",
    "/profile",
]


def test_unauthenticated_redirects_and_api_401(client):
    assert client.get("/overview").status_code == 302
    assert client.get("/api/overview").status_code == 401
    assert client.get("/health").status_code == 200


def test_all_module_pages_render_for_authenticated_user(client, users, sample_intel):
    login_client(client, "alice@threatvision.test", "StrongPass!2026")
    for path in MODULE_PAGES:
        res = client.get(path)
        assert res.status_code == 200, f"Expected 200 on {path}, got {res.status_code}"


def test_module_api_endpoints_and_exports(client, users, sample_intel):
    csrf = login_client(client, "alice@threatvision.test", "StrongPass!2026")
    headers = {"X-CSRFToken": csrf}

    assert client.get("/api/overview").json["counts"]["cves"] == 1
    assert client.get("/api/map/markers").json["total_countries"] >= 3
    assert client.get("/api/news?q=Gateway").json["total"] == 1
    assert client.get("/api/malware?category=ransomware").json["total"] == 1
    assert client.get("/api/breaches?sector=Technology").json["total"] == 1
    assert client.get("/api/cves?kev=true").json["total"] == 1
    assert client.get("/api/advisories?source=CERT-In").json["total"] == 1
    assert client.get("/api/actors?q=TestGroup").json["total"] == 1

    # Save report & create collection
    col_res = client.post("/api/reports/collections", json={"name": "Critical Q4"}, headers=headers)
    assert col_res.status_code == 201
    cid = col_res.json["id"]

    rep_res = client.post(
        "/api/reports",
        json={"item_type": "cve", "item_id": sample_intel["cve"].id, "collection_id": cid, "notes": "Patch urgently"},
        headers=headers,
    )
    assert rep_res.status_code == 201
    assert len(client.get("/api/reports").json["items"]) == 1

    # Exports
    assert client.get("/api/reports/export/csv").mimetype == "text/csv"
    pdf_rep = client.get("/api/reports/export/pdf")
    assert pdf_rep.status_code == 200 and pdf_rep.data.startswith(b"%PDF")
    assert client.get("/api/analytics/export/csv").mimetype == "text/csv"
    pdf_an = client.get("/api/analytics/export/pdf")
    assert pdf_an.status_code == 200 and pdf_an.data.startswith(b"%PDF")

    # Phishing check (absent API keys => 'no result from source', NEVER 'safe')
    ph = client.post("/api/phishing/check", json={"input_type": "url", "content": "http://198.51.100.1/login"}, headers=headers)
    assert ph.status_code == 201
    for r in ph.json["reputation_results"]:
        assert "no result from source" in r["verdict"].lower()
        assert "safe" not in r["verdict"].lower()

    # Settings & preferences persistence
    pref = client.put("/api/settings/preferences", json={"language": "ar", "theme": "dark"}, headers=headers)
    assert pref.status_code == 200 and pref.json["rtl"] is True
    html_ar = client.get("/overview").data.decode("utf-8")
    assert 'dir="rtl"' in html_ar
    assert 'data-theme="dark"' in html_ar

    # Profile update
    prof = client.put("/api/profile", json={"full_name": "Alice Updated", "organization": "SOC Lab"}, headers=headers)
    assert prof.status_code == 200 and prof.json["full_name"] == "Alice Updated"

    # Sessions list
    sess = client.get("/api/settings/sessions")
    assert sess.status_code == 200 and len(sess.json["sessions"]) >= 1

    # Register + verify invalid validation failure
    client.post("/auth/logout", headers=headers)
    bad = client.post("/auth/register", json={"full_name": "X", "email": "bad", "password": "123"}, headers={"X-CSRFToken": extract_csrf(client.get("/auth/register").data)})
    assert bad.status_code == 400


def test_email_otp_verification_flow(client):
    reg_csrf = extract_csrf(client.get("/auth/register").data)
    reg = client.post(
        "/auth/register",
        json={"full_name": "OTP Tester", "email": "otp@threatvision.test", "password": "StrongOtpPassword1"},
        headers={"X-CSRFToken": reg_csrf},
    )
    assert reg.status_code == 201
    csrf = extract_csrf(client.get("/overview").data)
    headers = {"X-CSRFToken": csrf}

    # Unverified user sees OTP banner & topbar notification bell before language select
    ov_html = client.get("/overview").data.decode("utf-8")
    assert "tv-otp-send-btn" in ov_html
    assert ov_html.index("tv-topbar-notif") < ov_html.index("tv-lang-select")

    send_res = client.post("/auth/otp/send", headers=headers)
    assert send_res.status_code == 200
    assert send_res.json["ok"] is True
    otp = send_res.json.get("dev_otp")
    assert otp and len(otp) == 6 and otp.isdigit()

    wrong = client.post("/auth/otp/verify", json={"otp": "000000" if otp != "000000" else "111111"}, headers=headers)
    assert wrong.status_code == 400

    good = client.post("/auth/otp/verify", json={"otp": otp}, headers=headers)
    assert good.status_code == 200 and good.json["ok"] is True

    # Banner is gone once verified
    ov_after = client.get("/overview").data.decode("utf-8")
    assert "tv-verify-banner" not in ov_after


def test_email_otp_production_never_leaks_dev_otp_and_reports_smtp_status(app, client, monkeypatch):
    reg_csrf = extract_csrf(client.get("/auth/register").data)
    reg = client.post(
        "/auth/register",
        json={"full_name": "Prod OTP", "email": "prodotp@threatvision.test", "password": "StrongOtpPassword1"},
        headers={"X-CSRFToken": reg_csrf},
    )
    assert reg.status_code == 201
    csrf = extract_csrf(client.get("/overview").data)
    headers = {"X-CSRFToken": csrf}

    # In production with no SMTP configured: must NOT expose dev_otp and must give clear setup message
    app.config["APP_ENV"] = "production"
    app.config["MAIL_SUPPRESS_SEND"] = False
    app.config["MAIL_SERVER"] = ""
    res_unconf = client.post("/auth/otp/send", headers=headers)
    assert res_unconf.status_code == 200
    assert res_unconf.json["smtp_sent"] is False
    assert res_unconf.json["smtp_status"] == "not_configured"
    assert "dev_otp" not in res_unconf.json
    assert "MAIL_SERVER" in res_unconf.json["message"]

    # Simulate SMTP auth failure
    import smtplib
    from app.extensions import mail

    app.config["MAIL_SERVER"] = "smtp.gmail.com"
    app.config["MAIL_USERNAME"] = "sender@gmail.com"
    app.config["MAIL_PASSWORD"] = "badpassword"

    def _fail_auth(_msg):
        raise smtplib.SMTPAuthenticationError(535, b"Username and Password not accepted")

    monkeypatch.setattr(mail, "send", _fail_auth)
    res_auth = client.post("/auth/otp/send", headers=headers)
    assert res_auth.status_code == 200
    assert res_auth.json["smtp_sent"] is False
    assert res_auth.json["smtp_status"] == "auth_failed"
    assert "App Password" in res_auth.json["message"]
    assert "dev_otp" not in res_auth.json

    # Simulate successful SMTP send
    sent_msgs = []
    monkeypatch.setattr(mail, "send", lambda msg: sent_msgs.append(msg))
    res_ok = client.post("/auth/otp/send", headers=headers)
    assert res_ok.status_code == 200
    assert res_ok.json["smtp_sent"] is True
    assert res_ok.json["smtp_status"] == "sent"
    assert len(sent_msgs) == 1
    assert sent_msgs[0].sender == "sender@gmail.com"


def test_google_oauth_callback_creates_and_links_user(app, client, users, monkeypatch):
    from app.auth.oauth import init_oauth, oauth
    from app.models.user import OAuthAccount, User

    # Unconfigured redirect shows helpful redirect URI guidance
    unconf = client.get("/auth/google", follow_redirects=True)
    assert unconf.status_code == 200
    assert b"/auth/google/callback" in unconf.data

    # Configure mock Google client
    app.config["GOOGLE_CLIENT_ID"] = "mock-client-id.apps.googleusercontent.com"
    app.config["GOOGLE_CLIENT_SECRET"] = "mock-client-secret"
    init_oauth(app)

    fake_claims = {
        "sub": "google-sub-99999",
        "email": "alice@threatvision.test",  # existing user -> should link!
        "email_verified": True,
        "name": "Alice Analyst",
    }

    class _FakeGoogle:
        def authorize_redirect(self, redirect_uri):
            from flask import redirect
            return redirect("https://accounts.google.com/o/oauth2/v2/auth")

        def authorize_access_token(self):
            return {"userinfo": fake_claims}

    monkeypatch.setattr(oauth, "google", _FakeGoogle(), raising=False)
    monkeypatch.setattr(oauth, "create_client", lambda name: _FakeGoogle() if name == "google" else None)

    cb = client.get("/auth/google/callback", follow_redirects=False)
    assert cb.status_code == 302 and cb.headers["Location"].endswith("/overview")
    assert OAuthAccount.query.filter_by(provider="google", provider_subject="google-sub-99999").count() == 1
    assert User.query.filter_by(email="alice@threatvision.test").count() == 1

    # Unverified Google email must be denied
    fake_claims["sub"] = "google-sub-unverified"
    fake_claims["email"] = "unverified@threatvision.test"
    fake_claims["email_verified"] = False
    client.post("/auth/logout", headers={"X-CSRFToken": extract_csrf(client.get("/overview").data)})
    bad_cb = client.get("/auth/google/callback", follow_redirects=True)
    assert b"must be verified" in bad_cb.data
    assert User.query.filter_by(email="unverified@threatvision.test").count() == 0


def test_floating_ai_chat_widget_and_greeting(client, users):
    csrf = login_client(client, "alice@threatvision.test", "StrongPass!2026")
    html = client.get("/overview").data.decode("utf-8")
    assert "tv-fab-ai" in html
    assert "tv-mini-chat" in html
    assert "Include labeled demo records" not in html

    res = client.post(
        "/api/ai/chat",
        json={"message": "hi", "module_context": "overview"},
        headers={"X-CSRFToken": csrf},
    )
    assert res.status_code == 200
    assert res.json["is_greeting"] is True
    assert "hi! how do i help you" in res.json["ai_explanation"].lower()

    # Multilingual greeting & print view
    res_ta = client.post(
        "/api/ai/chat",
        json={"message": "hi", "module_context": "ai", "language": "ta"},
        headers={"X-CSRFToken": csrf},
    )
    assert res_ta.status_code == 200 and res_ta.json["is_greeting"] is True
    assert "வணக்கம்" in res_ta.json["ai_explanation"]

    print_ar = client.get("/reports/print?lang=ar")
    assert print_ar.status_code == 200
    assert b'dir="rtl"' in print_ar.data

    print_ta = client.get("/reports/print?lang=ta")
    assert print_ta.status_code == 200
    assert "சேமித்த நுண்ணறிவு அறிக்கைகள்".encode("utf-8") in print_ta.data


def test_country_news_search_and_all_country_details(client, users, sample_intel):
    login_client(client, "alice@threatvision.test", "StrongPass!2026")
    ov_html = client.get("/overview").data.decode("utf-8")
    assert "ov-country-input" in ov_html
    assert "ov-countries-table" in ov_html

    res = client.get("/api/overview/countries")
    assert res.status_code == 200
    assert res.json["total_countries"] >= 25
    us = next(c for c in res.json["countries"] if c["country_code"] == "US")
    assert us["news"] == 1

    # Search by country name or ISO code
    by_name = client.get("/api/news?country=United%20States")
    assert by_name.status_code == 200 and by_name.json["total"] == 1
    by_code = client.get("/api/news?country=US")
    assert by_code.status_code == 200 and by_code.json["total"] == 1
