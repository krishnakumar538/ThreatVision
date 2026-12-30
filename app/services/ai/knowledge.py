"""Curated, strictly defensive cybersecurity reference concepts with official source citations.

Used to enrich local grounded AI explanations when no external LLM API key is configured,
and to keep recognized English technical terms paired with clear defensive guidance.
Never contains fabricated events, attack counts, CVEs, or offensive instructions.
"""
from __future__ import annotations

DEFENSIVE_CONCEPTS: list[dict] = [
    {
        "keywords": ["ransomware", "encrypt", "extortion", "decrypt"],
        "title": "Ransomware (Defensive Overview)",
        "source_name": "CISA StopRansomware Guide",
        "source_url": "https://www.cisa.gov/stopransomware",
        "facts": "Ransomware is malicious software that encrypts files or locks systems to demand payment for recovery. CISA recommends offline, immutable backups, phishing-resistant MFA, timely patching of internet-facing services, and network segmentation to limit lateral movement.",
        "guidance": (
            "1. Prevention: Enforce phishing-resistant MFA (FIDO2/passkeys), patch VPN/gateway/edge devices promptly, apply least privilege, and restrict remote admin services (RDP/SSH).\n"
            "2. Resilience: Maintain tested 3-2-1 backups with at least one offline/immutable copy.\n"
            "3. Detection & Response: Monitor EDR for anomalous mass file modification, shadow-copy deletion attempts, and unusual lateral movement. Isolate affected hosts immediately and engage incident response — do not execute suspicious files."
        ),
    },
    {
        "keywords": ["phishing", "smishing", "vishing", "spoof", "credential", "lookalike"],
        "title": "Phishing & Credential Theft (Defensive Overview)",
        "source_name": "CISA Phishing Guidance",
        "source_url": "https://www.cisa.gov/secure-our-world/recognize-and-report-phishing",
        "facts": "Phishing uses deceptive messages or lookalike domains to trick users into revealing credentials or opening unsafe attachments. Phishing-resistant MFA (FIDO2/WebAuthn) prevents stolen passwords and standard OTP relays from granting account access.",
        "guidance": (
            "1. Never open, click, or preview suspicious URLs — inspect domains as text only.\n"
            "2. Check for urgency cues, mismatched link text, punycode (xn--), excessive subdomains, and requests for passwords or OTP codes.\n"
            "3. Enforce DMARC/DKIM/SPF email authentication, phishing-resistant MFA, and user reporting workflows.\n"
            "4. If credentials may have been entered, rotate passwords immediately, revoke active sessions, and review sign-in logs."
        ),
    },
    {
        "keywords": ["trojan", "backdoor", "rat", "dropper"],
        "title": "Trojan Malware (Defensive Overview)",
        "source_name": "MITRE ATT&CK Software",
        "source_url": "https://attack.mitre.org/software/",
        "facts": "A trojan disguises itself as legitimate software to trick users into installing it, then performs unauthorized actions such as credential theft or maintaining remote access.",
        "guidance": (
            "1. Enforce application allowlisting and block software installs from unverified sources.\n"
            "2. Run endpoints with standard (non-admin) user privileges.\n"
            "3. Monitor outbound network egress for unexpected persistence or beaconing patterns and keep EDR signatures/behavior rules updated."
        ),
    },
    {
        "keywords": ["spyware", "stalkerware", "stealer", "infostealer", "keylogger", "session cookie"],
        "title": "Spyware & Infostealers (Defensive Overview)",
        "source_name": "NIST CSRC Glossary",
        "source_url": "https://csrc.nist.gov/glossary",
        "facts": "Spyware and infostealers quietly gather information such as saved browser credentials, session tokens, or device telemetry without user consent.",
        "guidance": (
            "1. Keep operating systems and browsers patched automatically and deploy MDM compliance on mobile endpoints.\n"
            "2. Restrict unmanaged browser extensions and use short session lifetimes with token-binding/passkeys.\n"
            "3. Rotate exposed credentials and revoke active OAuth/browser sessions from a clean device."
        ),
    },
    {
        "keywords": ["cvss", "severity", "score", "vector", "nvd"],
        "title": "CVSS Severity Scoring",
        "source_name": "FIRST CVSS Standard",
        "source_url": "https://www.first.org/cvss/",
        "facts": "The Common Vulnerability Scoring System (CVSS) assigns a 0.0–10.0 technical severity score based on attack vector, complexity, privileges required, user interaction, and CIA impact (Low 0.1–3.9, Medium 4.0–6.9, High 7.0–8.9, Critical 9.0–10.0).",
        "guidance": (
            "Do not prioritize by CVSS alone: combine CVSS with asset internet exposure, business criticality, vendor patch availability, and active exploitation evidence such as CISA KEV listing."
        ),
    },
    {
        "keywords": ["kev", "known exploited", "cisa kev", "patch priority", "zero-day", "zero day"],
        "title": "CISA KEV & Zero-Day Prioritization",
        "source_name": "CISA KEV Catalog",
        "source_url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        "facts": "The CISA Known Exploited Vulnerabilities (KEV) catalog tracks CVEs with confirmed real-world active exploitation and provides required remediation actions and due dates.",
        "guidance": (
            "1. Treat KEV-listed vulnerabilities on exposed assets as top-priority remediation.\n"
            "2. Apply vendor patches immediately; when a patch is unavailable, apply compensating controls (restrict network access, disable vulnerable features, tighten WAF/EDR detections)."
        ),
    },
    {
        "keywords": ["mitre", "att&ck", "technique", "tactic", "ttp", "threat actor", "apt"],
        "title": "MITRE ATT&CK Framework",
        "source_name": "MITRE ATT&CK",
        "source_url": "https://attack.mitre.org/",
        "facts": "MITRE ATT&CK is a public knowledge base of adversary tactics, techniques, and procedures (TTPs) based on real-world observations, used by defenders for detection engineering and risk mapping.",
        "guidance": (
            "Map documented technique IDs (e.g., T1566 Phishing, T1486 Data Encrypted for Impact, T1078 Valid Accounts) to your SIEM detection rules, EDR telemetry, and defensive gap assessments."
        ),
    },
    {
        "keywords": ["breach", "data leak", "exposed", "pii", "disclosure"],
        "title": "Public Data Breach Response (Defensive Overview)",
        "source_name": "NIST Incident Response (SP 800-61)",
        "source_url": "https://csrc.nist.gov/publications/detail/sp/800-61/rev-2/final",
        "facts": "Effective breach handling focuses on containment, preserving evidence, identifying affected data categories (without collecting stolen personal data), notifying stakeholders per applicable laws, and remediating root causes.",
        "guidance": (
            "1. Rotate potentially impacted credentials, API keys, and service tokens.\n"
            "2. Audit IAM permissions, cloud storage exposure, and third-party vendor integrations.\n"
            "3. Enforce MFA and monitor official breach notifications from affected organizations."
        ),
    },
    {
        "keywords": ["mfa", "password", "passkey", "2fa", "authentication", "hardening"],
        "title": "Authentication & Account Hardening",
        "source_name": "CISA Secure Our World",
        "source_url": "https://www.cisa.gov/secure-our-world",
        "facts": "Phishing-resistant multi-factor authentication (such as FIDO2 security keys or passkeys), strong unique passwords stored in a manager, and short revocable sessions sharply reduce account takeover risk.",
        "guidance": (
            "1. Upgrade privileged and internet-facing accounts from SMS/OTP to FIDO2/passkeys.\n"
            "2. Enforce session idle/absolute timeouts and allow users to review and revoke active sessions.\n"
            "3. Apply rate limiting and account lockout against automated credential stuffing."
        ),
    },
]


def match_defensive_concepts(query: str, max_hits: int = 2) -> list[dict]:
    low = (query or "").lower()
    scored = []
    for c in DEFENSIVE_CONCEPTS:
        hits = sum(1 for kw in c["keywords"] if kw in low)
        if hits > 0:
            scored.append((hits, c))
    scored.sort(key=lambda pair: pair[0], reverse=True)
    return [c for _, c in scored[:max_hits]]
