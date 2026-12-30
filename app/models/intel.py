"""Core threat intelligence models: news, malware, breaches, CVEs, advisories, threat actors."""
from __future__ import annotations

from app.extensions import db
from app.models.base import SoftDeleteMixin, TimestampMixin


class CyberNews(TimestampMixin, SoftDeleteMixin, db.Model):
    __tablename__ = "cyber_news"

    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(300), nullable=False)
    title_hash = db.Column(db.String(64), unique=True, nullable=False, index=True)
    url = db.Column(db.String(600), unique=True, nullable=False)
    normalized_url = db.Column(db.String(600), unique=True, nullable=False, index=True)
    summary = db.Column(db.Text, nullable=False, default="")
    ai_summary = db.Column(db.Text, nullable=True)
    category = db.Column(db.String(60), nullable=False, default="general", index=True)
    severity = db.Column(db.String(20), nullable=False, default="info", index=True)
    source_id = db.Column(db.Integer, db.ForeignKey("sources.id", ondelete="SET NULL"), nullable=True)
    source_name = db.Column(db.String(140), nullable=False, default="Unknown")
    author = db.Column(db.String(140), nullable=True)
    published_at = db.Column(db.DateTime(timezone=True), nullable=True, index=True)
    country_code = db.Column(db.String(8), nullable=True, index=True)
    country_name = db.Column(db.String(100), nullable=True)
    is_verified = db.Column(db.Boolean, nullable=False, default=True, index=True)
    is_demo = db.Column(db.Boolean, nullable=False, default=False, index=True)
    trust_tier = db.Column(db.Integer, nullable=False, default=2)

    source = db.relationship("Source")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "title": self.title,
            "url": self.url,
            "summary": self.summary,
            "ai_summary": self.ai_summary,
            "category": self.category,
            "severity": self.severity,
            "source_name": self.source_name,
            "author": self.author,
            "published_at": self.published_at.isoformat() if self.published_at else None,
            "country_code": self.country_code,
            "country_name": self.country_name,
            "is_verified": self.is_verified,
            "is_demo": self.is_demo,
            "trust_tier": self.trust_tier,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }


class MalwareReport(TimestampMixin, SoftDeleteMixin, db.Model):
    """Descriptive malware family profiles only. No samples, no execution."""

    __tablename__ = "malware_reports"

    id = db.Column(db.Integer, primary_key=True)
    slug = db.Column(db.String(120), unique=True, nullable=False, index=True)
    name = db.Column(db.String(160), nullable=False, index=True)
    aliases = db.Column(db.JSON, nullable=False, default=list)
    category = db.Column(db.String(50), nullable=False, index=True)  # ransomware | trojan | spyware | worm | botnet | stealer | wiper
    severity = db.Column(db.String(20), nullable=False, default="high", index=True)
    risk_score = db.Column(db.Float, nullable=True)
    description = db.Column(db.Text, nullable=False, default="")
    behaviour_analysis = db.Column(db.Text, nullable=False, default="")
    prevention_recommendations = db.Column(db.Text, nullable=False, default="")
    target_platforms = db.Column(db.JSON, nullable=False, default=list)
    target_sectors = db.Column(db.JSON, nullable=False, default=list)
    mitre_techniques = db.Column(db.JSON, nullable=False, default=list)
    related_reports = db.Column(db.JSON, nullable=False, default=list)  # list of {title, url}
    source_name = db.Column(db.String(140), nullable=False, default="MITRE ATT&CK")
    source_url = db.Column(db.String(600), nullable=True)
    first_seen = db.Column(db.DateTime(timezone=True), nullable=True)
    last_observed = db.Column(db.DateTime(timezone=True), nullable=True, index=True)
    country_code = db.Column(db.String(8), nullable=True, index=True)
    country_name = db.Column(db.String(100), nullable=True)
    is_verified = db.Column(db.Boolean, nullable=False, default=False, index=True)
    is_demo = db.Column(db.Boolean, nullable=False, default=False, index=True)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "slug": self.slug,
            "name": self.name,
            "aliases": self.aliases or [],
            "category": self.category,
            "severity": self.severity,
            "risk_score": self.risk_score,
            "description": self.description,
            "behaviour_analysis": self.behaviour_analysis,
            "prevention_recommendations": self.prevention_recommendations,
            "target_platforms": self.target_platforms or [],
            "target_sectors": self.target_sectors or [],
            "mitre_techniques": self.mitre_techniques or [],
            "related_reports": self.related_reports or [],
            "source_name": self.source_name,
            "source_url": self.source_url,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_observed": self.last_observed.isoformat() if self.last_observed else None,
            "country_code": self.country_code,
            "country_name": self.country_name,
            "is_verified": self.is_verified,
            "is_demo": self.is_demo,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }


class BreachReport(TimestampMixin, SoftDeleteMixin, db.Model):
    """Public data breach reports. NEVER stores stolen personal data."""

    __tablename__ = "breach_reports"

    id = db.Column(db.Integer, primary_key=True)
    slug = db.Column(db.String(140), unique=True, nullable=False, index=True)
    organization = db.Column(db.String(200), nullable=False, index=True)
    sector = db.Column(db.String(80), nullable=False, default="Technology", index=True)
    title = db.Column(db.String(300), nullable=False)
    description = db.Column(db.Text, nullable=False, default="")
    affected_data_categories = db.Column(db.JSON, nullable=False, default=list)  # categories ONLY, never PII values
    severity = db.Column(db.String(20), nullable=False, default="high", index=True)
    published_at = db.Column(db.DateTime(timezone=True), nullable=True, index=True)
    incident_date = db.Column(db.DateTime(timezone=True), nullable=True)
    reported_scope = db.Column(db.String(120), nullable=True)  # e.g. "public disclosure note", never fabricated numbers
    official_report_url = db.Column(db.String(600), nullable=True)
    source_name = db.Column(db.String(140), nullable=False, default="Public Advisory")
    prevention_recommendations = db.Column(db.Text, nullable=False, default="")
    country_code = db.Column(db.String(8), nullable=True, index=True)
    country_name = db.Column(db.String(100), nullable=True)
    is_verified = db.Column(db.Boolean, nullable=False, default=False, index=True)
    is_demo = db.Column(db.Boolean, nullable=False, default=False, index=True)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "slug": self.slug,
            "organization": self.organization,
            "sector": self.sector,
            "title": self.title,
            "description": self.description,
            "affected_data_categories": self.affected_data_categories or [],
            "severity": self.severity,
            "published_at": self.published_at.isoformat() if self.published_at else None,
            "incident_date": self.incident_date.isoformat() if self.incident_date else None,
            "reported_scope": self.reported_scope,
            "official_report_url": self.official_report_url,
            "source_name": self.source_name,
            "prevention_recommendations": self.prevention_recommendations,
            "country_code": self.country_code,
            "country_name": self.country_name,
            "is_verified": self.is_verified,
            "is_demo": self.is_demo,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }


class CVERecord(TimestampMixin, db.Model):
    """Vulnerability records synced from NIST NVD, CVE.org, and CISA KEV."""

    __tablename__ = "cve_records"

    id = db.Column(db.Integer, primary_key=True)
    cve_id = db.Column(db.String(32), unique=True, nullable=False, index=True)
    title = db.Column(db.String(300), nullable=False, default="")
    description = db.Column(db.Text, nullable=False, default="")
    cvss_version = db.Column(db.String(10), nullable=True)  # 3.1 | 4.0 | 3.0 | 2.0
    cvss_score = db.Column(db.Float, nullable=True, index=True)
    cvss_vector = db.Column(db.String(160), nullable=True)
    severity = db.Column(db.String(20), nullable=False, default="info", index=True)  # critical | high | medium | low | info
    cwe_ids = db.Column(db.JSON, nullable=False, default=list)
    affected_products = db.Column(db.JSON, nullable=False, default=list)  # CPE strings or vendor/product summaries
    references = db.Column(db.JSON, nullable=False, default=list)
    is_kev = db.Column(db.Boolean, nullable=False, default=False, index=True)
    kev_date_added = db.Column(db.DateTime(timezone=True), nullable=True)
    kev_due_date = db.Column(db.DateTime(timezone=True), nullable=True)
    kev_required_action = db.Column(db.Text, nullable=True)
    kev_ransomware_use = db.Column(db.String(40), nullable=True)
    source_name = db.Column(db.String(80), nullable=False, default="NIST NVD")
    source_url = db.Column(db.String(600), nullable=True)
    published_at = db.Column(db.DateTime(timezone=True), nullable=True, index=True)
    last_modified_at = db.Column(db.DateTime(timezone=True), nullable=True, index=True)
    is_verified = db.Column(db.Boolean, nullable=False, default=True, index=True)
    is_demo = db.Column(db.Boolean, nullable=False, default=False, index=True)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "cve_id": self.cve_id,
            "title": self.title,
            "description": self.description,
            "cvss_version": self.cvss_version,
            "cvss_score": self.cvss_score,
            "cvss_vector": self.cvss_vector,
            "severity": self.severity,
            "cwe_ids": self.cwe_ids or [],
            "affected_products": self.affected_products or [],
            "references": self.references or [],
            "is_kev": self.is_kev,
            "kev_date_added": self.kev_date_added.isoformat() if self.kev_date_added else None,
            "kev_due_date": self.kev_due_date.isoformat() if self.kev_due_date else None,
            "kev_required_action": self.kev_required_action,
            "kev_ransomware_use": self.kev_ransomware_use,
            "source_name": self.source_name,
            "source_url": self.source_url,
            "published_at": self.published_at.isoformat() if self.published_at else None,
            "last_modified_at": self.last_modified_at.isoformat() if self.last_modified_at else None,
            "is_verified": self.is_verified,
            "is_demo": self.is_demo,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }


class SecurityAdvisory(TimestampMixin, SoftDeleteMixin, db.Model):
    """Advisories from CISA, CERT-In, vendor CSIRTs, and official bodies."""

    __tablename__ = "security_advisories"

    id = db.Column(db.Integer, primary_key=True)
    advisory_id = db.Column(db.String(100), unique=True, nullable=False, index=True)
    title = db.Column(db.String(300), nullable=False)
    summary = db.Column(db.Text, nullable=False, default="")
    recommendations = db.Column(db.Text, nullable=False, default="")
    severity = db.Column(db.String(20), nullable=False, default="high", index=True)
    source_name = db.Column(db.String(120), nullable=False, index=True)  # CISA | CERT-In | Vendor CSIRT
    source_url = db.Column(db.String(600), unique=True, nullable=False)
    related_cves = db.Column(db.JSON, nullable=False, default=list)
    affected_products = db.Column(db.JSON, nullable=False, default=list)
    published_at = db.Column(db.DateTime(timezone=True), nullable=True, index=True)
    country_code = db.Column(db.String(8), nullable=True, index=True)
    country_name = db.Column(db.String(100), nullable=True)
    is_verified = db.Column(db.Boolean, nullable=False, default=True, index=True)
    is_demo = db.Column(db.Boolean, nullable=False, default=False, index=True)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "advisory_id": self.advisory_id,
            "title": self.title,
            "summary": self.summary,
            "recommendations": self.recommendations,
            "severity": self.severity,
            "source_name": self.source_name,
            "source_url": self.source_url,
            "related_cves": self.related_cves or [],
            "affected_products": self.affected_products or [],
            "published_at": self.published_at.isoformat() if self.published_at else None,
            "country_code": self.country_code,
            "country_name": self.country_name,
            "is_verified": self.is_verified,
            "is_demo": self.is_demo,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }


class ThreatActor(TimestampMixin, SoftDeleteMixin, db.Model):
    """Public defensive threat actor profiles (MITRE ATT&CK and official sources)."""

    __tablename__ = "threat_actors"

    id = db.Column(db.Integer, primary_key=True)
    slug = db.Column(db.String(120), unique=True, nullable=False, index=True)
    name = db.Column(db.String(160), nullable=False, index=True)
    mitre_id = db.Column(db.String(40), nullable=True, index=True)
    aliases = db.Column(db.JSON, nullable=False, default=list)
    motivations = db.Column(db.JSON, nullable=False, default=list)
    description = db.Column(db.Text, nullable=False, default="")
    campaigns = db.Column(db.JSON, nullable=False, default=list)  # list of {name, year, summary}
    target_sectors = db.Column(db.JSON, nullable=False, default=list)
    target_regions = db.Column(db.JSON, nullable=False, default=list)
    associated_malware = db.Column(db.JSON, nullable=False, default=list)
    mitre_techniques = db.Column(db.JSON, nullable=False, default=list)
    official_sources = db.Column(db.JSON, nullable=False, default=list)  # list of {name, url}
    country_code = db.Column(db.String(8), nullable=True, index=True)
    country_name = db.Column(db.String(100), nullable=True)
    is_verified = db.Column(db.Boolean, nullable=False, default=False, index=True)
    is_demo = db.Column(db.Boolean, nullable=False, default=False, index=True)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "slug": self.slug,
            "name": self.name,
            "mitre_id": self.mitre_id,
            "aliases": self.aliases or [],
            "motivations": self.motivations or [],
            "description": self.description,
            "campaigns": self.campaigns or [],
            "target_sectors": self.target_sectors or [],
            "target_regions": self.target_regions or [],
            "associated_malware": self.associated_malware or [],
            "mitre_techniques": self.mitre_techniques or [],
            "official_sources": self.official_sources or [],
            "country_code": self.country_code,
            "country_name": self.country_name,
            "is_verified": self.is_verified,
            "is_demo": self.is_demo,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }
