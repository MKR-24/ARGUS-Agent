from pydantic import BaseModel, Field
from enum import Enum


class Severity(str, Enum):
    critical = "CRITICAL"
    high = "HIGH"
    medium = "MEDIUM"
    low = "LOW"
    informational = "INFORMATIONAL"


class MitreAttackTag(BaseModel):
    technique_id: str  # eg: "T1190"
    technique_name: str  # eg: "Exploit Public-Facing Application"
    tactic: str  # eg: "Initial Access"
    url: str  # eg: "https://attack.mitre.org/techniques/T1190"


class ConfidenceBreakdown(BaseModel):
    cve_data: float = Field(ge=0.0, le=1.0, description="Confidence in CVE findings")
    graph_data: float = Field(
        ge=0.0, le=1.0, description="Confidence in graph findings"
    )
    history_data: float = Field(
        ge=0.0, le=1.0, description="Confidence in history findings"
    )
    overall: float = Field(ge=0.0, le=1.0, description="Weighted overall confidence")


class IncidentReport(BaseModel):
    # Identity
    alert_id: str
    service_id: str
    cve_id: str | None = None

    # CVE findings
    cvss_score: float | None = None
    cvss_version: str | None = None
    epss_score: float | None = None
    cve_description: str | None = None
    known_exploited_since: str | None = None  # on CISA's exploited list since

    # Version check: "affected", "not_affected", "unknown", or None without a CVE
    affected: str | None = None
    component: str | None = None
    installed_version: str | None = None
    fixed_version: str | None = None

    # Graph findings
    # None means unknown: the lookup failed, which is not the same as False
    reachable_from_internet: bool | None = None
    attack_paths: list[list[str]] = Field(default_factory=list)
    hop_count: int | None = None
    exposure: str | None = None  # "direct", "indirect", "none"; None is unknown
    owner: str | None = None
    criticality: str | None = None

    # History findings:
    prior_exposure_count: int | None = None
    unresolved_prior: int | None = None
    # Latest record: open, fixed, accepted_risk or false_positive; "new" if none
    prior_status: str | None = None
    prior_record: dict | None = None  # that record: id, date, status, note
    duplicate_of: str | None = None  # the open record this alert belongs to

    # Verdict
    severity: Severity = Severity.informational
    severity_source: str = (
        "cvss"  # "cvss", "scanner" (no score found) or "version" (not affected)
    )
    severity_reason: str = ""  # which rule decided, as a sentence
    data_gaps: list[str] = Field(default_factory=list)
    remediation: list[str] = Field(default_factory=list)
    summary: str = ""

    confidence: ConfidenceBreakdown | None = None
    mitre_attack_tags: list[MitreAttackTag] = Field(default_factory=list)
    mean_time_to_investigate_seconds: float | None = None
    visual_findings: dict | None = None

    # Written by Claude after everything above is final
    analyst_note: dict | None = None
    analyst_note_error: str | None = None

    # Audit
    langsmith_trace_url: str | None = None
    report_version: str = "2.4"
