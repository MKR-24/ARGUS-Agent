"""
Aggregator node — combines all sub-agent findings into a structured
IncidentReport with confidence scores.
"""

import logging
from langgraph.types import Command
from ..state import AgentState
from ..models import IncidentReport, Severity, ConfidenceBreakdown
from agent.streaming import get_stream

logger = logging.getLogger(__name__)


# Severity names used by Trivy, Grype, Checkov and Snyk
SCANNER_SEVERITIES = {
    "CRITICAL": Severity.critical,
    "HIGH": Severity.high,
    "IMPORTANT": Severity.high,
    "MEDIUM": Severity.medium,
    "MODERATE": Severity.medium,
    "LOW": Severity.low,
    "NEGLIGIBLE": Severity.informational,
    "INFO": Severity.informational,
    "INFORMATIONAL": Severity.informational,
}


def scanner_severity(severity_raw: str | None) -> Severity:
    """Map the scanner's rating. Unrecognised ratings are MEDIUM, so they get read."""
    return SCANNER_SEVERITIES.get((severity_raw or "").strip().upper(), Severity.medium)


def calculate_severity(
    cvss: float | None,
    epss: float | None = None,
    exposure: str | None = None,
    severity_raw: str | None = None,
    known_exploited: bool = False,
    affected: str | None = None,
    criticality: str | None = None,
) -> Severity:
    """
    Rate a finding.

    Only positive evidence lowers a rating: an installed version outside every
    affected range. A failed lookup must not make a finding look safer, so
    without a CVSS score the scanner's rating stands, and unknown exposure
    counts as direct. A missing EPSS score is only reported, in data_gaps.
    """
    if affected == "not_affected":
        return Severity.informational
    if cvss is None:
        severity = scanner_severity(severity_raw)
        if known_exploited and severity != Severity.critical:
            return Severity.high
        return severity

    # Reaching a service through another one takes a second exploit. That still
    # counts as exposed when the service is one the business depends on.
    exposed = exposure in ("direct", None) or (
        exposure == "indirect" and criticality == "high"
    )
    if exposed and (cvss >= 9.0 or (known_exploited and cvss >= 7.0)):
        return Severity.critical
    if cvss >= 7.0 or known_exploited or (exposed and (epss or 0) > 0.3):
        return Severity.high
    if cvss >= 4.0 or exposure != "none":
        return Severity.medium
    return Severity.low


def calculate_confidence(
    cve_findings: dict,
    graph_findings: dict,
    history_findings: dict,
) -> ConfidenceBreakdown:
    cve_conf = 0.9 if cve_findings.get("success") else 0.1
    graph_conf = 0.9 if graph_findings.get("success") else 0.1
    history_conf = 0.7 if history_findings.get("success") else 0.1

    # Weighted average: CVE and graph data matter most
    overall = (cve_conf * 0.4) + (graph_conf * 0.4) + (history_conf * 0.2)
    # Severity rests on both, so without one of them it is at best a guess
    if not (cve_findings.get("success") and graph_findings.get("success")):
        overall = min(overall, 0.5)

    return ConfidenceBreakdown(
        cve_data=cve_conf,
        graph_data=graph_conf,
        history_data=history_conf,
        overall=round(overall, 2),
    )


def generate_remediation(
    cve_id: str | None,
    severity: Severity,
    exposure: str | None,
    description: str | None,
    version: dict | None = None,
    duplicate_of: str | None = None,
) -> list[str]:
    version = version or {}
    component = f"{version.get('component')} {version.get('installed_version')}"
    if version.get("status") == "not_affected":
        return [
            f"Confirm that {component} is the version running, then close the "
            "alert as not affected"
        ]

    steps = []
    desc = (description or "").lower()

    if duplicate_of:
        steps.append(f"Add this alert to the open finding {duplicate_of}")
    if exposure == "direct":
        steps.append("Immediately restrict network access to the affected service")
    if version.get("fixed_version"):
        steps.append(f"Upgrade {component} to {version['fixed_version']} or later")

    if "log4j" in desc or "log4shell" in desc or cve_id == "CVE-2021-44228":
        steps.extend(
            [
                "Prefer Apache Log4j2 2.17.1 or later, which also fixes the "
                "follow-up CVEs",
                "Apply WAF rules blocking JNDI lookup patterns: ${jndi:...}",
                "Audit all Java services for Log4j2 dependency",
            ]
        )
    elif "postgres" in desc:
        steps.append("Audit database user privileges and revoke unnecessary grants")
    if not cve_id:
        steps.append("Correct the reported misconfiguration and rescan")
    elif not version.get("fixed_version"):
        steps.append("Apply vendor security patch for the affected component")

    if severity in (Severity.critical, Severity.high):
        steps.append(
            "Escalate to security team and initiate incident response procedure"
        )

    return steps


def find_data_gaps(
    cve_id: str | None,
    cve: dict,
    graph: dict,
    version: dict,
    history: dict,
    visual: dict,
) -> list[str]:
    """Say in plain words which lookups the report had to do without."""
    gaps = []
    if cve_id and cve.get("cvss_score") is None:
        reason = cve.get("error") or "NVD has no CVSS score for it"
        gaps.append(f"CVSS score unavailable ({reason}): using the scanner's severity")
    elif cve_id and cve.get("epss_score") is None:
        gaps.append("EPSS score unavailable: exploit probability not considered")
    if not graph.get("success"):
        gaps.append(
            f"Reachability unknown ({graph.get('error', 'no graph data')}): "
            "treated as internet-reachable"
        )
    # Only worth saying when both lookups worked and there was still no match
    if (
        version.get("status") == "unknown"
        and cve.get("success")
        and graph.get("success")
    ):
        gaps.append(
            "Installed version not checked: the service inventory has no "
            "comparable version of the affected product"
        )
    if not history.get("success"):
        gaps.append(
            f"Scan history unavailable ({history.get('error', 'no history data')})"
        )
    if visual.get("success") is False:
        gaps.append(f"Screenshots not analysed ({visual.get('error')})")
    return gaps


def format_epss(epss: float | None) -> str:
    """EPSS is a probability, so never round it to 0% or 100%."""
    if epss is None:
        return "N/A"
    if epss > 0.999:
        return "over 99.9%"
    if epss < 0.001:
        return "under 0.1%"
    return f"{epss:.1%}"


def write_summary(report: IncidentReport, severity_raw: str) -> str:
    """The report's facts as a short paragraph, always written by rules."""
    parts = [
        f"{report.severity.value}: {report.cve_id or 'Finding without a CVE'} detected "
        f"in {report.service_id}."
    ]
    installed = f"{report.component} {report.installed_version}"
    if report.affected == "affected":
        parts.append(f"Installed version {installed} is affected.")
    elif report.affected == "not_affected":
        parts.append(
            f"Installed version {installed} is not affected, according to NVD."
        )

    epss = format_epss(report.epss_score)
    if report.cvss_score is not None:
        parts.append(f"CVSS {report.cvss_score}, EPSS {epss} exploit probability.")
    else:
        parts.append(
            f"No CVSS score, severity taken from the scanner ({severity_raw})."
        )
    if report.known_exploited_since:
        parts.append(f"On CISA's exploited list since {report.known_exploited_since}.")
    parts.append(
        {
            "direct": "Directly reachable from the internet.",
            "indirect": "Reachable from the internet only through another service.",
            "none": "Not reachable from the internet.",
            None: "Internet reachability unknown.",
        }[report.exposure]
    )
    if report.duplicate_of:
        parts.append(f"Already open as {report.duplicate_of}.")
    elif report.prior_status == "fixed" and report.affected != "not_affected":
        parts.append("It was marked as fixed before and has come back.")
    elif report.prior_status == "accepted_risk":
        parts.append("The risk was accepted earlier: check that this still holds.")
    elif report.prior_status == "false_positive":
        parts.append("An earlier alert was closed as a false positive.")
    parts.append(f"Confidence: {report.confidence.overall:.0%}.")
    return " ".join(parts)


async def aggregator_node(state: AgentState) -> Command:
    """Combine all findings into a structured IncidentReport."""
    stream = get_stream(state["alert_id"])
    if stream:
        await stream.emit(
            "agent_start",
            {
                "agent": "aggregator_agent",
                "message": "Computing confidence scores",
                "icon": "🟢",
            },
        )
    cve = state.get("cve_findings", {})
    graph = state.get("graph_findings", {})
    version = state.get("version_findings", {})
    history = state.get("history_findings", {})
    visual = state.get("visual_findings", {})
    service = graph.get("service_info", {})
    latest = history.get("latest_record") or {}

    exposure = graph.get("exposure")  # None when unknown
    affected = version.get("status")
    duplicate_of = latest.get("id") if history.get("prior_status") == "open" else None
    severity = calculate_severity(
        cvss=cve.get("cvss_score"),
        epss=cve.get("epss_score"),
        exposure=exposure,
        severity_raw=state.get("severity_raw"),
        known_exploited=bool(cve.get("known_exploited_since")),
        affected=affected,
        criticality=service.get("criticality"),
    )
    if affected == "not_affected":
        severity_source = "version"
    else:
        severity_source = "cvss" if cve.get("cvss_score") is not None else "scanner"
    confidence = calculate_confidence(cve, graph, history)

    report = IncidentReport(
        alert_id=state["alert_id"],
        service_id=state["service_id"],
        cve_id=state.get("cve_id"),
        cvss_score=cve.get("cvss_score"),
        cvss_version=cve.get("cvss_version"),
        epss_score=cve.get("epss_score"),
        cve_description=cve.get("description"),
        known_exploited_since=cve.get("known_exploited_since"),
        affected=affected,
        component=version.get("component"),
        installed_version=version.get("installed_version"),
        fixed_version=version.get("fixed_version"),
        reachable_from_internet=graph.get("reachable_from_internet"),
        attack_paths=graph.get("attack_paths", []),
        hop_count=graph.get("hop_count"),
        exposure=exposure,
        owner=service.get("owner"),
        criticality=service.get("criticality"),
        prior_exposure_count=history.get("total_prior_findings"),
        unresolved_prior=history.get("unresolved"),
        prior_status=history.get("prior_status"),
        duplicate_of=duplicate_of,
        severity=severity,
        severity_source=severity_source,
        data_gaps=find_data_gaps(
            state.get("cve_id"), cve, graph, version, history, visual
        ),
        remediation=generate_remediation(
            cve_id=state.get("cve_id"),
            severity=severity,
            exposure=exposure,
            description=cve.get("description"),
            version=version,
            duplicate_of=duplicate_of,
        ),
        confidence=confidence,
    )
    report.summary = write_summary(report, state.get("severity_raw"))
    report_dict = report.model_dump()
    report_dict["visual_findings"] = (
        visual if visual and not visual.get("skipped") else None
    )

    logger.info(
        "Aggregator: severity=%s confidence=%.2f",
        severity.value,
        confidence.overall,
    )
    if stream:
        await stream.emit(
            "agent_complete",
            {
                "agent": "aggregator_agent",
                "message": f"Severity: {severity.value} ,Confidence={confidence.overall}",
                "data": {"Severity": severity.value, "Confidence": confidence.overall},
            },
        )
    return Command(
        update={"final_report": report_dict},
        goto="mitre_tagger",
    )
