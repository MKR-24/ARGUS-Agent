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
    epss: float | None,
    reachable: bool | None,
    severity_raw: str | None = None,
) -> Severity:
    """
    Rate a finding. A failed lookup must not make it look safer: without a CVSS
    score the scanner's rating stands, and unknown reachability counts as
    reachable. A missing EPSS score is only reported, in data_gaps.
    """
    if cvss is None:
        return scanner_severity(severity_raw)
    if reachable is None:
        reachable = True
    if cvss >= 9.0 and reachable:
        return Severity.critical
    if cvss >= 7.0 or (reachable and (epss or 0) > 0.3):
        return Severity.high
    if cvss >= 4.0 or reachable:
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

    return ConfidenceBreakdown(
        cve_data=cve_conf,
        graph_data=graph_conf,
        history_data=history_conf,
        overall=round(overall, 2),
    )


def generate_remediation(
    cve_id: str | None,
    severity: Severity,
    reachable: bool | None,
    description: str | None,
) -> list[str]:
    steps = []
    desc = (description or "").lower()

    if reachable:
        steps.append("Immediately restrict network access to the affected service")

    if "log4j" in desc or "log4shell" in desc or cve_id == "CVE-2021-44228":
        steps.extend(
            [
                "Upgrade Apache Log4j2 to version 2.17.1 or later",
                "Apply WAF rules blocking JNDI lookup patterns: ${jndi:...}",
                "Audit all Java services for Log4j2 dependency",
            ]
        )
    elif "spring" in desc:
        steps.extend(
            [
                "Upgrade Spring Framework to 5.3.18+ or 5.2.20+",
                "Set spring.mvc.pathmatch.use-suffix-pattern=false",
            ]
        )
    elif "postgres" in desc or (cve_id or "").startswith("CVE-2024-0985"):
        steps.extend(
            [
                "Apply PostgreSQL security patch immediately",
                "Audit database user privileges and revoke unnecessary grants",
            ]
        )
    elif cve_id:
        steps.append("Apply vendor security patch for the affected component")
    else:
        steps.append("Correct the reported misconfiguration and rescan")

    if severity in (Severity.critical, Severity.high):
        steps.append(
            "Escalate to security team and initiate incident response procedure"
        )

    return steps


def find_data_gaps(
    cve_id: str | None, cve: dict, graph: dict, history: dict, visual: dict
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
    if not history.get("success"):
        gaps.append(
            f"Scan history unavailable ({history.get('error', 'no history data')})"
        )
    if visual.get("success") is False:
        gaps.append(f"Screenshots not analysed ({visual.get('error')})")
    return gaps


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
    history = state.get("history_findings", {})
    visual = state.get("visual_findings", {})
    # reach = state.get("reachability_findings", {})

    cvss = cve.get("cvss_score")
    epss = cve.get("epss_score")
    reachable = graph.get("reachable_from_internet")  # None when unknown
    paths = graph.get("attack_paths", [])
    hop_count = graph.get("hop_count")

    severity = calculate_severity(cvss, epss, reachable, state.get("severity_raw"))
    data_gaps = find_data_gaps(state.get("cve_id"), cve, graph, history, visual)
    confidence = calculate_confidence(cve, graph, history)

    remediation = generate_remediation(
        cve_id=state.get("cve_id"),
        severity=severity,
        reachable=reachable,
        description=cve.get("description"),
    )

    reachability = {
        True: "Reachable from internet",
        False: "Not directly internet-reachable",
        None: "Internet reachability unknown",
    }[reachable]
    cvss_text = (
        f"CVSS {cvss}"
        if cvss is not None
        else f"No CVSS score, severity taken from the scanner ({state.get('severity_raw')})"
    )
    epss_text = f"{epss:.2%}" if epss is not None else "N/A"
    summary = (
        f"{severity.value}: {state.get('cve_id') or 'Finding without a CVE'} detected "
        f"in {state['service_id']}. "
        f"{cvss_text}, EPSS {epss_text} exploit probability. "
        f"{reachability}. Confidence: {confidence.overall:.0%}."
    )
    report = IncidentReport(
        alert_id=state["alert_id"],
        service_id=state["service_id"],
        cve_id=state.get("cve_id"),
        cvss_score=cvss,
        cvss_version=cve.get("cvss_version"),
        epss_score=epss,
        cve_description=cve.get("description"),
        reachable_from_internet=reachable,
        attack_paths=paths,
        hop_count=hop_count,
        prior_exposure_count=history.get("total_prior_findings"),
        unresolved_prior=history.get("unresolved"),
        severity=severity,
        severity_source="cvss" if cvss is not None else "scanner",
        data_gaps=data_gaps,
        remediation=remediation,
        summary=summary,
        confidence=confidence,
    )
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
