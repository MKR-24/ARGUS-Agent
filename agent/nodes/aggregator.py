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


def rate_severity(
    cvss: float | None,
    epss: float | None = None,
    exposure: str | None = None,
    severity_raw: str | None = None,
    known_exploited: bool = False,
    affected: str | None = None,
    criticality: str | None = None,
) -> tuple[Severity, str]:
    """
    Rate a finding, and say in one sentence which rule decided.

    Only positive evidence lowers a rating: an installed version outside every
    affected range. A failed lookup must not make a finding look safer, so
    without a CVSS score the scanner's rating stands, and unknown exposure
    counts as direct. A missing EPSS score is only reported, in data_gaps.
    """
    if affected == "not_affected":
        return (
            Severity.informational,
            "The installed version is outside every affected range.",
        )
    if cvss is None:
        severity = scanner_severity(severity_raw)
        if known_exploited and severity not in (Severity.critical, Severity.high):
            return (
                Severity.high,
                "There is no CVSS score, but CISA lists it as exploited.",
            )
        return severity, "There is no CVSS score, so the scanner's rating stands."

    # Reaching a service through another one takes a second exploit. That still
    # counts as exposed when the service is one the business depends on.
    exposed = exposure in ("direct", None) or (
        exposure == "indirect" and criticality == "high"
    )
    where = {
        "direct": "the service is directly reachable from the internet",
        "indirect": "the service is reachable through another one"
        + (" and highly critical" if exposed else " and not highly critical"),
        "none": "the internet can't reach the service",
        None: "reachability is unknown and counts as exposed",
    }[exposure]
    if exposed and cvss >= 9.0:
        return Severity.critical, f"CVSS is 9.0 or higher, and {where}."
    if exposed and known_exploited and cvss >= 7.0:
        return (
            Severity.critical,
            f"CVSS is 7.0 or higher, CISA lists it as exploited, and {where}.",
        )
    if cvss >= 7.0:
        if exposed:
            return (
                Severity.high,
                "CVSS is between 7.0 and 9.0, and CISA doesn't list it as exploited.",
            )
        return Severity.high, f"CVSS is 7.0 or higher, but {where}."
    if known_exploited:
        return Severity.high, "CVSS is below 7.0, but CISA lists it as exploited."
    if exposed and (epss or 0) > 0.3:
        return (
            Severity.high,
            f"CVSS is below 7.0, but EPSS is above 30%, and {where}.",
        )
    if cvss >= 4.0:
        return Severity.medium, "CVSS is between 4.0 and 7.0."
    if exposure != "none":
        return Severity.medium, f"CVSS is below 4.0, but {where}."
    return Severity.low, f"CVSS is below 4.0, and {where}."


def calculate_severity(*args, **kwargs) -> Severity:
    """The rating alone. See rate_severity."""
    return rate_severity(*args, **kwargs)[0]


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
    prior_status: str | None = None,
    known_exploited: bool = False,
    owner: str | None = None,
) -> list[str]:
    """What to do, in the order an analyst would do it."""
    version = version or {}
    installed = f"{version.get('component')} {version.get('installed_version')}"
    if version.get("status") == "not_affected":
        return [
            f"Confirm that {installed} is the version running, then close the "
            "alert as not affected"
        ]

    steps = []
    team = f"the {owner} team" if owner else "the service's owner"

    if version.get("status") == "unknown":
        steps.append(
            "Find out whether the service runs the affected software, and in which "
            "version. If it doesn't, close the alert"
        )
    if duplicate_of:
        steps.append(f"Add this alert to the open finding {duplicate_of}")
    if severity == Severity.critical:
        steps.append(f"Escalate to {team} now")
    else:
        steps.append(f"Assign it to {team}")
    # A vulnerability is not an incident until something shows it was used
    if known_exploited and exposure != "none":
        steps.append(
            "Check the service's logs for signs of exploitation. If you find any, "
            "start incident response"
        )
    if severity == Severity.critical and exposure in ("direct", None):
        steps.append("Limit access to the service until it is fixed, if possible")

    if cve_id in ("CVE-2021-44228", "CVE-2021-45046"):
        component = installed if version.get("component") else "Log4j"
        steps += [
            f"Upgrade {component} to 2.17.1 or later, which also fixes the "
            "follow-up CVEs",
            "If the upgrade has to wait, remove the JndiLookup class from "
            "log4j-core. WAF rules for ${jndi:...} help but can be bypassed",
        ]
    elif version.get("fixed_version"):
        steps.append(f"Upgrade {installed} to {version['fixed_version']} or later")
    elif cve_id:
        target = installed if version.get("component") else "the affected software"
        steps.append(
            f"Upgrade {target} to the fixed release named in the vendor's advisory"
        )
    else:
        steps.append("Correct the reported misconfiguration and rescan")

    if prior_status == "fixed" and version.get("status") == "affected":
        steps.append("Find out why the earlier fix didn't last")
    elif prior_status == "accepted_risk":
        steps.append("Review the earlier risk acceptance: does its reason still hold?")
    if "postgres" in (description or "").lower():
        steps.append("Audit database user privileges and revoke unnecessary grants")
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
    elif report.prior_status == "fixed" and report.affected == "affected":
        parts.append("It was marked as fixed before and has come back.")
    elif report.prior_status == "fixed" and report.affected == "unknown":
        parts.append("It was marked as fixed before.")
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
    severity, severity_reason = rate_severity(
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
        prior_record=history.get("latest_record"),
        duplicate_of=duplicate_of,
        severity=severity,
        severity_reason=severity_reason,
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
            prior_status=history.get("prior_status"),
            known_exploited=bool(cve.get("known_exploited_since")),
            owner=service.get("owner"),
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
