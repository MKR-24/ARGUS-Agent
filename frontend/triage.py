"""What an analyst does with each report. Plain functions, no Streamlit."""

import json
from datetime import date, datetime
from pathlib import Path

DEMO_DATA = Path(__file__).parent / "demo_data.json"

# Lowest first
SEVERITIES = ["INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
LABELS = {
    "INFORMATIONAL": "Info",
    "LOW": "Low",
    "MEDIUM": "Medium",
    "HIGH": "High",
    "CRITICAL": "Critical",
}
COLORS = {
    "INFORMATIONAL": "#5b6682",
    "LOW": "#2b6c8f",
    "MEDIUM": "#8a6500",
    "HIGH": "#bd4b00",
    "CRITICAL": "#b00f35",
}
SCANNERS = {"trivy": "Trivy", "grype": "Grype", "checkov": "Checkov", "snyk": "Snyk"}

ACTIONS = {
    "now": ("Act now", "Rated critical"),
    "next": ("Fix next", "Rated high, medium or low"),
    "close": ("Confirm and close", "The installed version isn't affected"),
}


def load_demo() -> dict:
    return json.loads(DEMO_DATA.read_text("utf-8"))


def day(value: str) -> str:
    at = datetime.fromisoformat(value)
    return f"{at.day} {at:%B %Y}"


def scanner_name(alert: dict) -> str:
    return SCANNERS.get(alert["scanner"], alert["scanner"])


def scanner_rating(alert: dict) -> str:
    rating = alert["severity_raw"].upper()
    return rating if rating in SEVERITIES else "MEDIUM"


def action(report: dict) -> str:
    if report["affected"] == "not_affected":
        return "close"
    return "now" if report["severity"] == "CRITICAL" else "next"


def change(alert: dict, report: dict) -> int:
    """Steps between the scanner's rating and ARGUS's. Negative is lower."""
    return SEVERITIES.index(report["severity"]) - SEVERITIES.index(
        scanner_rating(alert)
    )


def subject(report: dict) -> str:
    """What the finding is about: the component if it was checked, and the CVE."""
    parts = []
    if report["component"]:
        parts.append(f"{report['component']} {report['installed_version']}")
    parts.append(report["cve_id"] or "No CVE")
    return ", ".join(parts)


def tags(report: dict) -> list[str]:
    """Facts that change what the analyst does, so they show in the list."""
    found = []
    if report["affected"] == "not_affected":
        return found
    if report["known_exploited_since"]:
        found.append("Exploited")
    if report["duplicate_of"]:
        found.append(f"Open as {report['duplicate_of']}")
    elif report["prior_status"] == "fixed":
        came_back = report["affected"] == "affected"
        found.append("Came back" if came_back else "Marked as fixed before")
    elif report["prior_status"] == "accepted_risk":
        found.append("Risk accepted before")
    return found


def sort_entries(entries: list[dict]) -> list[dict]:
    """By action, then rating, then known exploitation, then CVSS."""
    order = list(ACTIONS)

    def key(entry):
        report = entry["report"]
        return (
            order.index(action(report)),
            -SEVERITIES.index(report["severity"]),
            report["known_exploited_since"] is None,
            -(report["cvss_score"] or 0),
            report["service_id"],
        )

    return sorted(entries, key=key)


def elsewhere(entry: dict, entries: list[dict]) -> list[dict]:
    """The same CVE on other services, once per service."""
    report = entry["report"]
    found = {}
    for other in entries:
        service = other["report"]["service_id"]
        if (
            report["cve_id"]
            and other["report"]["cve_id"] == report["cve_id"]
            and service != report["service_id"]
        ):
            found.setdefault(service, other)
    return list(found.values())


def epss_text(epss: float | None) -> str:
    """EPSS is a probability, so never round it to 0% or 100%."""
    if epss is None:
        return "unknown"
    if epss > 0.999:
        return "over 99.9%"
    if epss < 0.001:
        return "under 0.1%"
    return f"{epss:.1%}"


def days_open(report: dict, on: str) -> int | None:
    record = report.get("prior_record") or {}
    if record.get("status") != "open":
        return None
    return (datetime.fromisoformat(on).date() - date.fromisoformat(record["date"])).days


def ticket(alert: dict, report: dict) -> str:
    """Plain text to paste into a ticket."""
    exposure = {
        "direct": "Directly reachable from the internet",
        "indirect": "Reachable only through another service",
        "none": "Not reachable from the internet",
    }.get(report["exposure"], "Unknown, treated as exposed")
    lines = [
        f"[{report['severity']}] {report['cve_id'] or 'Finding without a CVE'} "
        f"in {report['service_id']}",
        "",
        f"Owner: {report['owner'] or 'unknown'}",
        f"Scanner: {scanner_name(alert)}, rated {alert['severity_raw']}",
        f"Rating: {report['severity_reason']}",
        f"Exposure: {exposure}",
    ]
    if report["component"]:
        lines.append(f"Installed: {report['component']} {report['installed_version']}")
    if report["known_exploited_since"]:
        lines.append(
            f"Exploited, on CISA's list since {report['known_exploited_since']}"
        )
    if report["cvss_score"] is not None:
        lines.append(
            f"CVSS {report['cvss_score']}, EPSS {epss_text(report['epss_score'])}"
        )
    lines += ["", "Next steps:"]
    lines += [f"{i}. {step}" for i, step in enumerate(report["remediation"], 1)]
    if report["data_gaps"]:
        lines += ["", "Not known:"]
        lines += [f"- {gap}" for gap in report["data_gaps"]]
    return "\n".join(lines)
