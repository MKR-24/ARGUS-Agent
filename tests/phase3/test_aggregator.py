from agent.nodes.aggregator import (
    calculate_confidence,
    calculate_severity,
    generate_remediation,
    rate_severity,
)
from agent.models import Severity


def test_critical_severity():
    assert calculate_severity(10.0, 0.99, "direct") == Severity.critical


def test_high_severity_by_cvss():
    assert calculate_severity(7.5, 0.1, "none") == Severity.high


def test_no_cvss_uses_scanner_severity():
    assert calculate_severity(None, None, "none", "CRITICAL") == Severity.critical
    assert calculate_severity(None, None, "direct", "low") == Severity.low


def test_unrecognised_scanner_severity_is_not_hidden():
    assert calculate_severity(None, None, "none", "UNKNOWN") == Severity.medium


def test_unknown_reachability_counts_as_reachable():
    assert calculate_severity(10.0, 0.99, None) == Severity.critical


def test_confidence_all_success():
    conf = calculate_confidence(
        {"success": True},
        {"success": True},
        {"success": True},
    )
    assert conf.overall > 0.8


def test_confidence_all_failure():
    conf = calculate_confidence(
        {"success": False},
        {"success": False},
        {"success": False},
    )
    assert conf.overall < 0.2


def test_reachable_cve_gets_a_patch_step():
    steps = generate_remediation(
        "CVE-2023-46604", Severity.critical, "direct", "ActiveMQ deserialization"
    )
    assert any("vendor's advisory" in step for step in steps)


def test_remediation_names_the_fixed_version():
    version = {
        "status": "affected",
        "component": "Go",
        "installed_version": "1.21.1",
        "fixed_version": "1.21.11",
    }
    steps = generate_remediation(
        "CVE-2024-24790", Severity.high, "none", "", version, duplicate_of="scan-001"
    )
    assert steps[0] == "Add this alert to the open finding scan-001"
    assert "Upgrade Go 1.21.1 to 1.21.11 or later" in steps


def test_not_affected_only_asks_for_confirmation():
    version = {
        "status": "not_affected",
        "component": "nginx",
        "installed_version": "1.25.3",
    }
    steps = generate_remediation(
        "CVE-2023-44487", Severity.informational, "direct", "", version
    )
    assert len(steps) == 1
    assert "nginx 1.25.3" in steps[0]


def test_every_rating_says_which_rule_decided():
    cases = [
        ({"cvss": 9.8, "affected": "not_affected"}, "outside every affected range"),
        ({"cvss": None, "severity_raw": "LOW"}, "the scanner's rating stands"),
        ({"cvss": 7.5, "known_exploited": True}, "CISA lists it"),
        ({"cvss": 9.8, "exposure": "none"}, "the internet can't reach"),
        ({"cvss": 8.1, "exposure": "direct"}, "between 7.0 and 9.0"),
        ({"cvss": 5.9, "epss": 0.5, "exposure": "direct"}, "EPSS is above 30%"),
        ({"cvss": 2.0, "exposure": "none"}, "below 4.0"),
        ({"cvss": 9.8}, "reachability is unknown"),
    ]
    for facts, expected in cases:
        severity, reason = rate_severity(**facts)
        assert expected in reason
        assert severity == calculate_severity(**facts)


def test_incident_response_needs_known_exploitation_and_a_path():
    def text(**facts):
        return " ".join(
            generate_remediation(
                "CVE-2024-1", Severity.critical, description="", **facts
            )
        )

    assert "incident response" in text(exposure="direct", known_exploited=True)
    assert "incident response" not in text(exposure="direct", known_exploited=False)
    assert "incident response" not in text(exposure="none", known_exploited=True)


def test_log4shell_never_recommends_a_vulnerable_version():
    version = {
        "status": "affected",
        "component": "Log4j",
        "installed_version": "2.14.1",
        "fixed_version": "2.15.0",
    }
    steps = generate_remediation(
        "CVE-2021-44228", Severity.critical, "direct", "", version
    )
    assert not any("2.15.0" in step for step in steps)
    assert any("Upgrade Log4j 2.14.1 to 2.17.1" in step for step in steps)


def test_unchecked_version_comes_first():
    steps = generate_remediation(
        "CVE-2022-22963", Severity.high, "none", "", {"status": "unknown"}
    )
    assert steps[0].startswith("Find out whether the service runs")


def test_only_a_confirmed_version_counts_as_a_failed_fix():
    def text(status):
        version = {"status": status, "component": "Go", "installed_version": "1.21.1"}
        return " ".join(
            generate_remediation(
                "CVE-2024-24790",
                Severity.high,
                "none",
                "",
                version,
                prior_status="fixed",
            )
        )

    assert "earlier fix didn't last" in text("affected")
    assert "earlier fix didn't last" not in text("unknown")
