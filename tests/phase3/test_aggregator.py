from agent.nodes.aggregator import (
    calculate_confidence,
    calculate_severity,
    generate_remediation,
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
    assert "Apply vendor security patch for the affected component" in steps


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
