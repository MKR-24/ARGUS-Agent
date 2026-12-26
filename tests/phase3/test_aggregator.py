from agent.nodes.aggregator import (
    calculate_confidence,
    calculate_severity,
    generate_remediation,
)
from agent.models import Severity


def test_critical_severity():
    assert calculate_severity(10.0, 0.99, True) == Severity.critical


def test_high_severity_by_cvss():
    assert calculate_severity(7.5, 0.1, False) == Severity.high


def test_no_cvss_uses_scanner_severity():
    assert calculate_severity(None, None, False, "CRITICAL") == Severity.critical
    assert calculate_severity(None, None, True, "low") == Severity.low


def test_unrecognised_scanner_severity_is_not_hidden():
    assert calculate_severity(None, None, False, "UNKNOWN") == Severity.medium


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
        "CVE-2023-46604", Severity.critical, True, "ActiveMQ deserialization"
    )
    assert "Apply vendor security patch for the affected component" in steps
