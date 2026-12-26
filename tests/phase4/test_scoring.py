"""Unit tests for the benchmark scoring."""

import pytest

from benchmark.runner import CATEGORIES, load_alerts, load_expected
from benchmark.scoring import EXACT_FIELDS, score_report, summarise

EXPECTED = {
    "severity": "CRITICAL",
    "cvss_score": 10.0,
    "affected": "affected",
    "exposure": "direct",
    "reachable_from_internet": True,
    "known_exploited_since": "2021-12-10",
    "prior_exposure_count": 5,
    "prior_status": "open",
    "duplicate_of": "scan-001",
    "data_gaps": [],
}
CORRECT = dict(EXPECTED)


def failed(report, expected=EXPECTED):
    checks = score_report(report, expected)
    return {name for name, c in checks.items() if not c["passed"]}


def test_correct_report_passes():
    assert failed(CORRECT) == set()


def test_empty_report_fails_everything():
    assert failed({}) == {*EXACT_FIELDS, "data_gaps"}


@pytest.mark.parametrize(
    "field, wrong",
    [
        ("severity", "HIGH"),
        ("reachable_from_internet", False),
        ("cvss_score", 9.8),
        ("prior_exposure_count", 0),
        ("affected", "not_affected"),
        ("exposure", "none"),
        ("duplicate_of", None),
    ],
)
def test_each_wrong_answer_fails(field, wrong):
    assert failed({**CORRECT, field: wrong}) == {field}


def test_report_without_databases_fails():
    """The first version of this benchmark scored such reports as complete."""
    report = {
        **CORRECT,
        "reachable_from_internet": None,
        "prior_exposure_count": None,
        "data_gaps": ["Reachability unknown (...)", "Scan history unavailable (...)"],
    }
    assert failed(report) == {
        "reachable_from_internet",
        "prior_exposure_count",
        "data_gaps",
    }


def test_nvd_outage_is_not_mistaken_for_an_unknown_cve():
    expected = {**EXPECTED, "cvss_score": None, "data_gaps": ["not found in NVD"]}
    report = {**CORRECT, "cvss_score": None}
    assert not failed(
        {**report, "data_gaps": ["CVSS unavailable (CVE-1 not found in NVD)"]}, expected
    )
    assert failed(
        {**report, "data_gaps": ["CVSS unavailable (NVD API returned 403)"]}, expected
    ) == {"data_gaps"}


def test_bounds_and_mitre():
    expected = {
        **EXPECTED,
        "epss_min": 0.9,
        "confidence_min": 0.7,
        "mitre_techniques": ["T1190", "T1059"],
    }
    good = {
        **CORRECT,
        "epss_score": 0.97,
        "confidence": {"overall": 0.86},
        "mitre_attack_tags": [{"technique_id": t} for t in ("T1059", "T1071", "T1190")],
    }
    assert failed(good, expected) == set()
    assert failed(CORRECT, expected) == {
        "epss_min",
        "confidence_min",
        "mitre_techniques",
    }


def test_every_alert_has_complete_expected_answers():
    alerts = load_alerts(CATEGORIES)
    expected = load_expected()
    assert len(alerts) == 52
    assert {a["alert_id"] for a in alerts} == set(expected)
    for answers in expected.values():
        assert {*EXACT_FIELDS, "data_gaps"} <= set(answers)


def test_summary_counts():
    def result(severity, error=None):
        checks = score_report({**CORRECT, "severity": severity}, EXPECTED)
        return {
            "category": "real",
            "scanner_severity": "HIGH",
            "elapsed_seconds": 2.0,
            "error": error,
            "passed": all(c["passed"] for c in checks.values()),
            "checks": checks,
        }

    summary = summarise([result("CRITICAL"), result("HIGH")])
    assert summary["fully_correct"] == {"passed": 1, "total": 2}
    assert summary["checks"]["severity"] == {"passed": 1, "total": 2}
    assert summary["checks"]["cvss_score"] == {"passed": 2, "total": 2}
    assert summary["scanner_severity_baseline"] == {
        "correct": 0,
        "too_low": 2,
        "too_high": 0,
        "total": 2,
    }
