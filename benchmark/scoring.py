"""
Compare an incident report with the expected answers for its alert.

Every alert has expected values for EXACT_FIELDS and an expected list of failed
lookups. They were written from NVD, CISA and the seed data, not from reports. A few also have bounds on EPSS or confidence,
or MITRE techniques that must be present.

Expected severities follow the rating rules in agent/nodes/aggregator.py,
applied by hand to those facts. The benchmark
therefore tests whether ARGUS finds the right data and applies the rules, not
whether the rules match an analyst's judgement.
"""

from typing import Any

EXACT_FIELDS = [
    "severity",
    "cvss_score",
    "affected",
    "exposure",
    "reachable_from_internet",
    "known_exploited_since",
    "prior_exposure_count",
    "prior_status",
    "duplicate_of",
]


SEVERITY_ORDER = ["INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL"]


def _gaps_match(gaps: list[str], expected: list[str]) -> bool:
    """Every expected failure is reported, and nothing else failed."""
    return len(gaps) == len(expected) and all(
        any(phrase in gap for gap in gaps) for phrase in expected
    )


def score_report(
    report: dict[str, Any], expected: dict[str, Any]
) -> dict[str, dict[str, Any]]:
    """Return {check: {passed, expected, actual}} for every expected answer."""
    checks = {}

    def check(name, passed, want, got):
        checks[name] = {"passed": bool(passed), "expected": want, "actual": got}

    for field in EXACT_FIELDS:
        # A missing key is not the same as a null answer
        got = report.get(field, "missing")
        check(field, got == expected[field], expected[field], got)

    gaps = report.get("data_gaps")
    check(
        "data_gaps",
        gaps is not None and _gaps_match(gaps, expected["data_gaps"]),
        expected["data_gaps"],
        gaps,
    )

    if "epss_min" in expected:
        epss = report.get("epss_score")
        want = expected["epss_min"]
        check("epss_min", epss is not None and epss >= want, want, epss)

    confidence = (report.get("confidence") or {}).get("overall")
    if "confidence_min" in expected:
        want = expected["confidence_min"]
        check(
            "confidence_min",
            confidence is not None and confidence >= want,
            want,
            confidence,
        )
    if "confidence_max" in expected:
        want = expected["confidence_max"]
        check(
            "confidence_max",
            confidence is not None and confidence <= want,
            want,
            confidence,
        )

    if "mitre_techniques" in expected:
        got = [t["technique_id"] for t in report.get("mitre_attack_tags") or []]
        want = expected["mitre_techniques"]
        check("mitre_techniques", set(want) <= set(got), want, got)

    return checks


def summarise(results: list[dict[str, Any]]) -> dict[str, Any]:
    """Aggregate scored alerts into counts, as {passed, total} per check."""

    def count(outcomes) -> dict[str, int]:
        outcomes = list(outcomes)
        return {"passed": sum(outcomes), "total": len(outcomes)}

    def severity_errors(ratings) -> dict[str, int]:
        """Too low means a missed problem, too high means wasted work."""
        pairs = [
            (SEVERITY_ORDER.index(got), SEVERITY_ORDER.index(want))
            for got, want in ratings
            if got in SEVERITY_ORDER
        ]
        return {
            "correct": sum(got == want for got, want in pairs),
            "too_low": sum(got < want for got, want in pairs),
            "too_high": sum(got > want for got, want in pairs),
            "total": len(results),
        }

    names = dict.fromkeys(name for r in results for name in r["checks"])
    categories = dict.fromkeys(r["category"] for r in results)
    times = [r["elapsed_seconds"] for r in results if not r["error"]]
    return {
        "total_alerts": len(results),
        "errors": sum(1 for r in results if r["error"]),
        "fully_correct": count(r["passed"] for r in results),
        "fully_correct_by_category": {
            c: count(r["passed"] for r in results if r["category"] == c)
            for c in categories
        },
        "checks": {
            name: count(
                r["checks"][name]["passed"] for r in results if name in r["checks"]
            )
            for name in names
        },
        "severity": severity_errors(
            (
                r["checks"]["severity"]["actual"],
                r["checks"]["severity"]["expected"],
            )
            for r in results
        ),
        # What you would score by copying the scanner's severity
        "scanner_severity_baseline": severity_errors(
            (r["scanner_severity"], r["checks"]["severity"]["expected"])
            for r in results
        ),
        "avg_investigation_seconds": round(sum(times) / len(times), 2)
        if times
        else None,
    }
