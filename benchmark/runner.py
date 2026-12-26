"""
ARGUS benchmark runner.
Runs the 52 alerts through the agent and compares each report with the
expected answers in ground_truth/expected.json.

Needs Neo4j and Qdrant with the seed data, and access to NVD and EPSS.
"""

import argparse
import asyncio
import json
import logging
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

from agent.graph import run_investigation
from benchmark.scoring import score_report, summarise

load_dotenv()
logger = logging.getLogger(__name__)

BENCHMARK_DIR = Path(__file__).parent
CATEGORIES = ["real", "synthetic", "adversarial", "triage"]
RESULTS_PATH = Path("benchmark_results.json")


def load_alerts(categories: list[str]) -> list[dict]:
    alerts = []
    for category in categories:
        path = BENCHMARK_DIR / "alerts" / category / "alerts.json"
        alerts.extend(json.loads(path.read_text()))
    return alerts


def load_expected() -> dict[str, dict]:
    path = BENCHMARK_DIR / "ground_truth" / "expected.json"
    return json.loads(path.read_text())


async def run_alert(alert: dict, expected: dict) -> dict[str, Any]:
    """Investigate one alert and score the report."""
    start = time.monotonic()
    report, error = {}, None
    try:
        report = await run_investigation(
            alert_id=alert["alert_id"],
            service_id=alert["service_id"],
            cve_id=alert.get("cve_id"),
            description=alert["description"],
            severity_raw=alert["severity_raw"],
            with_note=False,  # benchmark/notes.py covers the model
        )
    except Exception as e:
        logger.exception("Alert %s failed", alert["alert_id"])
        error = str(e) or type(e).__name__
    elapsed = round(time.monotonic() - start, 2)

    checks = score_report(report, expected)
    return {
        "alert_id": alert["alert_id"],
        "category": alert["category"],
        "scanner_severity": alert["severity_raw"],
        "elapsed_seconds": elapsed,
        "error": error,
        "passed": error is None and all(c["passed"] for c in checks.values()),
        "checks": checks,
    }


async def run_benchmark(categories: list[str]) -> dict[str, Any]:
    alerts = load_alerts(categories)
    expected = load_expected()
    # NVD allows 5 requests per 30 seconds without an API key, 50 with one
    interval = 1.0 if os.environ.get("NVD_API_KEY") else 6.5

    results = []
    for i, alert in enumerate(alerts, 1):
        started = time.monotonic()
        result = await run_alert(alert, expected[alert["alert_id"]])
        results.append(result)
        failed = [name for name, c in result["checks"].items() if not c["passed"]]
        print(
            f"[{i}/{len(alerts)}] {alert['alert_id']} "
            f"{'ok' if result['passed'] else 'FAILED: ' + ', '.join(failed)}",
            flush=True,
        )
        if i < len(alerts):
            await asyncio.sleep(max(0, interval - (time.monotonic() - started)))

    return {
        "run_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "summary": summarise(results),
        "per_alert": results,
    }


def print_results(results: dict[str, Any]) -> None:
    summary = results["summary"]

    def line(label, count):
        print(f"{label:<28}{count['passed']}/{count['total']}")

    print("\nARGUS BENCHMARK RESULTS")
    line("Fully correct reports", summary["fully_correct"])
    for category, count in summary["fully_correct_by_category"].items():
        line(f"  {category}", count)
    print("By check")
    for name, count in summary["checks"].items():
        line(f"  {name}", count)
    for label, key in [
        ("Severity by ARGUS", "severity"),
        ("Severity by scanner", "scanner_severity_baseline"),
    ]:
        s = summary[key]
        print(
            f"{label:<28}{s['correct']}/{s['total']}, "
            f"{s['too_low']} too low, {s['too_high']} too high"
        )
    print(f"{'Errors':<28}{summary['errors']}")
    print(f"{'Avg investigation time':<28}{summary['avg_investigation_seconds']}s")

    for r in results["per_alert"]:
        for name, c in r["checks"].items():
            if not c["passed"]:
                print(
                    f"{r['alert_id']} {name}: expected {c['expected']}, got {c['actual']}"
                )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "categories", nargs="*", metavar="category", help=str(CATEGORIES)
    )
    chosen = parser.parse_args().categories or CATEGORIES
    if unknown := set(chosen) - set(CATEGORIES):
        parser.error(f"unknown category: {', '.join(unknown)}")

    outcome = asyncio.run(run_benchmark(chosen))
    print_results(outcome)
    if chosen == CATEGORIES:
        RESULTS_PATH.write_text(json.dumps(outcome, indent=2) + "\n")
        print(f"\nFull results saved to {RESULTS_PATH}")
    else:
        print("\nPartial run: benchmark_results.json was not changed")
