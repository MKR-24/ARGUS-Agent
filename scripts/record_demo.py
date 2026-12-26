"""
Record real investigations for the demo queue in the web page.

Usage, with Neo4j and Qdrant seeded:
    uv run python -m scripts.record_demo                 # everything working
    docker compose stop neo4j
    uv run python -m scripts.record_demo graph_offline   # attack graph down

Each run replaces its own half of frontend/demo_data.json. No model is called.
"""

import argparse
import asyncio
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv

from agent.graph import run_investigation
from benchmark.runner import load_alerts

OUTPUT = Path(__file__).parent.parent / "frontend" / "demo_data.json"
# The benchmark's made-up CVEs and injection tests don't belong in a work queue
CATEGORIES = ["real", "triage"]


async def record() -> list[dict]:
    # NVD allows 5 requests per 30 seconds without an API key, 50 with one
    interval = 1.0 if os.environ.get("NVD_API_KEY") else 6.5
    entries = []
    alerts = load_alerts(CATEGORIES)
    for i, alert in enumerate(alerts, 1):
        started = time.monotonic()
        report = await run_investigation(
            alert_id=alert["alert_id"],
            service_id=alert["service_id"],
            cve_id=alert["cve_id"],
            description=alert["description"],
            severity_raw=alert["severity_raw"],
            with_note=False,
        )
        # A rate limit or outage at NVD would be recorded as if it were normal
        if report["cvss_score"] is None or report["epss_score"] is None:
            raise SystemExit(f"{alert['alert_id']}: {report['data_gaps']}. Run again.")
        report["langsmith_trace_url"] = None
        entries.append({"alert": alert, "report": report})
        print(f"[{i}/{len(alerts)}] {alert['alert_id']} {report['severity'].value}")
        await asyncio.sleep(max(0, interval - (time.monotonic() - started)))
    return entries


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "run", nargs="?", default="normal", choices=["normal", "graph_offline"]
    )
    run = parser.parse_args().run
    load_dotenv()

    entries = asyncio.run(record())
    graph_worked = {e["report"]["exposure"] is not None for e in entries}
    if graph_worked != {run == "normal"}:
        raise SystemExit(f"Neo4j's state doesn't fit the '{run}' run. Nothing saved.")

    data = json.loads(OUTPUT.read_text("utf-8")) if OUTPUT.exists() else {}
    data[run] = {
        "recorded_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "entries": entries,
    }
    OUTPUT.write_text(json.dumps(data, indent=1) + "\n", "utf-8")
    print(f"Saved to {OUTPUT}")


if __name__ == "__main__":
    main()
