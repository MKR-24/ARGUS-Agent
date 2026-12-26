"""
Upload ARGUS benchmark results to Braintrust.
Run once after the benchmark completes to get the shareable scorecard URL.
"""

import json
import os
from pathlib import Path

import braintrust
from dotenv import load_dotenv

load_dotenv()


def upload_results():
    results_path = Path("benchmark_results.json")
    if not results_path.exists():
        print("benchmark_results.json not found. Run benchmark first.")
        return

    data = json.loads(results_path.read_text())

    # v1 used scorers that passed even with both databases off
    experiment = braintrust.init(
        project="ARGUS-Agent",
        experiment="benchmark-v2",
        api_key=os.environ["BRAINTRUST_API_KEY"],
    )
    for result in data["per_alert"]:
        checks = result["checks"]
        experiment.log(
            input={"alert_id": result["alert_id"], "category": result["category"]},
            output={name: c["actual"] for name, c in checks.items()},
            expected={name: c["expected"] for name, c in checks.items()},
            scores={
                "fully_correct": int(result["passed"]),
                **{name: int(c["passed"]) for name, c in checks.items()},
            },
            metadata={
                "category": result["category"],
                "elapsed_seconds": result["elapsed_seconds"],
                "error": result["error"],
            },
        )
    print(experiment.summarize())


if __name__ == "__main__":
    upload_results()
