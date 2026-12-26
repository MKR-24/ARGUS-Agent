"""The rating rules, how well they do on the benchmark, and what they miss."""

import json
from pathlib import Path

import streamlit as st
from triage import COLORS, LABELS, day

RESULTS = Path(__file__).parent.parent.parent / "benchmark_results.json"

# Keep in step with rate_severity in agent/nodes/aggregator.py
RULES = [
    ("INFORMATIONAL", "The installed version is outside every affected range"),
    (None, "There is no CVSS score. At least High if CISA lists the CVE"),
    (
        "CRITICAL",
        "Exposed, and CVSS is 9.0 or higher, or 7.0 or higher and on CISA's list",
    ),
    (
        "HIGH",
        "CVSS is 7.0 or higher, or on CISA's list, or exposed with EPSS above 30%",
    ),
    ("MEDIUM", "CVSS is 4.0 or higher, or there is any path from the internet"),
    ("LOW", "Everything else"),
]


def rating(severity: str | None) -> str:
    if severity is None:
        return "The scanner's rating"
    return f'<i style="background:{COLORS[severity]}"></i>{LABELS[severity]}'


st.title("How ARGUS decides")
st.html(
    '<p class="ar-lede">Fixed rules set every rating, so the same facts always give the '
    "same answer and you can check why. No AI model takes part in the rating.</p>"
)

rows = "".join(f"<tr><td>{rating(s)}</td><td>{when}</td></tr>" for s, when in RULES)
st.subheader("The first rule that matches wins")
st.html(f'<table class="ar-table"><tr><th>Rating</th><th>When</th></tr>{rows}</table>')
st.html(
    '<div class="ar-prose">“Exposed” means that only load balancers and gateways sit '
    "between the internet and the service. A service behind another service counts as "
    "exposed if its criticality is high. If ARGUS can't tell, it assumes the service is "
    "exposed.</div>"
)

results = json.loads(RESULTS.read_text("utf-8"))
argus = results["summary"]["severity"]
scanner = results["summary"]["scanner_severity_baseline"]
st.subheader("Benchmark")
body = "".join(
    f"<tr><td>{name}</td><td>{r['correct']} of {r['total']}</td>"
    f"<td>{r['too_low']}</td><td>{r['too_high']}</td></tr>"
    for name, r in [("Copying the scanner", scanner), ("ARGUS", argus)]
)
st.html(
    '<table class="ar-table"><tr><th>Rating by</th><th>As expected</th><th>Too low</th>'
    f"<th>Too high</th></tr>{body}</table>"
)
st.html(
    '<div class="ar-prose"><p>This shows that ARGUS finds the right facts and applies '
    "its rules. It doesn't show that the rules match an analyst's judgement: the same "
    "rules were used to write the expected ratings, and ARGUS was developed against "
    f"these {argus['total']} alerts. Expect lower scores on new ones. "
    f"Run on {day(results['run_at'])}.</p></div>"
)

st.subheader("What it can't tell you")
st.html(
    """<div class="ar-prose"><ul>
<li>Whether your code uses the vulnerable feature. Exposure is about network paths only.</li>
<li>Whether a Linux distribution has backported the fix. Those findings stay open.</li>
<li>Whether the inventory is right. Confirm the running version before you close an alert.</li>
<li>Whether someone is attacking you. ARGUS reads scanner alerts, not logs.</li>
</ul></div>"""
)
