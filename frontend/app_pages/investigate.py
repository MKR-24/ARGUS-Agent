"""Send an alert to a running ARGUS API and show the report."""

import base64
import json
import re
import uuid
from datetime import datetime, timezone

import requests
import streamlit as st
from argus_api import API_URL, api_is_up
from keep import remember, restore
from phone import scroll_to
from report_view import show_report

SERVICES = [
    "user-svc",
    "payment-svc",
    "auth-svc",
    "order-svc",
    "api-gw",
    "inventory-svc",
    "notify-svc",
    "report-svc",
    "admin-svc",
    "pg-main",
    "pg-order",
    "redis-session",
    "vault-01",
    "kafka-01",
    "grafana",
    "lb-01",
]


def investigate(alert: dict, status) -> dict:
    """Follow the investigation. Raises RuntimeError with a readable reason."""
    started = requests.post(
        f"{API_URL}/alerts/investigate/stream", json=alert, timeout=10
    )
    if started.status_code == 422:
        problems = "; ".join(
            e["msg"].removeprefix("Value error, ") for e in started.json()["detail"]
        )
        raise RuntimeError(f"The API rejected the alert. {problems}")
    started.raise_for_status()

    event = ""
    url = f"{API_URL}/alerts/{alert['alert_id']}/events"
    with requests.get(url, stream=True, timeout=120) as response:
        response.raise_for_status()
        for raw in response.iter_lines():
            line = raw.decode("utf-8")
            if line.startswith("event:"):
                event = line.split(":", 1)[1].strip()
            if not line.startswith("data:"):
                continue
            data = json.loads(line.split(":", 1)[1])
            if event == "complete":
                return data["report"]
            if event == "error":
                raise RuntimeError(data["message"])
            if event == "agent_start":
                status.update(label=data["message"])
            elif event == "agent_complete":
                status.write(data["message"])
            elif event == "agent_error":
                status.write(f":material/warning: {data['message']}")
    raise RuntimeError("The API ended the investigation without a report.")


st.title("Investigate an alert")

if not api_is_up():
    st.html(
        '<p class="ar-lede">Live investigations need a local ARGUS installation. This '
        "page can't reach its API. The alert queue shows recorded investigations and "
        "works without it.</p>"
    )
    st.page_link("app_pages/alerts.py", label="Open the alert queue")
    st.subheader("Start it on your computer")
    st.markdown(
        "After the setup in the "
        "[README](https://github.com/MKR-24/ARGUS-Agent#quick-start), run this in the "
        "project folder, then reload this page:"
    )
    st.code(
        "docker compose up -d\nuv run uvicorn api.main:app --port 8080", language="bash"
    )
    st.stop()

for field, default in [
    ("service", SERVICES[0]),
    ("cve", "CVE-2021-44228"),
    ("scanner", "trivy"),
    ("rating", "CRITICAL"),
    ("message", ""),
]:
    restore(field, default)

form, result = st.columns([2, 3], gap="large")
with form, st.form("alert"):
    service = st.selectbox("Service", SERVICES, key="service")
    cve = st.text_input("CVE ID", help="Leave empty for a misconfiguration.", key="cve")
    scanner = st.selectbox(
        "Scanner", ["trivy", "grype", "checkov", "snyk"], key="scanner"
    )
    rating = st.selectbox(
        "Scanner's rating", ["CRITICAL", "HIGH", "MEDIUM", "LOW"], key="rating"
    )
    description = st.text_area(
        "Scanner's message", placeholder="Optional", key="message"
    )
    with st.expander("Add screenshots"):
        files = st.file_uploader(
            "Up to 5 images. Reading them needs an Anthropic API key.",
            type=["png", "jpg", "jpeg"],
            accept_multiple_files=True,
        )
    submitted = st.form_submit_button("Investigate", type="primary")
remember("service", "cve", "scanner", "rating", "message")

if submitted:
    st.session_state.pop("live", None)  # never next to another alert's error
    cve = cve.strip().upper()
    if cve and not re.fullmatch(r"CVE-\d{4}-\d+", cve):
        form.error("Write the CVE ID like CVE-2021-44228, or leave it empty.")
    elif len(files) > 5:
        form.error("Remove some screenshots. The limit is 5.")
    else:
        alert = {
            "alert_id": f"WEB-{uuid.uuid4().hex[:8]}",
            "service_id": service,
            "cve_id": cve or None,
            "scanner": scanner,
            "severity_raw": rating,
            "description": description.strip()
            or f"{cve or 'Misconfiguration'} reported in {service}.",
            "evidence_images": [base64.b64encode(f.getvalue()).decode() for f in files],
        }
        with result, st.container(key="live_status"):
            scroll_to(".st-key-live_status", alert["alert_id"], "to_status")
            status = st.status("Starting", expanded=True)
            try:
                report = investigate(alert, status)
            except (requests.RequestException, RuntimeError) as e:
                status.update(label="Investigation failed", state="error")
                st.error(str(e))
            else:
                seconds = report["mean_time_to_investigate_seconds"]
                status.update(
                    label=f"Finished in {seconds:.1f} seconds",
                    state="complete",
                    expanded=False,
                )
                del alert["evidence_images"]
                now = datetime.now(timezone.utc).isoformat()
                st.session_state.live = (alert, report, now)

if "live" in st.session_state:
    alert, report, at = st.session_state.live
    with result, st.container(border=True, key="live_report"):
        show_report(alert, report, at)
    if submitted:
        scroll_to(".st-key-live_report", alert["alert_id"], "to_report")
elif not submitted:
    result.html(
        '<p class="ar-lede">The report appears here, usually within 10 seconds.</p>'
    )
