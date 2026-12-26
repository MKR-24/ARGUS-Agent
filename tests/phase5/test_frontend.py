"""The web page's recorded queue, and the logic that sorts it."""

import json
import sys
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from benchmark.scoring import score_report

ROOT = Path(__file__).parent.parent.parent
sys.path.insert(0, str(ROOT / "frontend"))

import triage  # noqa: E402

DEMO = triage.load_demo()
EXPECTED = json.loads((ROOT / "benchmark/ground_truth/expected.json").read_text())


def test_recorded_reports_match_the_expected_answers():
    for entry in DEMO["normal"]["entries"]:
        checks = score_report(entry["report"], EXPECTED[entry["alert"]["alert_id"]])
        assert all(c["passed"] for c in checks.values()), entry["alert"]["alert_id"]


def test_without_the_attack_graph_nothing_is_closed_or_rated_lower():
    normal = {e["alert"]["alert_id"]: e["report"] for e in DEMO["normal"]["entries"]}
    for entry in DEMO["graph_offline"]["entries"]:
        report = entry["report"]
        before = normal[entry["alert"]["alert_id"]]
        assert triage.action(report) != "close"
        assert triage.SEVERITIES.index(report["severity"]) >= triage.SEVERITIES.index(
            before["severity"]
        )
        assert report["confidence"]["overall"] <= 0.5
        assert report["data_gaps"]


def test_queue_starts_with_exploited_criticals_and_ends_with_closable_alerts():
    entries = triage.sort_entries(DEMO["normal"]["entries"])
    assert triage.action(entries[0]["report"]) == "now"
    assert "Exploited" in triage.tags(entries[0]["report"])
    assert triage.action(entries[-1]["report"]) == "close"


def test_ticket_has_the_reason_and_what_is_unknown():
    entry = DEMO["graph_offline"]["entries"][0]
    text = triage.ticket(entry["alert"], entry["report"])
    assert entry["report"]["severity_reason"] in text
    assert "Not known:" in text


@pytest.fixture
def app(monkeypatch):
    monkeypatch.setenv("ARGUS_API_URL", "http://127.0.0.1:9")  # nothing listens
    # The component registers on import, and every test has its own registry
    monkeypatch.delitem(sys.modules, "alert_list", raising=False)
    return AppTest.from_file(str(ROOT / "frontend/app.py"), default_timeout=20).run()


def test_start_page_comes_first_and_leads_to_the_queue(app):
    assert not app.exception
    assert app.title[0].value == "Know which alerts matter"
    app.button[0].click().run()
    assert not app.exception
    assert app.title[0].value.startswith("32 alerts")


def test_queue_page_works_without_any_service(app):
    app.switch_page("app_pages/alerts.py").run()
    assert not app.exception
    assert app.title[0].value.startswith("32 alerts")
    app.toggle(key="offline").set_value(True).run()
    assert not app.exception
    assert "none to close" in app.title[0].value


@pytest.mark.parametrize("page", ["investigate", "rules"])
def test_other_pages_open_without_the_api(app, page):
    app.switch_page(f"app_pages/{page}.py").run()
    assert not app.exception
    assert app.title


def test_alert_text_cannot_add_markup():
    import report_view

    entry = json.loads(json.dumps(DEMO["normal"]["entries"][0]))
    entry["alert"]["description"] = "<img src=x onerror=alert(1)>"
    html = report_view._verdict(entry["alert"], entry["report"])
    assert "<img" not in html


def test_same_cve_lists_each_service_once():
    entries = DEMO["normal"]["entries"]
    entry = next(e for e in entries if e["alert"]["alert_id"] == "TRI-002")
    others = triage.elsewhere(entry, entries)
    assert [o["report"]["service_id"] for o in others] == ["user-svc"]
