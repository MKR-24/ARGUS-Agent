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
    assert triage.ATTACKED in triage.tags(entries[0]["report"])
    assert triage.action(entries[-1]["report"]) == "close"


def test_ticket_has_the_reason_and_what_is_unknown():
    entry = DEMO["graph_offline"]["entries"][0]
    text = triage.ticket(entry["alert"], entry["report"])
    assert entry["report"]["severity_reason"] in text
    assert "Not known:" in text


@pytest.fixture
def app(monkeypatch):
    monkeypatch.setenv("ARGUS_API_URL", "http://127.0.0.1:9")  # nothing listens
    # The components register on import, and every test has its own registry
    for module in ("alert_list", "phone"):
        monkeypatch.delitem(sys.modules, module, raising=False)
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


def test_search_needs_every_word():
    entries = DEMO["normal"]["entries"]
    found = [e for e in entries if triage.matches(e, "log4j payments")]
    assert {e["report"]["service_id"] for e in found} == {"payment-svc"}
    assert len(found) == 2


def test_finished_alerts_are_counted_and_the_next_one_opens(app):
    app.switch_page("app_pages/alerts.py").run()
    first = app.session_state["selected"]
    next(b for b in app.button if b.label == "Mark as handled").click().run()
    assert not app.exception
    assert app.title[0].value.startswith("31 alerts: 7 to act on now")
    assert app.session_state["selected"] != first


def test_a_link_opens_its_alert(app):
    app.switch_page("app_pages/alerts.py")
    app.query_params["alert"] = "TRI-002"
    app.run()
    assert not app.exception
    assert app.session_state["selected"] == "TRI-002"


def test_a_search_without_results_offers_a_way_back(app):
    app.switch_page("app_pages/alerts.py").run()
    app.text_input(key="search").set_value("nothing like this").run()
    assert not app.exception
    next(b for b in app.button if b.label == "Show all alerts").click().run()
    assert app.session_state["selected"]


def test_queue_settings_survive_another_page(app):
    app.switch_page("app_pages/alerts.py").run()
    app.toggle(key="offline").set_value(True).run()
    app.switch_page("app_pages/rules.py").run()
    app.switch_page("app_pages/alerts.py").run()
    assert app.toggle(key="offline").value is True


def test_known_blocker_is_shown_with_the_verdict():
    import report_view

    report = next(
        e["report"]
        for e in DEMO["normal"]["entries"]
        if e["alert"]["alert_id"] == "REAL-001"
    )
    html = report_view._known(report, DEMO["normal"]["recorded_at"])
    assert "Already open for" in html
    assert "blocked by a vendor library" in html
