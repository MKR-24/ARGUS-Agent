"""The recorded alert queue."""

import streamlit as st
from alert_list import alert_list
from report_view import show_exports, show_report
from triage import (
    LABELS,
    action,
    change,
    day,
    elsewhere,
    load_demo,
    sort_entries,
)

FILTERS = {
    "Rated higher": lambda e: change(e["alert"], e["report"]) > 0,
    "Rated lower": lambda e: change(e["alert"], e["report"]) < 0,
    "Exploited": lambda e: bool(e["report"]["known_exploited_since"]),
}


@st.cache_data
def recorded() -> dict:
    return load_demo()


def pick(alert_id: str | None = None) -> None:
    """From the list, or from a button that names the alert."""
    st.session_state.selected = alert_id or st.session_state.queue.picked
    if alert_id:
        st.session_state.filter = None  # it could hide the alert


data = recorded()
offline = st.session_state.get("offline", False)
run = data["graph_offline" if offline else "normal"]
entries = sort_entries(run["entries"])
groups = [action(e["report"]) for e in entries]

st.title(
    f"{len(entries)} alerts: {groups.count('now')} to act on now, "
    f"{groups.count('close') or 'none'} to close"
)
if offline:
    st.html(
        '<p class="ar-lede"><b>Same alerts, with the attack graph database stopped.</b> '
        "ARGUS can't see exposure or installed versions, so it closes nothing, treats "
        "every service as exposed and lowers its confidence. A failed lookup never makes "
        "an alert look safer.</p>"
    )
else:
    st.html(
        '<p class="ar-lede">The scanner rates the CVE. ARGUS rates it on your service: '
        "is the installed version affected, can the internet reach it, is it being "
        "exploited, and has someone already dealt with it?</p>"
    )
st.html(
    f'<p class="ar-lede"><b>Recorded on {day(run["recorded_at"])}</b> from real ARGUS '
    "runs with live NVD and EPSS data. The company, its services and its scan history "
    "are made up.</p>"
)

left, right = st.columns([11, 9], gap="medium")
with left:
    with st.container(horizontal=True, vertical_alignment="center"):
        chosen = st.pills(
            "Show only",
            list(FILTERS),
            format_func=lambda name: f"{name}: {sum(map(FILTERS[name], entries))}",
            label_visibility="collapsed",
            key="filter",
        )
        st.toggle("Attack graph offline", key="offline")
    shown = [e for e in entries if not chosen or FILTERS[chosen](e)]
    ids = [e["alert"]["alert_id"] for e in shown]
    if st.session_state.get("selected") not in ids:
        st.session_state.selected = ids[0] if ids else None
    if shown:
        alert_list(shown, st.session_state.selected, key="queue", on_pick=pick)
    else:
        st.info("No alerts match this filter.")

entry = next(
    (e for e in shown if e["alert"]["alert_id"] == st.session_state.selected), None
)
if entry:
    with right, st.container(border=True, key="report"):
        show_report(entry["alert"], entry["report"], run["recorded_at"])
        others = elsewhere(entry, entries)
        if others:
            st.markdown("**Same CVE on other services**")
            for other in others:
                report = other["report"]
                version = report["installed_version"] or "version unknown"
                st.button(
                    f"{report['service_id']}: {LABELS[report['severity']]}, "
                    f"{report['component'] or ''} {version}".replace("  ", " "),
                    key=f"other-{other['alert']['alert_id']}",
                    on_click=pick,
                    args=[other["alert"]["alert_id"]],
                )
        show_exports(entry["alert"], entry["report"])
