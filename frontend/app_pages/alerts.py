"""The recorded alert queue."""

import streamlit as st
from alert_list import alert_list
from keep import remember, restore
from report_view import show_report
from triage import (
    ATTACKED,
    LABELS,
    action,
    change,
    day,
    elsewhere,
    load_demo,
    matches,
    next_open,
    sort_entries,
)

FILTERS = {
    "Rated higher": lambda e: change(e["alert"], e["report"]) > 0,
    "Rated lower": lambda e: change(e["alert"], e["report"]) < 0,
    ATTACKED: lambda e: bool(e["report"]["known_exploited_since"]),
}


@st.cache_data
def recorded() -> dict:
    return load_demo()


def show_all() -> None:
    st.session_state.filter = None
    st.session_state.search = ""


def pick(alert_id: str | None = None) -> None:
    """From the list, or from a button that names the alert."""
    st.session_state.selected = alert_id or st.session_state.queue.picked
    if alert_id:
        show_all()  # a filter could hide the alert


def finish(alert_id: str, following: str | None) -> None:
    done.add(alert_id)
    if following:
        st.session_state.selected = following
    st.toast(f"{by_id[alert_id]['report']['service_id']} moved to Done")


def reopen(alert_id: str) -> None:
    done.discard(alert_id)


restore("offline", False)
restore("filter")
restore("search", "")
data = recorded()
offline = st.session_state.offline
run = data["graph_offline" if offline else "normal"]
entries = sort_entries(run["entries"])
by_id = {e["alert"]["alert_id"]: e for e in entries}
# The two recordings are separate exercises, so each has its own progress
done = st.session_state.setdefault("done", {}).setdefault(offline, set())
left_to_do = [action(e["report"]) for i, e in by_id.items() if i not in done]

# The address names the alert, so that it can be shared and survives a reload.
# If it changed since the last run, the person followed a link.
linked = st.query_params.get("alert")
if linked in by_id and linked != st.session_state.get("address"):
    st.session_state.selected = linked
    if st.session_state.get("address"):
        show_all()

if left_to_do:
    st.title(
        f"{len(left_to_do)} alerts: {left_to_do.count('now') or 'none'} to act on now, "
        f"{left_to_do.count('close') or 'none'} to close",
        anchor=False,
    )
else:
    st.title("All alerts are done", anchor=False)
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
        "is the installed version affected, can the internet reach it, do attackers use "
        "it, and has someone already dealt with it?</p>"
    )
st.html(
    f'<p class="ar-lede"><b>Recorded on {day(run["recorded_at"])}</b> from real ARGUS '
    "runs with live NVD and EPSS data. The company, its services and its scan history "
    "are made up.</p>"
)
st.toggle(
    "Demo: show the same alerts with the attack graph database down", key="offline"
)

left, right = st.columns([11, 9], gap="medium")
with left:
    text = st.text_input(
        "Search",
        placeholder="Search by service, CVE, software or team",
        label_visibility="collapsed",
        key="search",
    )
    chosen = st.pills(
        "Show only",
        list(FILTERS),
        format_func=lambda name: f"{name}: {sum(map(FILTERS[name], entries))}",
        label_visibility="collapsed",
        key="filter",
    )
    remember("offline", "filter", "search")
    shown = [
        e for e in entries if (not chosen or FILTERS[chosen](e)) and matches(e, text)
    ]
    # In the order of the list, which has finished alerts at the end
    shown.sort(key=lambda e: e["alert"]["alert_id"] in done)
    ids = [e["alert"]["alert_id"] for e in shown]
    if st.session_state.get("selected") not in ids:
        st.session_state.selected = ids[0] if ids else None
    selected = st.session_state.selected
    if shown:
        alert_list(
            shown,
            selected,
            key="queue",
            on_pick=pick,
            done=frozenset(done),
            unfold=bool(chosen or text),
        )
    else:
        st.info("No alerts match your search and filter.")
        st.button("Show all alerts", on_click=show_all)

if selected:
    st.session_state.address = selected  # alert_list puts it in the address


def progress_button() -> None:
    if selected in done:
        st.button("Reopen", on_click=reopen, args=[selected])
        return
    closes = action(by_id[selected]["report"]) == "close"
    st.button(
        "Close as not affected" if closes else "Mark as handled",
        type="primary",
        on_click=finish,
        args=[selected, next_open(shown, done | {selected}, selected)],
        help="Moves it to Done. The demo forgets this when you reload the page.",
    )


if selected:
    entry = by_id[selected]
    report = entry["report"]
    st.set_page_config(
        page_title=f"{report['cve_id']} in {report['service_id']} | ARGUS"
    )
    with right, st.container(border=True, key="report"):
        show_report(entry["alert"], report, run["recorded_at"], progress_button)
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
