"""The first page: what ARGUS does, a few sample alerts, and where to go next."""

import streamlit as st
from alert_list import alert_list
from argus_api import api_is_up
from keep import forget
from triage import load_demo

SETUP_GUIDE = "https://github.com/MKR-24/ARGUS-Agent#quick-start"
# One CVE on two services, then one alert rated higher and one rated lower
SAMPLE = ["REAL-001", "TRI-002", "REAL-004", "REAL-008"]


def pick() -> None:
    st.session_state.selected = st.session_state.preview.picked
    st.session_state.open_queue = True
    forget("offline", "filter", "search")  # they could hide or change the alert


# Coming back to the queue with an address must not count as following a link
st.session_state.pop("address", None)

# Pages can't be switched inside a callback
if st.session_state.pop("open_queue", False):
    st.switch_page("app_pages/alerts.py")

entries = load_demo()["normal"]["entries"]
by_id = {e["alert"]["alert_id"]: e for e in entries}
live = api_is_up()

text, sample = st.columns([9, 10], gap="large")
with text:
    st.title("Know which alerts matter", anchor=False)
    st.html(
        '<p class="ar-intro">ARGUS investigates vulnerability alerts from scanners such '
        "as Trivy and Grype. It checks each one against your own services and says "
        "what to fix now and what to close.</p>"
    )
    with st.container(horizontal=True, vertical_alignment="center"):
        if st.button(
            "Open the alert queue", type="primary", icon=":material/arrow_forward:"
        ):
            st.switch_page("app_pages/alerts.py")
        if live:
            if st.button("Investigate an alert"):
                st.switch_page("app_pages/investigate.py")
        else:
            st.link_button("Set it up on your computer", SETUP_GUIDE)
    st.html(
        '<p class="ar-lede">The queue holds recorded investigations of a made-up '
        "company, run with real vulnerability data. "
        + (
            "The ARGUS API is running, so you can also investigate alerts live.</p>"
            if live
            else "Live investigations need your own installation.</p>"
        )
    )
with sample:
    st.html(
        '<p class="ar-lede ar-sample"><b>Sample</b> Log4Shell is critical on one '
        "service and doesn't affect the next:</p>"
    )
    alert_list(
        [by_id[i] for i in SAMPLE], None, key="preview", on_pick=pick, titles=False
    )

st.space("medium")
st.header("How it works", anchor=False)
st.html("""
<ol class="ar-steps">
  <li><h3>Look up the CVE</h3><p>NVD, EPSS and CISA's list say how severe it is and
  whether attackers use it.</p></li>
  <li><h3>Check your services</h3><p>Is the installed version affected, can the internet
  reach it, and has someone dealt with it before?</p></li>
  <li><h3>Rate it</h3><p>Fixed rules set the rating and say why. No AI model takes part
  in it.</p></li>
  <li><h3>Say what to do</h3><p>The report lists the next steps, the evidence, and
  anything ARGUS couldn't check.</p></li>
</ol>""")
