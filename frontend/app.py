"""
ARGUS web page: a start page, a recorded alert queue, live investigations, and the rating rules.

Only live investigations need services, so this file can be hosted on its own. Colours and
fonts are set in .streamlit/config.toml.
"""

from pathlib import Path

import streamlit as st
from phone import close_menu
from report_view import STYLES

st.set_page_config(page_title="ARGUS", page_icon=":material/visibility:", layout="wide")
st.logo(Path(__file__).parent / "assets" / "logo.svg", size="large")
st.html(STYLES)

page = st.navigation(
    [
        st.Page(
            "app_pages/start.py", title="Start", icon=":material/home:", default=True
        ),
        st.Page("app_pages/alerts.py", title="Alert queue", icon=":material/list:"),
        st.Page(
            "app_pages/investigate.py", title="Investigate", icon=":material/search:"
        ),
        st.Page("app_pages/rules.py", title="How it decides", icon=":material/rule:"),
    ],
    position="top",
)
st.set_page_config(page_title=f"{page.title} | ARGUS")
page.run()
close_menu(page.title)
