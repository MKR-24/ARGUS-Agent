"""Streamlit forgets a widget's value when its page isn't shown. This remembers it."""

from typing import Any

import streamlit as st


def restore(key: str, default: Any = None) -> None:
    """Call before the widget with this key."""
    if key not in st.session_state:
        st.session_state[key] = st.session_state.get(f"kept_{key}", default)


def remember(*keys: str) -> None:
    """Call after the widgets with these keys."""
    for key in keys:
        st.session_state[f"kept_{key}"] = st.session_state[key]


def forget(*keys: str) -> None:
    for key in keys:
        st.session_state.pop(f"kept_{key}", None)
