"""What Streamlit leaves out on narrow screens: closing the menu and scrolling."""

import streamlit as st

_JS = """
const states = new WeakMap()
const narrow = () => innerWidth < 900

export default function ({ data, parentElement }) {
  const state = states.get(parentElement) || {}
  states.set(parentElement, state)

  if (data.page !== undefined && data.page !== state.page) {
    const menu = document.querySelector('[data-testid="stSidebar"][aria-expanded="true"]')
    if (narrow() && menu) {
      menu.querySelector('[data-testid="stSidebarCollapseButton"] button')?.click()
    }
    state.page = data.page
  }

  if (data.scrollTo && data.token !== state.token) {
    state.token = data.token
    // The target may be drawn a moment later than this
    let tries = 20
    const scroll = () => {
      const target = document.querySelector(data.scrollTo)
      if (!target) return tries-- > 0 && setTimeout(scroll, 100)
      const calm = matchMedia("(prefers-reduced-motion: reduce)").matches
      target.scrollIntoView({ block: "start", behavior: calm ? "auto" : "smooth" })
    }
    if (narrow()) scroll()
  }
}
"""

_component = st.components.v2.component("phone_helper", js=_JS)


def close_menu(page: str) -> None:
    """Close the menu once another page has opened. It would cover the page."""
    _component(key="close_menu", data={"page": page}, height=0)


def scroll_to(selector: str, token: str, key: str) -> None:
    """Scroll there once per token, because it is below what the person just used."""
    _component(key=key, data={"scrollTo": selector, "token": token}, height=0)
