"""
The alert queue as a Streamlit component.

Every row has a scale from Info to Critical: a ring for the scanner's rating and
a dot for ARGUS's. Clicking a row, or moving with the arrow keys, reports its id.
"""

from collections.abc import Callable

import streamlit as st
from triage import (
    ACTIONS,
    COLORS,
    LABELS,
    SEVERITIES,
    action,
    scanner_name,
    scanner_rating,
    subject,
    tags,
)

_HTML = """
<div class="queue">
  <div class="head" aria-hidden="true">
    <span class="key"><i class="ring"></i>Scanner <i class="dot"></i>ARGUS</span>
    <span class="scale"></span>
  </div>
  <div class="groups"></div>
</div>
"""

_CSS = """
:host { display: block; container-type: inline-size; }
.queue { font-family: var(--st-font); font-size: 0.9375rem; color: #1a2040; }
.head, .row {
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(200px, 42%);
  align-items: center;
  column-gap: 16px;
  padding: 0 12px;
}
.head { position: sticky; top: 3.75rem; z-index: 1; padding-block: 6px; background: #eef1f6; font-size: 0.8125rem; color: #505a78; }
.key { display: flex; align-items: center; gap: 6px; }
.key .dot { margin-left: 8px; background: #1a2040; }
.scale, .track { display: grid; grid-template-columns: repeat(5, 1fr); }
.scale span { text-align: center; }
h3 { display: flex; flex-wrap: wrap; align-items: baseline; gap: 0 10px; margin: 14px 0 6px; padding: 0 12px; font-size: 1.0625rem; font-weight: 700; }
h3 span { font-size: 0.875rem; font-weight: 400; color: #505a78; }
ul { list-style: none; margin: 0; padding: 0; background: #fff; border: 1px solid #c6cddc; border-radius: 4px; overflow: hidden; }
li + li { border-top: 1px solid #e3e7ef; }
.row {
  width: 100%;
  min-height: 52px;
  padding-block: 7px;
  border: 0;
  background: none;
  color: inherit;
  font: inherit;
  text-align: left;
  cursor: pointer;
  touch-action: manipulation;
}
.row:hover { background: #f5f7fb; }
.row[aria-pressed="true"] { background: #e4e3f6; }
.row:focus-visible { outline: 2px solid #4338a0; outline-offset: -2px; }
.what { min-width: 0; line-height: 1.4; }
.what b { font-weight: 700; margin-right: 6px; }
.sub { display: block; font-size: 0.875rem; color: #505a78; overflow-wrap: anywhere; }
.tag { display: inline-block; margin-right: 4px; padding: 0 6px; border: 1px solid #8791ac; border-radius: 3px; font-size: 0.75rem; line-height: 1.45; white-space: nowrap; }
.tag.exploited { border-color: #1a2040; background: #1a2040; color: #fff; }
.track { position: relative; height: 22px; }
.track::before { content: ""; position: absolute; left: 10%; right: 10%; top: 50%; border-top: 1px solid #c6cddc; }
.stop { position: absolute; top: 50%; width: 1px; height: 7px; margin-top: -3px; background: #c6cddc; }
.move { position: absolute; top: 50%; height: 3px; margin-top: -1.5px; }
.ring, .dot { box-sizing: border-box; width: 12px; height: 12px; border-radius: 50%; }
.ring { border: 2px solid #505a78; background: #fff; }
.track .ring, .track .dot { position: absolute; top: 50%; transform: translate(-50%, -50%); }
.track .dot { width: 14px; height: 14px; }
.track .ring.same { width: 22px; height: 22px; background: none; }
@container (max-width: 560px) {
  .head, .row { grid-template-columns: minmax(0, 1fr); row-gap: 4px; }
  .head { row-gap: 8px; }
  .row { padding-block: 10px; }
}
"""

_JS = """
const states = new WeakMap()
const make = (tag, className, text) => {
  const node = document.createElement(tag)
  if (className) node.className = className
  if (text !== undefined) node.textContent = text
  return node
}
const at = (step) => `${10 + 20 * step}%`

export default function ({ data, parentElement, setTriggerValue }) {
  const scale = parentElement.querySelector(".scale")
  const groups = parentElement.querySelector(".groups")
  const state = states.get(parentElement) || { signature: "", rows: new Map() }
  states.set(parentElement, state)

  const select = (id) => {
    for (const [key, row] of state.rows) row.setAttribute("aria-pressed", String(key === id))
  }

  const signature = JSON.stringify(data.groups)
  if (signature !== state.signature) {
    state.signature = signature
    state.rows.clear()
    scale.replaceChildren(...data.scale.map((label) => make("span", "", label)))
    groups.replaceChildren()
    for (const group of data.groups) {
      const title = make("h3", "", `${group.title}: ${group.alerts.length}`)
      title.append(make("span", "", group.hint))
      const list = make("ul")
      for (const alert of group.alerts) {
        const row = make("button", "row")
        row.type = "button"
        const what = make("span", "what")
        what.append(make("b", "", alert.service))
        for (const tag of alert.tags) {
          what.append(make("span", tag === "Exploited" ? "tag exploited" : "tag", tag), " ")
        }
        what.append(make("span", "sub", alert.subject))
        const track = make("span", "track")
        track.setAttribute("role", "img")
        track.setAttribute("aria-label", `Scanner: ${data.scale[alert.from]}, ARGUS: ${data.scale[alert.to]}`)
        for (let i = 0; i < 5; i++) {
          const stop = make("i", "stop")
          stop.style.left = at(i)
          track.append(stop)
        }
        if (alert.from !== alert.to) {
          const move = make("i", "move")
          move.style.left = at(Math.min(alert.from, alert.to))
          move.style.width = `${20 * Math.abs(alert.from - alert.to)}%`
          move.style.background = alert.color
          track.append(move)
        }
        const ring = make("i", alert.from === alert.to ? "ring same" : "ring")
        ring.style.left = at(alert.from)
        const dot = make("i", "dot")
        dot.style.left = at(alert.to)
        dot.style.background = alert.color
        track.append(ring, dot)
        row.append(what, track)
        const item = make("li")
        item.append(row)
        list.append(item)
        state.rows.set(alert.id, row)
      }
      if (data.titles) groups.append(title)
      groups.append(list)
    }
  }

  // Assigned on every run so that the handlers use the current setTriggerValue
  const ids = [...state.rows.keys()]
  for (const [id, row] of state.rows) {
    row.onclick = () => {
      clearTimeout(state.timer)
      select(id)
      setTriggerValue("picked", id)
      // On narrow screens the report is below the list
      const report = document.querySelector(".st-key-report")
      if (report && report.getBoundingClientRect().top > innerHeight * 0.6) {
        const calm = matchMedia("(prefers-reduced-motion: reduce)").matches
        report.scrollIntoView({ block: "start", behavior: calm ? "auto" : "smooth" })
      }
    }
    row.onkeydown = (event) => {
      const step = { ArrowDown: 1, ArrowUp: -1 }[event.key]
      if (!step) return
      event.preventDefault()
      const next = ids[ids.indexOf(id) + step]
      if (!next) return
      state.rows.get(next).focus()
      select(next)
      // Holding the key down should load only the row it stops on
      clearTimeout(state.timer)
      state.timer = setTimeout(() => setTriggerValue("picked", next), 200)
    }
  }
  select(data.selected)
  if (state.selected !== undefined && state.selected !== data.selected) {
    const report = document.querySelector(".st-key-report")
    if (report) report.scrollTop = 0
  }
  state.selected = data.selected
}
"""

_component = st.components.v2.component("alert_list", html=_HTML, css=_CSS, js=_JS)


def alert_list(
    entries: list[dict],
    selected: str | None,
    *,
    key: str,
    on_pick: Callable[[], None],
    titles: bool = True,
) -> None:
    """
    Draw the entries in the given order, grouped by action if titles is set.
    The picked id is in st.session_state[key].picked while on_pick runs.
    """
    groups = {name: [] for name in (ACTIONS if titles else ["all"])}
    for entry in entries:
        alert, report = entry["alert"], entry["report"]
        groups[action(report) if titles else "all"].append(
            {
                "id": alert["alert_id"],
                "service": report["service_id"],
                "subject": f"{subject(report)}, from {scanner_name(alert)}",
                "tags": tags(report),
                "from": SEVERITIES.index(scanner_rating(alert)),
                "to": SEVERITIES.index(report["severity"]),
                "color": COLORS[report["severity"]],
            }
        )
    _component(
        key=key,
        data={
            "scale": [LABELS[s] for s in SEVERITIES],
            "groups": [
                {
                    "title": ACTIONS[name][0] if titles else "",
                    "hint": ACTIONS[name][1] if titles else "",
                    "alerts": alerts,
                }
                for name, alerts in groups.items()
                if alerts
            ],
            "titles": titles,
            "selected": selected,
        },
        on_picked_change=on_pick,
    )
