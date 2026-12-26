"""
The alert queue as a Streamlit component.

Every row has a scale from Info to Critical: a ring for the scanner's rating and
a dot for ARGUS's. Clicking a row, or moving with the arrow keys, reports its id.
"""

from collections.abc import Callable

import streamlit as st
from triage import (
    ACTIONS,
    ATTACKED,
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
<button class="back" type="button" hidden>Back to the list</button>
"""

_CSS = """
:host { display: block; }
.queue { container-type: inline-size; font-family: var(--st-font); font-size: 0.9375rem; color: #1a2040; }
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
h3 button { padding: 4px 0; border: 0; background: none; color: inherit; font: inherit; cursor: pointer; }
h3 button::before { content: ""; display: inline-block; width: 7px; height: 7px; margin: 0 9px 2px 2px; border: solid; border-width: 0 2px 2px 0; transform: rotate(-45deg); }
h3 button[aria-expanded="true"]::before { transform: rotate(45deg); margin-bottom: 4px; }
h3 button:focus-visible, .back:focus-visible { outline: 2px solid #4338a0; outline-offset: 2px; }
.back { position: fixed; right: 16px; bottom: 16px; z-index: 5; min-height: 44px; padding: 0 18px; border: 0; border-radius: 4px; background: #1a2040; color: #fff; font: 600 0.9375rem var(--st-font); box-shadow: 0 2px 10px rgb(26 32 64 / 35%); cursor: pointer; }
.back[hidden], ul[hidden] { display: none; }
.done .what b { font-weight: 400; }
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
const narrow = () => innerWidth < 900
const glide = (target, block) => {
  const calm = matchMedia("(prefers-reduced-motion: reduce)").matches
  target.scrollIntoView({ block, behavior: calm ? "auto" : "smooth" })
}
const at = (step) => `${10 + 20 * step}%`

export default function ({ data, parentElement, setTriggerValue }) {
  const scale = parentElement.querySelector(".scale")
  const groups = parentElement.querySelector(".groups")
  const state = states.get(parentElement) || { signature: "", rows: new Map(), lists: new Map(), open: new Map() }
  states.set(parentElement, state)

  const select = (id) => {
    for (const [key, row] of state.rows) row.setAttribute("aria-pressed", String(key === id))
    // One tab stop for the whole list: the arrow keys move inside it
    const stop = state.rows.has(id) ? id : state.rows.keys().next().value
    for (const [key, row] of state.rows) row.tabIndex = key === stop ? 0 : -1
  }
  const toggle = (name, open) => {
    const group = state.lists.get(name)
    state.open.set(name, open)
    group.list.hidden = !open
    group.button.setAttribute("aria-expanded", String(open))
  }

  const signature = JSON.stringify(data.groups)
  if (signature !== state.signature) {
    state.signature = signature
    state.rows.clear()
    state.lists.clear()
    scale.replaceChildren(...data.scale.map((label) => make("span", "", label)))
    groups.replaceChildren()
    for (const group of data.groups) {
      const title = make("h3")
      const button = make("button", "", `${group.title}: ${group.alerts.length}`)
      button.type = "button"
      button.onclick = () => toggle(group.title, list.hidden)
      title.append(button, make("span", "", group.hint))
      const list = make("ul", group.title === "Done" ? "done" : "")
      for (const alert of group.alerts) {
        const row = make("button", "row")
        row.type = "button"
        const what = make("span", "what")
        what.append(make("b", "", alert.service))
        for (const tag of alert.tags) {
          what.append(make("span", tag === data.strong ? "tag exploited" : "tag", tag), " ")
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
      if (data.titles) {
        groups.append(title)
        state.lists.set(group.title, { list, button })
        // On a phone the whole list is several screens long, so it starts folded
        const open = !narrow() || data.unfold || group === data.groups[0]
        toggle(group.title, state.open.get(group.title) ?? open)
      }
      groups.append(list)
    }
  }

  // Assigned on every run so that the handlers use the current setTriggerValue
  const report = () => document.querySelector(".st-key-report")
  const visible = () => [...state.rows].filter(([, row]) => !row.closest("ul").hidden).map(([id]) => id)
  for (const [id, row] of state.rows) {
    row.onclick = (event) => {
      clearTimeout(state.timer)
      select(id)
      setTriggerValue("picked", id)
      // On narrow screens the report is below the list
      const target = report()
      if (target && target.getBoundingClientRect().top > innerHeight * 0.6) glide(target, "start")
      // Pressed with Enter or Space: go on in the report
      if (target && event.detail === 0) {
        target.tabIndex = -1
        target.focus({ preventScroll: true })
      }
    }
    row.onkeydown = (event) => {
      const ids = visible()
      const next = {
        ArrowDown: ids[ids.indexOf(id) + 1],
        ArrowUp: ids[ids.indexOf(id) - 1],
        Home: ids[0],
        End: ids.at(-1),
      }[event.key]
      if (!["ArrowDown", "ArrowUp", "Home", "End"].includes(event.key)) return
      event.preventDefault()
      if (!next) return
      state.rows.get(next).focus()
      select(next)
      // Holding the key down should load only the row it stops on
      clearTimeout(state.timer)
      state.timer = setTimeout(() => setTriggerValue("picked", next), 200)
    }
  }
  select(data.selected)
  const selectedRow = state.rows.get(data.selected)
  if (selectedRow && state.selected !== data.selected) {
    // Never select something that is folded away
    for (const [name, group] of state.lists) {
      if (group.list.contains(selectedRow) && group.list.hidden) toggle(name, true)
    }
  }
  if (state.selected !== undefined && state.selected !== data.selected) {
    const target = report()
    if (target) target.scrollTop = 0
    // Another alert opened while reading, for example after marking one as done
    if (target && narrow() && target.getBoundingClientRect().top < innerHeight * 0.4) glide(target, "start")
  }
  state.selected = data.selected

  // Name the alert in the address, for reloading and sharing. st.query_params would
  // add a history entry for every alert, and the Back button would get stuck on them.
  if (data.titles && data.selected) {
    const url = new URL(location.href)
    if (url.searchParams.get("alert") !== data.selected) {
      url.searchParams.set("alert", data.selected)
      history.replaceState(history.state, "", url)
    }
  }

  // On narrow screens the report is far below the list
  const back = parentElement.querySelector(".back")
  back.onclick = () => {
    const row = state.rows.get(state.selected)
    if (!row) return
    glide(row, "center")
    row.focus({ preventScroll: true })
  }
  if (data.titles && !state.watch) {
    const main = document.querySelector('[data-testid="stMain"]')
    state.watch = () => {
      const target = report()
      back.hidden = !(narrow() && target && target.getBoundingClientRect().top < innerHeight * 0.4)
    }
    main?.addEventListener("scroll", state.watch, { passive: true })
    addEventListener("resize", state.watch)
    state.stop = () => {
      main?.removeEventListener("scroll", state.watch)
      removeEventListener("resize", state.watch)
    }
  }
  state.watch?.()

  return () => {
    state.stop?.()
    states.delete(parentElement)
  }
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
    done: frozenset[str] = frozenset(),
    unfold: bool = False,
) -> None:
    """
    Draw the entries in the given order, grouped by action if titles is set, with
    the ids in done in a group of their own. On phones only the first group starts
    open, unless unfold is set.
    The picked id is in st.session_state[key].picked while on_pick runs.
    """
    names = {**ACTIONS, "done": ("Done", "")} if titles else {"all": ("", "")}
    groups = {name: [] for name in names}
    for entry in entries:
        alert, report = entry["alert"], entry["report"]
        name = action(report) if titles else "all"
        if alert["alert_id"] in done:
            name = "done"
        groups[name].append(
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
                    "title": names[name][0],
                    "hint": names[name][1],
                    "alerts": alerts,
                }
                for name, alerts in groups.items()
                if alerts
            ],
            "titles": titles,
            "unfold": unfold,
            "strong": ATTACKED,
            "selected": selected,
        },
        on_picked_change=on_pick,
    )
