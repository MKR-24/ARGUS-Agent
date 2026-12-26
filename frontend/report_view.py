"""One report, in the order an analyst reads it: verdict, reason, steps, evidence."""

import json
from collections.abc import Callable
from html import escape

import streamlit as st
from triage import (
    ACTIONS,
    COLORS,
    LABELS,
    action,
    change,
    day,
    days_open,
    epss_text,
    scanner_name,
    scanner_rating,
    ticket,
)

STYLES = """
<style>
[data-testid="stMainBlockContainer"] { max-width: 1360px; padding-top: 5rem; padding-bottom: 4rem; }
.ar-lede { max-width: 90ch; margin: 0; line-height: 1.55; color: #505a78; }
.ar-lede b { color: #1a2040; }
.ar-intro { max-width: 46ch; margin: 0; font-size: 1.1875rem; line-height: 1.5; text-wrap: pretty; }
.ar-sample b { margin-right: 8px; padding: 2px 10px; border-radius: 3px; background: #1a2040; color: #fff; }
.ar-steps { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 24px 32px; margin: 0; padding: 0 !important; list-style: none; counter-reset: step; }
.ar-steps li { counter-increment: step; margin: 0; }
.ar-steps h3 { margin: 0 0 4px; padding: 0; font-size: 1.0625rem; }
.ar-steps h3::before { content: counter(step) ". "; }
.ar-steps p { margin: 0; line-height: 1.55; color: #505a78; }
.st-key-report, .st-key-live_report { background: #fff; padding: 20px 24px !important; }
.st-key-report, .st-key-live_status, .st-key-live_report { scroll-margin-top: 4.5rem; }
.st-key-report, .st-key-live_report { border-color: #c6cddc !important; }
.st-key-report:focus { outline: none; }
.st-key-report:focus-visible { outline: 2px solid #4338a0; }
/* Streamlit draws an off switch too faintly to see its shape */
[data-testid="stCheckbox"] label:not(:has(input:checked)) > div:first-of-type { box-shadow: 0 0 0 1px #6b7694; border-radius: 99px; }
.ar { overflow-wrap: anywhere; line-height: 1.5; }
.ar h2 { margin: 14px 0 4px; padding: 0; font-size: 1.375rem; line-height: 1.3; }
.ar h3 { margin: 22px 0 6px; padding: 0; font-size: 1rem; }
.ar p { margin: 0; }
.ar a, .ar-prose a { color: #4338a0; }
.ar .quiet { color: #505a78; }
.ar-verdict { display: flex; flex-wrap: wrap; align-items: center; gap: 4px 12px; }
.ar-verdict b { padding: 3px 12px; border-radius: 3px; color: #fff; font-size: 1.0625rem; }
.ar-verdict strong { font-size: 1.0625rem; }
.ar .ar-why { margin-top: 14px; padding-left: 14px; border-left: 4px solid; }
.ar ol { margin: 0; padding-left: 1.3rem; }
.ar ol li { margin: 0 0 4px; }
.ar .first { margin-top: 4px; }
.ar-known { margin-top: 16px; padding: 10px 14px; border-radius: 4px; background: #e6eaf3; }
.ar .ar-known h3 { margin: 0 0 2px; }
.ar-gaps { margin-top: 18px; padding: 10px 14px; border-radius: 4px; background: #fdf0c8; }
.ar .ar-gaps h3 { margin-top: 0; }
.ar-gaps ul { margin: 0; padding-left: 1.2rem; }
.ar dl { margin: 0; padding: 0 !important; }
.ar dl > div { display: grid; grid-template-columns: 9.5rem minmax(0, 1fr); gap: 0 16px; padding: 8px 0; border-top: 1px solid #e3e7ef; }
.ar dt { font-weight: 400; color: #505a78; }
.ar dd { margin: 0; }
.ar dd small { display: block; font-size: 0.875rem; color: #505a78; }
/* Touch screens have no hover to reveal the copy button */
[data-testid="stCodeCopyButton"], [data-testid="stCode"] [data-testid="stElementToolbar"] { opacity: 1 !important; }
.ar-path { display: flex; flex-wrap: wrap; align-items: center; row-gap: 6px; margin-top: 6px; }
.ar-path span { padding: 1px 6px; border: 1px solid #8791ac; border-radius: 3px; font-size: 0.875rem; }
.ar-path span + span { margin-left: 12px; position: relative; }
.ar-path span + span::before { content: ""; position: absolute; right: 100%; top: 50%; width: 13px; border-top: 1px solid #8791ac; }
.ar-path span:last-child { border-color: #1a2040; background: #1a2040; color: #fff; }
.ar details { margin-top: 6px; }
.ar summary { padding: 6px 0; cursor: pointer; font-weight: 600; }
.ar summary:focus-visible { outline: 2px solid #4338a0; outline-offset: 2px; }
.ar details ul { margin: 6px 0 0; padding-left: 1.2rem; }
.ar-table { width: 100%; max-width: 900px; border-collapse: collapse; background: #fff; }
.ar-table th, .ar-table td { padding: 9px 14px; border: 1px solid #c6cddc; text-align: left; vertical-align: top; line-height: 1.5; }
.ar-table th { font-weight: 600; }
.ar-table i { display: inline-block; width: 11px; height: 11px; margin-right: 8px; border-radius: 50%; }
.ar-table td:first-child { white-space: nowrap; }
.ar-prose { max-width: 75ch; line-height: 1.6; }
.ar-prose li { margin-bottom: 6px; }
@media (min-width: 900px) {
  [data-testid="stColumn"]:has(.st-key-report) { position: sticky; top: 4.5rem; align-self: flex-start; }
  .st-key-report { max-height: calc(100vh - 6rem); overflow-y: auto; }
}
@media (max-width: 899px) {
  [data-testid="stHorizontalBlock"]:has(.st-key-report) { flex-direction: column; }
  [data-testid="stHorizontalBlock"]:has(.st-key-report) > [data-testid="stColumn"] { width: 100%; flex: 1 1 auto; }
}
@media (max-width: 640px) {
  .ar dl > div { grid-template-columns: 1fr; }
  .st-key-report, .st-key-live_report { padding: 16px !important; }
  [data-testid="stHeading"] h1 { font-size: 1.625rem; }
  .ar-table td:first-child { white-space: normal; }
}
</style>
"""


def _link(url: str, text: str) -> str:
    return f'<a href="{escape(url)}" target="_blank" rel="noopener">{escape(text)}</a>'


def _fact(question: str, answer: str, detail: str = "") -> str:
    small = f"<small>{detail}</small>" if detail else ""
    return f"<div><dt>{question}</dt><dd>{answer}{small}</dd></div>"


def _verdict(alert: dict, report: dict) -> str:
    severity = report["severity"]
    moved = change(alert, report)
    said = f"{scanner_name(alert)} said {LABELS[scanner_rating(alert)].lower()}"
    compared = (
        f"{said} too" if not moved else f"{'Up' if moved > 0 else 'Down'}: {said}"
    )
    title = "Informational" if severity == "INFORMATIONAL" else LABELS[severity]
    return (
        f'<div class="ar-verdict"><b style="background:{COLORS[severity]}">{title}</b>'
        f"<strong>{ACTIONS[action(report)][0]}</strong>"
        f'<span class="quiet">{escape(compared)}</span></div>'
        f"<h2>{escape(report['cve_id'] or 'Misconfiguration')} in "
        f"{escape(report['service_id'])}</h2>"
        f'<p class="quiet">{escape(alert["description"])}</p>'
        f'<p class="ar-why" style="border-color:{COLORS[severity]}">'
        f"{escape(report['severity_reason'])}</p>"
    )


def _version(report: dict) -> str:
    installed = escape(f"{report['component']} {report['installed_version']}")
    if report["affected"] == "affected":
        fixed = report["fixed_version"]
        return _fact(
            "Affected version?",
            f"Yes, {installed}",
            f"NVD's affected range ends before {escape(fixed)}"
            if fixed
            else "NVD doesn't name a fixed version",
        )
    if report["affected"] == "not_affected":
        return _fact(
            "Affected version?",
            f"No, {installed}",
            "From the service inventory and NVD's affected ranges",
        )
    return _fact("Affected version?", "Not checked")


def _exposure(report: dict) -> str:
    answer = {
        "direct": "Yes, directly",
        "indirect": "Only through another service",
        "none": "No path found",
    }.get(report["exposure"], "Unknown, treated as yes")
    path = ""
    if report["attack_paths"]:
        nodes = "".join(f"<span>{escape(n)}</span>" for n in report["attack_paths"][0])
        path = f'<div class="ar-path">{nodes}</div>'
    return _fact("Internet can reach it?", answer + path)


def _exploited(report: dict) -> str:
    score = report["epss_score"]
    epss = f"EPSS: {epss_text(score)}"
    if score is not None:
        epss += " chance of attacks anywhere in 30 days"
    since = report["known_exploited_since"]
    if since:
        url = (
            "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
            f"?search_api_fulltext={report['cve_id']}"
        )
        answer = f"Yes, on {_link(url, 'CISA’s list')} since {day(since)}"
    elif report["cvss_score"] is None:
        answer = "Unknown"
    else:
        answer = "Not on CISA's list, which doesn't rule it out"
    return _fact("CVE used in attacks?", answer, epss)


def _history(report: dict, on: str) -> str:
    record = report.get("prior_record")
    if report["prior_status"] is None:
        return _fact("Seen before?", "Unknown")
    if not record:
        return _fact("Seen before?", "No")
    opened = days_open(report, on)
    answer = {
        "open": f"Open as {record['id']}, for {opened} days",
        "fixed": f"Marked as fixed ({record['id']})",
        "accepted_risk": f"Risk accepted ({record['id']}), check that it still holds",
        "false_positive": f"Closed as a false positive ({record['id']})",
    }[record["status"]]
    return _fact(
        "Seen before?",
        escape(answer),
        f"{day(record['date'])}: {escape(record.get('note') or 'no note')}",
    )


def _evidence(report: dict, on: str) -> str:
    rows = [_exposure(report)]
    if report["cve_id"]:
        rows.insert(0, _version(report))
        rows.append(_exploited(report))
        score = report["cvss_score"]
        rows.append(
            _fact(
                "How severe?",
                "No CVSS score" if score is None else f"CVSS {score}",
                _link(
                    f"https://nvd.nist.gov/vuln/detail/{report['cve_id']}",
                    "Open in NVD",
                ),
            )
        )
        rows.append(_history(report, on))
    if report["owner"]:
        rows.append(
            _fact(
                "Who owns it?",
                f"{escape(report['owner'])} team",
                f"Service criticality: {escape(report['criticality'])}",
            )
        )
    confidence = (report["confidence"] or {}).get("overall")
    if confidence is not None:
        rows.append(
            _fact(
                "Confidence",
                f"{confidence:.0%}",
                "Depends only on which lookups answered. It isn't a probability.",
            )
        )
    return f"<h3>Evidence</h3><dl>{''.join(rows)}</dl>"


def _note(report: dict) -> str:
    note = report.get("analyst_note")
    if not note:
        error = report.get("analyst_note_error")
        return f'<p class="quiet">No AI note: {escape(error)}</p>' if error else ""
    warning = (
        "<p><b>The alert text looks like it tries to give instructions.</b></p>"
        if note["injection_suspected"]
        else ""
    )
    steps = "".join(f"<li>{escape(step)}</li>" for step in note["next_steps"])
    return (
        f"<h3>AI note</h3>{warning}<p>{escape(note['note'])}</p><ol>{steps}</ol>"
        f'<p class="quiet">Written by {escape(note["model"])} after the rating was '
        "final. Check it against the evidence.</p>"
    )


def _screenshots(report: dict) -> str:
    visual = report.get("visual_findings") or {}
    if not visual.get("success"):
        return ""
    items = "".join(
        f"<li>{escape(str(f.get('summary') or f.get('evidence_type')))}</li>"
        for f in visual.get("findings", [])
    )
    return f"<h3>Screenshots, read by AI</h3><ul>{items}</ul>"


def _more(report: dict) -> str:
    html = ""
    if report["cve_description"]:
        html += (
            "<details><summary>What the vulnerability is</summary>"
            f"<p>{escape(report['cve_description'])}</p></details>"
        )
    if report["mitre_attack_tags"]:
        items = "".join(
            f"<li>{_link(t['url'], t['technique_id'])} "
            f"{escape(t['technique_name'].strip())}, {escape(t['tactic'])}</li>"
            for t in report["mitre_attack_tags"]
        )
        html += (
            "<details><summary>Possible ATT&amp;CK techniques</summary>"
            '<p class="quiet">Matched by keywords in the CVE and by exposure. '
            f"Not observed activity.</p><ul>{items}</ul></details>"
        )
    return html


def _known(report: dict, on: str) -> str:
    """What someone wrote about this finding before, if it still matters."""
    record = report.get("prior_record") or {}
    if report["affected"] == "not_affected" or not record.get("note"):
        return ""
    title = {
        "open": f"Already open for {days_open(report, on)} days",
        "fixed": "Marked as fixed before",
        "accepted_risk": "The risk was accepted before",
        "false_positive": "Closed as a false positive before",
    }[record["status"]]
    return (
        f'<div class="ar-known"><h3>{title}</h3><p>{escape(record["note"])} '
        f'<span class="quiet">({escape(record["id"])}, {day(record["date"])})</span>'
        "</p></div>"
    )


def show_report(
    alert: dict,
    report: dict,
    on: str,
    buttons: Callable[[], None] | None = None,
) -> None:
    """
    on: when the investigation ran, for the age of open findings.
    buttons: draws more buttons beside "Copy as ticket".
    """
    gaps = ""
    if report["data_gaps"]:
        items = "".join(f"<li>{escape(gap)}</li>" for gap in report["data_gaps"])
        gaps = (
            '<div class="ar-gaps"><h3>What ARGUS couldn’t check</h3>'
            f"<ul>{items}</ul></div>"
        )
    st.html(
        f'<div class="ar">{_verdict(alert, report)}{_known(report, on)}{gaps}</div>'
    )
    with st.container(horizontal=True):
        if buttons:
            buttons()
        with st.popover("Copy as ticket"):
            st.code(ticket(alert, report), language=None, wrap_lines=True, height=260)
            st.download_button(
                "Download the full report (JSON)",
                json.dumps(report, indent=2),
                file_name=f"{alert['alert_id']}.json",
                mime="application/json",
                on_click="ignore",
            )
    steps = "".join(f"<li>{escape(step)}</li>" for step in report["remediation"])
    st.html(
        f'<div class="ar"><h3 class="first">What to do</h3><ol>{steps}</ol>'
        f"{_note(report)}{_screenshots(report)}"
        f"{_evidence(report, on)}{_more(report)}</div>"
    )
