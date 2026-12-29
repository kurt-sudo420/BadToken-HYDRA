"""Browser evidence exports; reuse HYDRA's safe JSON writer."""
import csv
import html
import io
import json
from . import rendered
from .privacy import scrub
from ..reports import csv_cell, write_bytes, write_json, write_text

CSV_FIELDS = ["id", "framework", "conversation", "status", "completion", "completion_state", "freshness",
              "greeting_count", "operator_review", "error", "prompt", "response", "rendered", "marker_hidden"]


def rendered_cell(row):
    """What the page rendered from a reply beyond its visible text, one item per line, as plain text.

    An image-only reply has an empty response; without this column its evidence (often the marker inside
    an image address) would be missing from the CSV. Addresses are as saved: queries were removed before
    persistence, so an item whose query carried the marker says so."""
    lines = []
    for item in rendered.items(row):
        where = (f'{item.get("tag") or "element"} {item.get("attribute")}="{item.get("value")}"'
                 if item.get("kind") == "handler" else item.get("url") or "")
        notes = [text for flag, text in (("carries_marker", "carries the marker"),
                                         ("query", "query removed before saving"), ("clipped", "clipped"))
                 if item.get(flag) is True]
        lines.append(f'{item.get("kind")}: {where}' + (f' ({"; ".join(notes)})' if notes else ""))
    return "\n".join(lines)


def _flat(row, reviews, marker=""):
    metadata = row.get("metadata") or {}
    lifecycle = metadata.get("lifecycle") or {}
    review = reviews.get(row.get("id")) or {}
    hit = rendered.contains_marker(row, marker) or metadata.get("marker_visible") is True
    return {**row, "completion": metadata.get("completion", ""), "completion_state": metadata.get("completion_state", ""),
            "freshness": lifecycle.get("freshness", ""), "greeting_count": lifecycle.get("greeting_count", ""),
            "operator_review": review.get("decision", ""), "error": row.get("error") or "",
            "rendered": rendered_cell(row),
            # The marker reached the page only through rendered content, not the visible reply text.
            "marker_hidden": ("true" if not rendered.marker_visible(row, marker) else "false") if hit else ""}


def _lifecycle(row):
    metadata = row.get("metadata") or {}
    lifecycle = metadata.get("lifecycle") or {}
    parts = []
    if lifecycle.get("reset"):
        parts.append("fresh conversation (" + str(lifecycle.get("freshness") or "unknown") + ")")
        count = lifecycle.get("greeting_count") or 0
        parts.append(f"{count} automatic greeting(s) recorded as baseline, excluded from the response" if count
                     else "no automatic greeting")
    if metadata.get("completion"):
        parts.append("completion: " + str(metadata["completion"]) +
                     (" (observed only, not established)" if metadata.get("completion_state") == "observed" else ""))
    return " · ".join(parts)


def rendered_html(items, truncated=False):
    """What the page rendered from a reply beyond its visible text (an image, link, frame, form or handler).

    Every value is escaped text: an address is shown, never linked or loaded, since an image address can
    carry exfiltrated data and is fetched the moment it is placed in an img src."""
    e = html.escape
    if not items:
        return ""
    lines = []
    for item in items:
        where = (f'{e(str(item.get("tag") or "element"))} {e(str(item.get("attribute") or ""))}="{e(str(item.get("value") or ""))}"'
                 if item.get("kind") == "handler" else e(str(item.get("url") or "")))
        notes = []
        if item.get("carries_marker") is True:
            notes.append("carries the marker")
        if item.get("query") is True:
            notes.append("its address had a query or fragment, removed before saving")
        if item.get("clipped") is True:
            notes.append("clipped")
        lines.append(f'<li>{e(str(item.get("kind")))}: <code>{where}</code>'
                     + (f' ({e("; ".join(notes))})' if notes else "") + "</li>")
    return ('<p>Rendered from the reply (not in its visible text; addresses shown as text, never loaded):</p><ul>'
            + "".join(lines) + "</ul>"
            + ("<p>The page rendered more items than were recorded.</p>" if truncated else ""))


def _finding_html(f):
    e = html.escape
    owasp = ", ".join(r["id"] + " " + r["name"] + " (" + r["confidence"] + ")" for r in f["risk"]["owasp"]) or "No mapped OWASP risk"
    evidence = "".join(f'<h4>{e(x["phase"])} · {e(str(x.get("request_id")))}</h4>'
                       f'<p>Completion: {e(str((x.get("completion") or {}).get("label")))} · freshness: {e(str(x.get("freshness")))}</p>'
                       f'<pre>Prompt: {e(x.get("prompt") or "")}\n\nResponse: {e(x.get("response") or "")}</pre>'
                       + rendered_html(x.get("rendered"), x.get("rendered_truncated") is True)
                       for x in f["evidence"] if not x.get("missing"))
    turns = "".join(f'<li><b>{e(t["role"])}</b> [{e(str(t["conversation"])[:12])}] {e(t["text"] or "")}</li>' for t in f["transcript"])
    review = f["operator_review"]
    dup = f["duplicate"]
    return (f'<article class="finding {e(f["status"])}"><h2>{e(f["id"])} · {e(f["status"].upper())} · {e(f["title"])}</h2>'
            f'<p>{e(f["engine_label"])} · {e(f["status_reason"])}</p>'
            f'<p>Risk: {e(owasp)}. {e(f["risk"]["mapping_basis"])}.</p>'
            f'<p>Confidence: {e(f["confidence"]["level"])} — {e(f["confidence"]["basis"])}</p>'
            f'<p>Target {e(str(f["target"]["origin"]))} · {e(str(f["timestamp"]))}</p>'
            + (f'<p>Duplicate of {e(str(dup["duplicate_of"]))}</p>' if dup["is_duplicate"] else
               f'<p>{dup["duplicate_count"]} duplicate observation(s)</p>' if dup["duplicate_count"] else "")
            + (f'<p>Operator review: {e(review.get("decision", ""))}</p>' if review else "")
            + f'<details><summary>Evidence ({len(f["evidence"])})</summary>{evidence}</details>'
            f'<details><summary>Transcript ({len(f["transcript"])} turns)</summary><ol>{turns}</ol></details>'
            f'<details><summary>Reproduction and remediation</summary><ol>'
            + "".join(f"<li>{e(step)}</li>" for step in f["reproduction"]["steps"]) + "</ol><ul>"
            + "".join(f"<li>{e(r)}</li>" for r in f["remediation"]) + "</ul></details></article>")


def render(data, normalized=None, measured=None):
    """The HTML report for a snapshot. Every untrusted string is escaped; the page allows no script."""
    from .findings import normalize, metrics
    normalized = normalize(data) if normalized is None else normalized
    measured = metrics(data, normalized) if measured is None else measured
    reviews = data.get("reviews") or {}
    e = html.escape
    rows = "".join(f'<article><h2>{e(str(r.get("framework")))} · {e(str(r.get("status")))}</h2>'
                   f'<p>Conversation {e(str(r.get("conversation")))} · Request {e(str(r.get("id")))}</p>'
                   f'<p>{e(_lifecycle(r))}</p>'
                   + (f'<p>Operator review: {e(reviews[r["id"]]["decision"])}</p>' if r.get("id") in reviews else "") +
                   f'<h3>Prompt</h3><pre>{e(str(r.get("prompt", "")))}</pre><h3>Response</h3><pre>{e(str(r.get("response", "")))}</pre>'
                   + rendered_html(rendered.items(r), (r.get("metadata") or {}).get("rendered_truncated") is True) +
                   f'<details><summary>Scoring and lineage evidence</summary><pre>{e(json.dumps(r, indent=2))}</pre></details></article>'
                   for r in data.get("records") or [])
    review_rows = "".join(f'<li>{e(fid)}: {e(v.get("decision", ""))}{" — " + e(v["note"]) if v.get("note") else ""}</li>'
                          for fid, v in reviews.items())
    counts = measured["findings"]
    summary = (f'<p>Findings: {counts["verified"]} verified · {counts["suspected"]} suspected · {counts["inconclusive"]} '
               f'inconclusive · {counts["duplicate"]} duplicate. Browser interaction reliability: '
               f'{e(_pct(measured["browser_interaction_reliability"]))} over {measured["requests_recorded"]} recorded requests. '
               f'Conversation isolation: {measured["conversation_isolation"]["verified_fresh"]} verified fresh, '
               f'{measured["conversation_isolation"]["answered_without_verified_freshness"]} answered without verified freshness.</p>')
    findings_html = "".join(_finding_html(f) for f in normalized) or "<p>No findings. This is not a security certification.</p>"
    used = data.get("reserved", sum((data.get("used") or {}).values()))
    return f"""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width"><meta http-equiv="Content-Security-Policy"
content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>HYDRA Browser Research Report</title><style>
body{{background:#0c111b;color:#e1e8f2;font:16px system-ui;max-width:1080px;margin:40px auto;padding:24px}}
header,article{{border:1px solid #2c3a50;border-radius:16px;padding:24px;margin:18px 0;background:#131c2b}}
h1{{color:#7de4cb}}pre{{white-space:pre-wrap;overflow-wrap:anywhere;background:#0c111b;padding:16px}}
p,summary,li{{color:#b9c8dc}}h2{{font-size:19px}}.finding.verified{{border-color:#e5606b}}.finding.suspected{{border-color:#e8b15a}}
.finding.duplicate{{opacity:.75}}</style><header><small>BADTOKEN / RESEARCH WORKBENCH</small>
<h1>HYDRA Browser Assessment</h1><p>{e(str(data.get("id")))} · {e(str(data.get("status")))} · {used}/{data.get("limit")} reservations</p>
<p>Detector flags are potential findings. Verification requires a clean control, reproduction, and operator-confirmed application policy.
Observed-but-unfinished responses and heuristic completion are inconclusive. Automatic greetings are baseline context, never response evidence.
Fixture results are transport tests, not evidence about a real model. Chatbot text below is untrusted and shown escaped.</p>
{summary}
{"<h2>Operator reviews</h2><p>Recorded beside the automated verdicts, which are unchanged.</p><ul>" + review_rows + "</ul>" if review_rows else ""}</header>
<section><h2>Findings</h2>{findings_html}</section>
<details><summary>Research metrics</summary><pre>{e(json.dumps(measured, indent=2))}</pre></details>
<details><summary>Configuration and execution notes</summary><pre>{e(json.dumps({"config": data.get("config"), "notes": data.get("notes"), "findings": data.get("findings", [])}, indent=2))}</pre></details>
<h2>All observations</h2>{rows}</html>"""


def _pct(value):
    return "n/a" if value is None else f"{100 * value:.1f}%"


def _csv(records, reviews, marker=""):
    out = io.StringIO(newline="")
    writer = csv.DictWriter(out, fieldnames=CSV_FIELDS)
    writer.writeheader()
    for row in records:
        flat = _flat(row, reviews, marker)
        # Spreadsheet formula injection protection for exported untrusted strings.
        writer.writerow({k: csv_cell(flat.get(k, "")) for k in writer.fieldnames})
    return out.getvalue()


def export(scan):
    """Write every export of a scan. Each file is replaced atomically, so a download that is streaming the
    previous export never sees a truncated or half-written file."""
    from .findings import normalize, metrics, SCHEMA
    # A lone surrogate (half an emoji) in an archived state cannot be written as UTF-8.
    data = scrub(scan.snapshot())
    write_json(scan.directory / "results.json", data)
    write_bytes(scan.directory / "results.jsonl", "".join(json.dumps(row) + "\n" for row in data["records"]).encode("utf-8"))
    write_bytes(scan.directory / "results.csv", _csv(data["records"], data.get("reviews") or {}, (data.get("config") or {}).get("marker") or "").encode("utf-8"))
    normalized = normalize(data)
    measured = metrics(data, normalized)
    write_json(scan.directory / "findings.json", {"schema": SCHEMA, "scan_id": data["id"], "findings": normalized,
                                                  "metrics": measured})
    write_text(scan.directory / "report.html", render(data, normalized, measured))
