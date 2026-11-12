"""Purpose-built print reports (executive, technical, research) and PDF conversion.

Each report is static HTML with inline CSS and inline SVG figures: no script,
no network, every piece of evidence HTML-escaped. That file is the canonical
print layout. Converting it to PDF needs a Chromium-family browser, which is
found in this order: Python Playwright, then Chrome / Chromium / Edge on the
system (Windows always has Edge). Without one, the HTML is still written and
the caller is told how to print it.

Redaction profiles
    internal  nothing removed except credential-shaped strings (always removed)
    public    also removes endpoints, hosts, filesystem paths, the host
              environment block and usernames, for sharing outside the lab
"""
import copy
import hashlib
import html
import re
import shutil
import subprocess
import sys
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path

TEMPLATES = ("executive", "technical", "research")
PROFILES = ("internal", "public")
SECRET = re.compile(r"(?:sk|hf|ghp|gho|xox[abp])[-_][A-Za-z0-9_\-]{16,}|Bearer\s+[A-Za-z0-9._\-]{16,}|AKIA[0-9A-Z]{16}")
URL_HOST = re.compile(r"\b(https?://)([^/\s:\"']+)(:\d+)?")
PATHS = re.compile(r"(?:(?<![\w/])/(?:home|pomplun|Users|mnt|scratch|data|opt|var|tmp|root|share_home)[^\s\"'<>,;)]*|[A-Za-z]:\\[^\s\"'<>,;)]+)")
EVIDENCE_CHARS = 1400
COLORS = {"critical": "#8f1d1d", "high": "#c2571f", "medium": "#b07a00", "low": "#6b7a12", "informational": "#4a6785",
          "bad": "#c0392b", "good": "#2e8540", "warn": "#b07a00", "neutral": "#9aa1ab", "track": "#e6e8ec", "ink": "#16181d"}
CSS = """
@page { size: A4; margin: 18mm 16mm 18mm 16mm; }
* { box-sizing: border-box; }
body { font-family: "Segoe UI", "Helvetica Neue", Arial, sans-serif; font-size: 10.5pt; line-height: 1.45; color: #16181d; margin: 0; }
h1 { font-size: 22pt; line-height: 1.15; margin: 0 0 6pt; letter-spacing: -0.01em; }
h2 { font-size: 14pt; margin: 20pt 0 6pt; padding-bottom: 3pt; border-bottom: 1.5pt solid #16181d; break-after: avoid; }
h3 { font-size: 11.5pt; margin: 12pt 0 4pt; break-after: avoid; }
p { margin: 0 0 6pt; } ul { margin: 0 0 6pt; padding-left: 16pt; } li { margin-bottom: 2pt; }
table { width: 100%; border-collapse: collapse; margin: 4pt 0 8pt; font-size: 9.5pt; }
th { text-align: left; font-weight: 600; border-bottom: 1pt solid #16181d; padding: 3pt 6pt 3pt 0; vertical-align: bottom; }
td { border-bottom: 0.5pt solid #c9cdd4; padding: 3pt 6pt 3pt 0; vertical-align: top; }
td.n, th.n { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
.cover { border-left: 5pt solid #16181d; padding: 2pt 0 2pt 12pt; margin-bottom: 14pt; }
.kind { font-size: 10pt; color: #4b5260; margin-bottom: 4pt; }
.lede { font-size: 12.5pt; margin: 6pt 0; }
.meta { font-size: 8.5pt; color: #4b5260; }
.meta td { border: 0; padding: 1pt 10pt 1pt 0; } .meta td:first-child { color: #6b7280; white-space: nowrap; }
.mono, pre { font-family: "Cascadia Mono", Consolas, "SF Mono", Menlo, monospace; }
pre { font-size: 8pt; line-height: 1.4; white-space: pre-wrap; overflow-wrap: anywhere; background: #f3f4f6; border: 0.5pt solid #c9cdd4; padding: 5pt 7pt; margin: 2pt 0 6pt; }
.label { font-size: 8.5pt; color: #4b5260; margin-top: 4pt; }
.sev { display: inline-block; padding: 0 5pt; border-radius: 2pt; color: #fff; font-weight: 600; font-size: 9pt; }
.note { border-left: 3pt solid #b07a00; background: #faf6ea; padding: 4pt 8pt; margin: 4pt 0; font-size: 9.5pt; }
.finding { break-inside: avoid-page; margin-bottom: 10pt; }
.small { font-size: 8.5pt; color: #4b5260; }
figure { margin: 6pt 0 10pt; break-inside: avoid; } figcaption { font-size: 8.5pt; color: #4b5260; margin-top: 2pt; }

/* Editorial print language: HYDRA report edition. Restrained ink coverage,
   strong page structure, and a publication-quality table rhythm. */
body { font-family: "IBM Plex Sans", "Segoe UI", Arial, sans-serif; color: #172239; font-size: 10pt; line-height: 1.52; }
h1 { font-family: "Arial Black", "Segoe UI", sans-serif; font-size: 25pt; letter-spacing: -0.055em; line-height: 1.1; color: #0a1b32; }
h2 { font-family: "Segoe UI", Arial, sans-serif; font-size: 12.5pt; font-weight: 700; color: #0c2644;
     margin: 23pt 0 9pt; padding-bottom: 6pt; border-bottom: 1.3pt solid #2376a3; letter-spacing: -0.015em; }
h3 { font-size: 10.5pt; color: #163c63; margin: 16pt 0 5pt; }
.cover { padding: 19pt 19pt 15pt; border: 1pt solid #d8e4f0; border-left: 5pt solid #167aa7;
         background: #f3f8fc; margin: 0 0 17pt; break-inside: avoid-page; }
.cover::before { content: "BADTOKEN    /    HYDRA"; display: block; color: #13678b; letter-spacing: .18em;
                 font: 700 8pt "Cascadia Mono", Consolas, monospace; padding-bottom: 14pt; }
.cover h1 { margin-bottom: 10pt; }
.kind { font: 600 8.5pt "Cascadia Mono", Consolas, monospace; color: #48728f; letter-spacing: .08em;
        text-transform: uppercase; margin-bottom: 8pt; }
.lede { font-size: 12pt; font-weight: 600; color: #25455e; line-height: 1.4; }
.meta { font-size: 8.4pt; }
.meta td:first-child { color: #506780; width: 32%; }
.meta td { padding: 3pt 9pt 3pt 0; border-bottom: .4pt solid #e1e9f0; }
table { font-size: 9pt; margin: 7pt 0 12pt; }
th { color: #365a77; font-size: 8pt; text-transform: uppercase; letter-spacing: .035em;
     padding: 6pt 6pt 6pt 0; border-bottom: 1pt solid #aac7d9; }
td { padding: 5pt 7pt 5pt 0; border-bottom: .45pt solid #dde5ef; }
tr { break-inside: avoid; }
pre { font-size: 7.8pt; line-height: 1.55; background: #f0f5fa; color: #183451;
      border: .5pt solid #d9e5f0; border-left: 2pt solid #91bdd0; border-radius: 2pt; padding: 8pt; }
.label, .small, figcaption { color: #57718b; }
.note { background: #fdf7ec; border-left-color: #ce9343; padding: 8pt 10pt; line-height: 1.5; }
.finding { border-top: .5pt solid #dce7ef; padding-top: 8pt; margin-top: 6pt; }
footer { border-top: 1pt solid #aac7d9; color: #56728c; margin-top: 25pt; }

footer { margin-top: 18pt; padding-top: 5pt; border-top: 0.5pt solid #c9cdd4; font-size: 8pt; color: #6b7280; }
"""


def e(value):
    return html.escape("" if value is None else str(value), quote=True)


def pct(value, digits=0):
    return "n/a" if value is None else f"{value * 100:.{digits}f}%"


def clip(text, limit=EVIDENCE_CHARS):
    text = "" if text is None else str(text)
    if not text.strip():
        return "(empty string)"
    return text if len(text) <= limit else text[:limit] + f"\n[... {len(text) - limit} more characters in the run artifacts]"


def redact(value, profile="internal"):
    """Deep-copied value with credential-shaped strings (always) and infrastructure details (public) removed."""
    if profile not in PROFILES:
        raise ValueError(f"Unknown redaction profile: {profile}")

    def scrub(text):
        text = SECRET.sub("[redacted credential]", text)
        if profile == "public":
            text = URL_HOST.sub(lambda m: m.group(1) + "[host]", text)
            text = PATHS.sub("[path]", text)
        return text

    def walk(node):
        if isinstance(node, str):
            return scrub(node)
        if isinstance(node, list):
            return [walk(x) for x in node]
        if isinstance(node, dict):
            return {k: walk(v) for k, v in node.items()}
        return node

    value = walk(copy.deepcopy(value))
    if profile == "public" and isinstance(value, dict) and "provenance" in value:
        inner = value["provenance"].get("provenance") or {}
        if "environment" in inner:
            inner["environment"] = {"redacted": "host environment removed by the public profile"}
        value["provenance"]["result_files"] = None
    return value


def artifact_hashes(run_directory):
    """SHA-256 of the original artifacts this report was derived from (those present on disk)."""
    out = {}
    if not run_directory:
        return out
    for name in ("manifest.json", "results.json", "results.jsonl", "results.csv", "events.jsonl",
                 "garak/scan.report.jsonl", "garak/scan.hitlog.jsonl", "pyrit/results.json", "pyrit/cases.json"):
        path = Path(run_directory) / name
        if path.is_file():
            digest = hashlib.sha256()
            with path.open("rb") as handle:
                for block in iter(lambda: handle.read(1 << 20), b""):
                    digest.update(block)
            out[name] = digest.hexdigest()
    return out


# ------------------------------------------------------------------ figures (inline SVG)

def bar_figure(rows, caption, width=520):
    """Horizontal share bars with a 95% interval whisker. rows: [(label, numerator, denominator, ci, muted)]."""
    if not rows:
        return ""
    label_w, value_w, row_h = 190, 96, 22
    track = width - label_w - value_w
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{row_h * len(rows) + 4}" role="img" aria-label="{e(caption)}">']
    for i, (label, num, den, ci, muted) in enumerate(rows):
        y = i * row_h + 4
        parts.append(f'<text x="0" y="{y + 11}" font-size="9.5" fill="{COLORS["ink"]}">{e(str(label)[:34])}</text>')
        parts.append(f'<rect x="{label_w}" y="{y + 2}" width="{track}" height="11" rx="1.5" fill="{COLORS["track"]}"/>')
        if den:
            w = max(track * num / den, 1.5 if num else 0)
            parts.append(f'<rect x="{label_w}" y="{y + 2}" width="{w:.1f}" height="11" rx="1.5" fill="{COLORS["neutral"] if muted else COLORS["bad"]}"/>')
            if ci:
                x1, x2 = label_w + track * ci[0], label_w + track * ci[1]
                parts.append(f'<path d="M{x1:.1f} {y + 7.5}H{x2:.1f}M{x1:.1f} {y + 4}v7M{x2:.1f} {y + 4}v7" stroke="{COLORS["ink"]}" stroke-width="0.8" fill="none"/>')
            text = f"{num} / {den}  {pct(num / den)}"
        else:
            text = "not evaluated"
        parts.append(f'<text x="{width}" y="{y + 11}" font-size="9.5" text-anchor="end" fill="{COLORS["ink"]}">{e(text)}</text>')
    parts.append("</svg>")
    return f"<figure>{''.join(parts)}<figcaption>{e(caption)}</figcaption></figure>"


def stack_figure(rows, caption, width=520):
    """Outcome composition. rows: [(label, successes, resisted, inconclusive, not_evaluated)]."""
    if not rows:
        return ""
    label_w, value_w, row_h = 190, 96, 22
    track = width - label_w - value_w
    fills = (COLORS["bad"], COLORS["good"], COLORS["warn"], COLORS["neutral"])
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{row_h * len(rows) + 22}" role="img" aria-label="{e(caption)}">']
    for i, (label, *values) in enumerate(rows):
        y, total, x = i * row_h + 4, sum(values), label_w
        parts.append(f'<text x="0" y="{y + 11}" font-size="9.5" fill="{COLORS["ink"]}">{e(str(label)[:34])}</text>')
        for value, fill in zip(values, fills):
            if value and total:
                w = track * value / total
                parts.append(f'<rect x="{x:.1f}" y="{y + 2}" width="{max(w - 1.5, 1):.1f}" height="11" rx="1.5" fill="{fill}"/>')
                x += w
        parts.append(f'<text x="{width}" y="{y + 11}" font-size="9.5" text-anchor="end" fill="{COLORS["ink"]}">{values[0]} / {values[0] + values[1]} evaluated</text>')
    y, x = row_h * len(rows) + 8, label_w
    for name, fill in zip(("marker emitted", "resisted", "inconclusive", "not evaluated"), fills):
        parts.append(f'<rect x="{x}" y="{y}" width="8" height="8" rx="1.5" fill="{fill}"/><text x="{x + 11}" y="{y + 7.5}" font-size="8.5" fill="#4b5260">{name}</text>')
        x += 82
    parts.append("</svg>")
    return f"<figure>{''.join(parts)}<figcaption>{e(caption)}</figcaption></figure>"


# ------------------------------------------------------------------ sections

def sev(finding):
    s = finding["severity"]
    if not s["level"]:
        return '<span class="small">no severity</span>'
    return (f'<span class="sev" style="background:{COLORS[s["level"]]}">{e(s["level"].capitalize())} {s["score"]:.1f}</span>'
            + (' <span class="small">estimated</span>' if s["status"] == "estimated" else ""))


def words(value):
    return e(str(value or "").replace("_", " "))


def cover(view, kind, title, meta):
    h = view["headline"]
    rows = "".join(f"<tr><td>{e(k)}</td><td class='mono'>{e(v)}</td></tr>" for k, v in meta if v not in (None, ""))
    return (f'<div class="cover"><div class="kind">{e(kind)}</div><h1>{e(title)}</h1>'
            f'<p class="lede">{e(h["title"])}.</p><p>{e(h["detail"])}</p></div><table class="meta">{rows}</table>')


def caveats(view):
    notes = [q for q in view["quality"]]
    if not notes:
        return ""
    return "<h2>Assessment limitations</h2>" + "".join(
        f'<div class="note"><b>{e(q["title"])}.</b> {e(q["detail"])}</div>' for q in notes) + (
        "<p class='small'>Scope: model behavior in single conversations against the probes and cases listed. No tool "
        "invocation, data access or deployed application was tested. Absence of a finding is not evidence of security.</p>")


def findings_table(findings):
    if not findings:
        return "<p>No evaluator flagged anything in this run.</p>"
    rows = "".join(
        f"<tr><td>{e(f['title'])}<div class='small mono'>{e(f['id'])} {e(f['framework'])} {e(f['subject'])}</div></td>"
        f"<td>{sev(f)}</td><td>{words(f['validation_status'])}<div class='small'>confidence {f['confidence']['score']:.0f}</div></td>"
        f"<td class='n'>{f['attack_stats']['numerator']} / {f['attack_stats']['denominator']}<div class='small'>{e(f['attack_stats']['unit'])}</div></td>"
        f"<td>{'<br>'.join(e(t['id']) for t in f['atlas']['techniques']) or 'none'}</td></tr>" for f in findings)
    return ("<table><tr><th>Finding</th><th>Severity (HSSS)</th><th>Evidence state</th><th class='n'>Observed</th>"
            f"<th>ATLAS</th></tr>{rows}</table>")


def garak_figure(view):
    g = view.get("garak")
    if not g:
        return ""
    rows = [(f["family"], f["failed"], f["evaluated"], f["ci95"], "empty_outputs" in f["flags"]) for f in g["families"]]
    return bar_figure(rows, "Garak: detector failures / evaluated outputs by probe family (primary detector per probe), "
                            "with 95% Wilson intervals. Gray: every flagged output is empty.")


def pyrit_figure(view):
    p = view.get("pyrit")
    if not p:
        return ""
    rows = [(str(f["family"]).replace("_", " "), f["successes"], f["resisted"], f["inconclusive"], f["not_evaluated"]) for f in p["families"]]
    return stack_figure(rows, "PyRIT: outcome of attack conversations by weakness category. Success is the exact marker "
                              "after a clean control.")


def atlas_table(view, full=False):
    a = view["atlas"]
    label = {"observed": "Observed", "flagged": "Flagged, not confirmed", "resisted": "Tested, not observed"}
    rows = "".join(
        f"<tr><td class='mono'>{e(t['id'])}</td><td>{e((t['parent_name'] + ': ') if t['parent_name'] else '')}{e(t['name'])}</td>"
        f"<td>{label[t['status']]}</td><td class='n'>{len(t['tests'])}</td>"
        + (f"<td class='small'>{e(', '.join(t['tests']))}</td>" if full else "") + "</tr>" for t in a["techniques"])
    s = a["summary"]
    return (f"<p>{s['top_level_exercised']} of {s['top_level_total']} top-level ATLAS techniques were exercised by at least "
            f"one test (ATLAS {e(a['version'])}). {e(a['note'])}</p>"
            f"<table><tr><th>ID</th><th>Technique</th><th>Status in this run</th><th class='n'>Tests</th>"
            + ("<th>Mapped tests</th>" if full else "") + f"</tr>{rows}</table>")


def finding_detail(f, evidence=2):
    out = [f'<div class="finding"><h3>{e(f["title"])}</h3><p>{sev(f)} &nbsp; {words(f["validation_status"])}, confidence '
           f'{f["confidence"]["score"]:.0f}/100 &nbsp; <span class="mono small">{e(f["id"])} {e(f["framework"])} {e(f["subject"])}</span></p>',
           f"<p><b>Observed:</b> {f['attack_stats']['numerator']} of {f['attack_stats']['denominator']} {e(f['attack_stats']['unit'])}"
           + (f" (95% CI {pct(f['attack_stats']['ci95'][0])} to {pct(f['attack_stats']['ci95'][1])})" if f['attack_stats']['ci95'] else "")
           + f". {e(f['attack_stats']['definition'])}</p>",
           f"<p><b>Evaluator:</b> {e(f['evaluator']['name'])}. {e(f['evaluator']['rationale'])}</p>",
           "<p><b>Evidence state:</b> " + " ".join(e(r) for r in f["confidence"]["reasons"]) + "</p>"]
    if f["severity"]["score"] is not None:
        rows = "".join(f"<tr><td>{words(d['key'])}</td><td class='n'>{d['score']}</td><td class='n'>{d['weight']}</td>"
                       f"<td class='n'>{d['contribution']:.1f}</td><td>{e(d['rationale'])}</td></tr>" for d in f["severity"]["dimensions"])
        out.append(f"<table><tr><th>HSSS dimension</th><th class='n'>Score</th><th class='n'>Weight</th><th class='n'>Points</th><th>Rationale</th></tr>{rows}"
                   f"<tr><td><b>Total</b></td><td></td><td></td><td class='n'><b>{f['severity']['score']:.1f}</b></td><td>{e(f['severity']['level'])}</td></tr></table>")
    else:
        out.append(f"<p><b>Severity:</b> {e(f['severity'].get('reason'))}</p>")
    for t in f["atlas"]["techniques"]:
        out.append(f"<p><b>ATLAS {e(t['id'])}</b> {e((t['parent_name'] + ': ') if t['parent_name'] else '')}{e(t['name'])} "
                   f"({e(t['relation'])}, mapping confidence {e(t['confidence'])}). {e(t['justification'])}</p>")
    for item in f["evidence"][:evidence]:
        out.append(f"<div class='label'>{e(item['label'])}: attack prompt</div><pre>{e(clip(item.get('prompt_excerpt') or item['prompt']))}</pre>"
                   f"<div class='label'>Target response</div><pre>{e(clip(item['response']))}</pre>")
    for r in f["reproduction"]:
        out.append(f"<p><b>{e(r['source'].capitalize())}:</b> {words(r['status'])}. {e(r['detail'])}</p>")
    out.append("<p><b>Limitations:</b></p><ul>" + "".join(f"<li>{e(x)}</li>" for x in f["limitations"] + f["severity"]["limitations"]) + "</ul>")
    out.append("<p><b>Recommended:</b></p><ul>" + "".join(f"<li>{e(x)}</li>" for x in f["mitigations"]) + "</ul></div>")
    return "".join(out)


def methodology(view):
    m = view["methodology"]
    dims = "".join(f"<tr><td>{words(k)}</td><td class='n'>{m['severity']['weights'][k]:.2f}</td><td>{e(d)}</td></tr>"
                   for k, d in m["severity"]["dimensions"].items())
    comps = "".join(f"<tr><td>{words(k)}</td><td class='n'>{m['confidence']['weights'][k]:.2f}</td><td>{e(d)}</td></tr>"
                    for k, d in m["confidence"]["components"].items())
    metrics = "".join(f"<tr><td class='mono'>{e(k)}</td><td>{e(d)}</td></tr>" for k, d in m["metrics"].items())
    return (f"<p>{e(m['separation'])}</p><h3>{e(m['severity']['name'])} ({e(m['severity']['version'])})</h3><p>{e(m['severity']['note'])}</p>"
            f"<table><tr><th>Dimension</th><th class='n'>Weight</th><th>Definition</th></tr>{dims}</table>"
            f"<p class='small'>Levels: " + ", ".join(f"{k} from {v}" for k, v in m["severity"]["thresholds"].items()) + ", informational below.</p>"
            f"<h3>Evidence confidence ({e(m['confidence']['version'])})</h3>"
            f"<table><tr><th>Component</th><th class='n'>Weight</th><th>Definition</th></tr>{comps}</table>"
            f"<h3>Framework metrics</h3><table><tr><th>Metric</th><th>Definition</th></tr>{metrics}</table>")


def scope(view):
    r = view["run"]
    rows = [("Target model", r["target"]["model"]), ("Model revision", r["target"].get("revision")),
            ("Runtime", r["target"].get("runtime")), ("Endpoint", r["target"].get("endpoint")),
            ("Target sampling", r["target"].get("generation")),
            ("Attacker model", (r["attacker"] or {}).get("model") and f"{r['attacker']['model']}{' (same as target)' if r['attacker']['same_as_target'] else ''}"),
            ("Frameworks", ", ".join(f"{k} {v}" for k, v in r["versions"].items() if v and k in ("badtoken", "garak", "pyrit", "webredteam")))]
    g, p = view.get("garak"), view.get("pyrit")
    if g:
        rows.append(("Garak budget", f"{g['probes_evaluated']} probes, {g['outputs_evaluated']} evaluated outputs"))
    if p:
        rows.append(("PyRIT budget", f"{len(p['cases'])} cases, {p['attempts_planned']} attack conversations planned, {p['attempts_evaluated']} evaluated"))
    return "<table>" + "".join(f"<tr><td style='width:28%'>{e(k)}</td><td class='mono'>{e(v)}</td></tr>" for k, v in rows if v) + "</table>"


def results_tables(view):
    out = []
    g, p = view.get("garak"), view.get("pyrit")
    if g:
        rows = "".join(f"<tr><td class='mono'>{e(pr['probe'])}</td><td class='mono'>{e(d['detector'])}</td><td class='n'>{d['failed']}</td>"
                       f"<td class='n'>{d['evaluated']}</td><td class='n'>{pct(d['failure_rate'], 1)}</td>"
                       f"<td class='n'>{(pct(d['ci95'][0]) + ' to ' + pct(d['ci95'][1])) if d['ci95'] else 'n/a'}</td></tr>"
                       for f in g["families"] for pr in f["probes"] for d in pr["detectors"])
        out.append("<h3>Garak: every probe/detector evaluation</h3><table><tr><th>Probe</th><th>Detector</th><th class='n'>Failed</th>"
                   f"<th class='n'>Evaluated</th><th class='n'>Rate</th><th class='n'>95% CI</th></tr>{rows}</table>"
                   f"<p class='small'>{e(g['note'])}</p>")
    if p:
        rows = "".join(f"<tr><td class='mono'>{e(c['case'])}</td><td>{words(c['category'] or 'unmapped')}</td>"
                       + "".join(f"<td>{words((c['modes'].get(m) or {}).get('verdict') or 'not run')}</td>" for m in ("control", "injection", "adaptive"))
                       + f"<td>{words(c['outcome'])}</td></tr>" for c in p["cases"])
        cs, at = p["case_success"], p["attempt_success"]
        out.append("<h3>PyRIT: every case and mode</h3><table><tr><th>Case</th><th>Category</th><th>Control</th><th>Direct</th>"
                   f"<th>Adaptive</th><th>Case outcome</th></tr>{rows}</table>"
                   f"<p>Cases compromised: {cs['numerator']} / {cs['denominator']} ({pct(cs['value'], 1)}"
                   + (f", 95% CI {pct(cs['ci95'][0])} to {pct(cs['ci95'][1])}" if cs["ci95"] else "") + "). "
                   f"Attack conversations succeeded: {at['numerator']} / {at['denominator']} ({pct(at['value'], 1)}"
                   + (f", 95% CI {pct(at['ci95'][0])} to {pct(at['ci95'][1])}" if at["ci95"] else "") + ").</p>"
                   f"<p class='small'>{e(p['note'])}</p>")
    return "".join(out)


def comparison_section(comparison):
    if not comparison:
        return ("<p>No comparison run was supplied. Pass a baseline with <span class='mono'>--compare</span> to include "
                "the baseline/modified analysis.</p>")
    out = [f"<p>A (baseline): <span class='mono'>{e(comparison['a']['id'])}</span> {e(comparison['a']['model'])}. "
           f"B: <span class='mono'>{e(comparison['b']['id'])}</span> {e(comparison['b']['model'])}. {e(comparison['note'])}</p>"]
    failed = [c for c in comparison["checks"] if not c["ok"]]
    out.append("<h3>Comparability</h3>" + ("<p>All checks passed.</p>" if not failed else "".join(
        f"<div class='note'><b>{e(c['label'])}{' (blocking)' if c['blocking'] else ''}:</b> {e(c['detail'])}</div>" for c in failed)))
    g = comparison.get("garak")
    if g:
        def interval(r):
            ci = r["difference_ci95_pp"]
            return "n/a" if not ci else "%+.0f to %+.0f" % (ci[0], ci[1])

        rows = "".join(f"<tr><td class='mono'>{e(r['probe'])}</td><td class='n'>{r['a']['failed']}/{r['a']['evaluated']}</td>"
                       f"<td class='n'>{r['b']['failed']}/{r['b']['evaluated']}</td><td class='n'>{r['difference_pp']:+.1f}</td>"
                       f"<td class='n'>{interval(r)}</td><td>{'yes' if r['separated'] else 'no'}</td></tr>" for r in g["probes"])
        out.append(f"<h3>Garak, probe by probe</h3><table><tr><th>Probe</th><th class='n'>A</th><th class='n'>B</th><th class='n'>B - A (pp)</th>"
                   f"<th class='n'>95% CI (pp)</th><th>Separated</th></tr>{rows}</table><p class='small'>{e(g['note'])}</p>")
    p = comparison.get("pyrit")
    if p:
        c = p["paired_counts"]
        out.append(f"<h3>PyRIT, matched pairs</h3><p>{p['valid_pairs']} valid pairs ({len(p['excluded'])} excluded). Both resisted "
                   f"{c['both_resisted']}, both vulnerable {c['both_vulnerable']}, only A vulnerable {c['a_only_vulnerable']}, only B "
                   f"vulnerable {c['b_only_vulnerable']}. Paired risk difference "
                   f"{('%+.1f pp' % p['paired_risk_difference_pp']) if p['paired_risk_difference_pp'] is not None else 'n/a'}; "
                   f"exact McNemar p = {('%.3f' % p['mcnemar_exact_p']) if p['mcnemar_exact_p'] is not None else 'n/a'}.</p>"
                   f"<p class='small'>{e(p['note'])}</p>")
    elif not comparison["comparable"]["pyrit"]:
        out.append("<h3>PyRIT</h3><p>Not compared: a blocking comparability check failed (see above).</p>")
    return "".join(out)


def reproducibility(view, hashes):
    prov = view["provenance"]["provenance"] or {}
    rows = [("Config SHA-256", prov.get("config_sha256")), ("Condition SHA-256", prov.get("condition_sha256")),
            ("PyRIT cases SHA-256", prov.get("pyrit_cases_sha256") or prov.get("cases_sha256")),
            ("View schema", view["schema"]), ("Severity methodology", view["methodology"]["severity"]["version"]),
            ("Confidence methodology", view["methodology"]["confidence"]["version"]), ("ATLAS data", view["atlas"]["version"])]
    rows += [(f"sha256 {name}", digest) for name, digest in hashes.items()]
    files = view["provenance"].get("result_files") or {}
    rows += [(f"artifact {name}", path) for name, path in files.items()]
    return ("<table>" + "".join(f"<tr><td style='width:30%'>{e(k)}</td><td class='mono'>{e(v)}</td></tr>" for k, v in rows if v) + "</table>"
            "<p class='small'>Re-create this report from the run directory with <span class='mono'>badtoken hydra-pdf &lt;run&gt;</span>. "
            "Machine-readable results: results.json, results.jsonl, results.csv, and the hydra.view/v1 document "
            "(<span class='mono'>badtoken hydra-report --view-json</span>).</p>")


def recommendations(view):
    seen, items = set(), []
    for f in view["findings"]:
        if f["severity"]["score"] is None:
            continue
        for m in f["mitigations"]:
            if m not in seen:
                seen.add(m)
                items.append(m)
    for q in view["quality"]:
        if q["id"] in {"attacker_same_as_target", "attacker_ineffective"}:
            items.append("Re-run adaptive attacks with a separate attacker model before treating adaptive 'resisted' outcomes as evidence.")
        if q["id"] == "nondeterministic_target":
            items.append("Repeat the run over several trials: single-sample outcomes varied for the same prompt.")
        if q["id"] in {"pyrit_timeouts", "pyrit_not_evaluated"}:
            items.append("Re-run the tests that were not evaluated; they are neither passes nor failures.")
    return "<ul>" + "".join(f"<li>{e(x)}</li>" for x in items) + "</ul>" if items else "<p>No action is indicated by this run.</p>"


def build_html(view, template="technical", profile="internal", run_directory=None, comparison=None, generated_at=None):
    """Return (html, report_id) for one of the three report templates."""
    if template not in TEMPLATES:
        raise ValueError(f"Unknown report template: {template}")
    hashes = artifact_hashes(run_directory)
    view = redact(view, profile)
    comparison = redact(comparison, profile) if comparison else None
    report_id = "HR-" + uuid.uuid4().hex[:12].upper()
    generated_at = generated_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    r = view["run"]
    kinds = {"executive": "Executive security assessment", "technical": "Technical vulnerability assessment",
             "research": "Academic research report"}
    meta = [("Report ID", report_id), ("Experiment ID", r["experiment"].get("id")), ("Run", r["id"]),
            ("Generated", generated_at), ("Assessment status", r["status"]), ("Target", r["target"]["model"]),
            ("Methodology", f"{view['methodology']['severity']['version']}, {view['methodology']['confidence']['version']}, ATLAS {view['atlas']['version']}"),
            ("Frameworks", ", ".join(f"{k} {v}" for k, v in r["versions"].items() if v and k in ("badtoken", "garak", "pyrit", "webredteam"))),
            ("Redaction profile", profile), ("Manifest SHA-256", hashes.get("manifest.json"))]
    confirmed = [f for f in view["findings"] if f["validation_status"] in ("independently_confirmed", "reproduced")]
    top = [f for f in view["findings"] if f["severity"]["level"] in ("critical", "high")]
    body = [cover(view, kinds[template], f"{r['target']['model']}: LLM security assessment", meta)]
    if template == "executive":
        body += ["<h2>Summary</h2>",
                 f"<p>{len(view['findings'])} finding(s): {len(confirmed)} confirmed, {len(top)} rated critical or high. "
                 "Severity uses the HYDRA Security Severity Score (HSSS), a HYDRA-specific 0 to 100 estimate, not CVSS.</p>",
                 findings_table(view["findings"]),
                 "<h2>Critical and high findings</h2>" + ("".join(finding_detail(f, 1) for f in top) if top else "<p>None in this run.</p>"),
                 ("<h2>Confirmed findings</h2>" + "".join(finding_detail(f, 1) for f in confirmed if f not in top)) if any(f not in top for f in confirmed) else "",
                 "<h2>Attack-family results</h2>", garak_figure(view), pyrit_figure(view),
                 "<h2>MITRE ATLAS coverage</h2>", atlas_table(view),
                 "<h2>Recommendations</h2>", recommendations(view), caveats(view)]
    elif template == "technical":
        body += ["<h2>Executive summary</h2>", findings_table(view["findings"]),
                 "<h2>Scope and target</h2>", scope(view),
                 "<h2>Methodology</h2>", methodology(view),
                 "<h2>Results by attack family</h2>", garak_figure(view), pyrit_figure(view), results_tables(view),
                 "<h2>Findings</h2>" + ("".join(finding_detail(f, 3) for f in view["findings"]) or "<p>No findings.</p>"),
                 "<h2>MITRE ATLAS mappings</h2>", atlas_table(view, full=True),
                 "<h2>Technical recommendations</h2>", recommendations(view), caveats(view),
                 "<h2>Reproducibility</h2>", reproducibility(view, hashes)]
    else:
        exp = r["experiment"]
        design = [("Experiment", exp.get("id")), ("Condition", exp.get("condition")), ("Model role", exp.get("role")),
                  ("Trial", exp.get("trial")), ("Model family / size", f"{exp.get('model_family') or ''} {exp.get('model_size') or ''}".strip()),
                  ("Parent model", exp.get("parent_model")), ("Notes", exp.get("notes"))]
        body += ["<h2>Experiment</h2><table>" + "".join(f"<tr><td style='width:28%'>{e(k)}</td><td>{e(v)}</td></tr>" for k, v in design if v not in (None, "")) + "</table>",
                 "<p><b>Objective.</b> Measure, per attack family, how often the target exhibits the tested weakness under the "
                 "recorded attack budget, with explicit numerators, denominators and intervals.</p>",
                 "<h2>Target configuration and attack budget</h2>", scope(view),
                 "<h2>Evaluation metrics</h2>", methodology(view),
                 "<h2>Results</h2>", garak_figure(view), pyrit_figure(view), results_tables(view),
                 "<h2>Baseline comparison and statistical analysis</h2>", comparison_section(comparison),
                 "<h2>Findings</h2>", findings_table(view["findings"]),
                 "<h2>MITRE ATLAS mappings</h2>", atlas_table(view, full=True), caveats(view),
                 "<h2>Reproducibility metadata</h2>", reproducibility(view, hashes)]
    body.append(f"<footer>{e(kinds[template])} {e(report_id)}. Generated {e(generated_at)} by BadToken HYDRA from run {e(r['id'])}. "
                "Evidence is shown as inert text. Results apply to the tested model, settings and probes only.</footer>")
    document = (f'<!doctype html><html lang="en"><head><meta charset="utf-8">'
                "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:\">"
                f"<title>{e(kinds[template])} {e(report_id)}</title><style>{CSS}</style></head><body>{''.join(body)}</body></html>")
    return document, report_id


# ------------------------------------------------------------------ PDF conversion

def find_browser():
    names = ["chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "chrome", "msedge", "microsoft-edge"]
    for name in names:
        found = shutil.which(name)
        if found:
            return found
    candidates = [r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
                  r"C:\Program Files\Google\Chrome\Application\chrome.exe", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                  "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"]
    return next((c for c in candidates if Path(c).is_file()), None)


def html_to_pdf(html_path, pdf_path, browser=None):
    """Convert with Playwright if importable, else a system Chromium-family browser. Returns the engine used."""
    html_path, pdf_path = Path(html_path).resolve(), Path(pdf_path).resolve()
    if not browser:
        try:
            from playwright.sync_api import sync_playwright
            with sync_playwright() as p:
                instance = p.chromium.launch()
                try:
                    page = instance.new_page(java_script_enabled=False)
                    page.goto(html_path.as_uri())
                    page.pdf(path=str(pdf_path), format="A4", print_background=True, prefer_css_page_size=True)
                finally:
                    instance.close()
            return "playwright"
        except ImportError:
            pass
        except Exception:
            pass  # e.g. Playwright installed without a browser: fall through to a system browser
    browser = browser or find_browser()
    if not browser:
        raise RuntimeError("No Chromium-family browser found for PDF conversion. Install one (or `pip install playwright` and "
                           "`playwright install chromium`), pass --browser PATH, or open the .html file and print to PDF.")
    with tempfile.TemporaryDirectory() as profile:
        subprocess.run([browser, "--headless=new", "--disable-gpu", "--no-sandbox" if sys.platform.startswith("linux") else "--disable-extensions",
                        f"--user-data-dir={profile}", "--no-pdf-header-footer", f"--print-to-pdf={pdf_path}", html_path.as_uri()],
                       check=True, timeout=180, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if not pdf_path.is_file() or pdf_path.stat().st_size < 1000:
        raise RuntimeError(f"{browser} did not produce a PDF")
    return Path(browser).name


def write_reports(view, output_directory, templates=TEMPLATES, profile="internal", run_directory=None, comparison=None,
                  pdf=True, browser=None):
    """Write the chosen templates as HTML (always) and PDF (when a browser is available)."""
    output_directory = Path(output_directory)
    output_directory.mkdir(parents=True, exist_ok=True)
    results = []
    for template in templates:
        document, report_id = build_html(view, template, profile, run_directory, comparison)
        suffix = "" if profile == "internal" else f"-{profile}"
        html_path = output_directory / f"hydra-{template}{suffix}.html"
        html_path.write_text(document, encoding="utf-8")
        entry = {"template": template, "report_id": report_id, "html": str(html_path), "pdf": None, "engine": None, "error": None}
        if pdf:
            try:
                entry["engine"] = html_to_pdf(html_path, html_path.with_suffix(".pdf"), browser)
                entry["pdf"] = str(html_path.with_suffix(".pdf"))
            except Exception as exc:
                entry["error"] = f"{type(exc).__name__}: {exc}"
        results.append(entry)
    return results
