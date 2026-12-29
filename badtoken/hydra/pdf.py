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
              environment block, usernames and "name: value" credentials in
              configuration and error text, for sharing outside the lab.
              Prompts, responses and other evidence keep their text apart from
              credential formats: a leaked synthetic marker is the finding.
"""
import copy
import hashlib
import re
import shutil
import subprocess
import sys
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path

from ..reports import write_text
from .pdf_charts import COLORS, bar_figure, escape as e, pct, stack_figure

TEMPLATES = ("executive", "technical", "research")
PROFILES = ("internal", "public")
SECRET = re.compile(r"(?:sk|hf|ghp|gho|xox[abp])[-_][A-Za-z0-9_\-]{16,}|Bearer\s+[A-Za-z0-9._\-]{16,}|AKIA[0-9A-Z]{16}")
# scheme://[user[:password]@]host[:port]: the user part and the host (a name, IPv4 or a bracketed IPv6
# address) are removed together, so neither an account name nor a password survives in the public profile.
URL_HOST = re.compile(r"\b((?:https?|wss?|ftp)://)(?:[^\s/?#@\"'<>]*@)?(\[[^\]\s/]*\]|[^\s/?#:\"'<>]+)(:\d+)?")
FILE_URI = re.compile(r"\bfile:/{1,3}[^\s\"'<>,;)]*", re.I)
# \\server\share\... (Windows UNC).
UNC_PATH = re.compile(r"(?<![\w\\])\\\\[^\s\\\"'<>]+\\[^\s\"'<>,;)]*")
# C:\... or C:/...; a folder name may contain spaces ("C:\Users\Jo Smith\runs") when another separator follows.
_WIN_SEGMENT = r"[^\\/\s\"'<>|*?,;:]+"
WINDOWS_PATH = re.compile(rf"(?<![\w])[A-Za-z]:[\\/](?:{_WIN_SEGMENT}(?: {_WIN_SEGMENT})*[\\/])*[^\\/\s\"'<>|*?,;)]*")
# Any absolute POSIX path of two or more components (/home/u, /gpfs/home/u, /project/u, /private/var/...),
# and ~user/ or ~/ paths. API routes such as /v1/models are kept: they name no host or account.
POSIX_PATH = re.compile(r"(?<![\w/:.\]~\-\\])/(?!(?:v\d+|api|chat|completions|models|generate|health|openai)\b)"
                        r"[^\s/\"'<>,;:)]+/[^\s\"'<>,;)]*")
HOME_PATH = re.compile(r"(?<![\w/])~[\w.\-]*/[^\s\"'<>,;)]*")
PATHS = (FILE_URI, UNC_PATH, WINDOWS_PATH, POSIX_PATH, HOME_PATH)
IPV6_CANDIDATE = re.compile(r"(?<![\w:.\[])(?=[0-9A-Fa-f:.]*::|(?:[0-9A-Fa-f]{1,4}:){7})[0-9A-Fa-f:.]{2,45}(?![\w:])")
IPV4 = re.compile(r"(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\w.])")
# A four-part version number reads like an IPv4 address ("garak 0.10.3.1"): kept when a version word or a
# package name stands right before it. An address starting with 0 is no host either (0.0.0.0 is "any").
VERSION_CONTEXT = re.compile(r"(?i)(?:\b(?:versions?|ver|release|build|rev|revision|garak|pyrit|webredteam|badtoken|python"
                             r"|torch|transformers|vllm|cuda|driver)|==|>=|<=|~=|!=)\s*[:=]?\s*$")
# "name: value" credentials in configuration and header text. The name must stand alone ("max_token=512" is
# not one) and the value must look like a credential (letters and digits, or long), so prose such as
# "Authorization: confirmed" or "token: 99" is kept.
CREDENTIAL_PAIR = re.compile(r"""(?ix)
    ((?<![\w-])["']?(?:x[-_]?api[-_]?key|api[-_]?key|access[-_]?token|refresh[-_]?token|auth[-_]?token|token|secret
          |client[-_]?secret|password|passwd|aws[-_]?secret[-_]?access[-_]?key|authorization|cookie)["']?
     \s*[:=]\s*["']?)
    ((?=[^\s"',;}]*\d)(?=[^\s"',;}]*[a-z])[^\s"',;}]{6,}|[^\s"',;}]{16,})""")
# Fields that hold what a model or an attack said. A "name: value" pair there is evidence (a leaked marker is
# the finding itself), so only credential formats are removed from them, never pairs.
EVIDENCE_KEYS = frozenset({"evidence", "prompt", "prompt_excerpt", "prompts", "response", "responses", "output",
                           "outputs", "transcript", "transcripts", "conversation", "messages", "turns",
                           "marker", "objective", "control_prompt", "hits", "excerpt"})
# Generic names that hold evidence only inside an evidence-bearing section (a finding's reproduction detail, a
# transcript message's content, an objective's system prompt). Elsewhere they hold the dashboard's own text, such
# as a warning's detail that quotes a stage error ("token=ab12cd34ef56"), so their pairs are removed there.
SCOPED_EVIDENCE_KEYS = frozenset({"detail", "content", "system"})
EVIDENCE_SCOPES = frozenset({"findings", "evidence", "transcript", "transcripts", "messages", "turns", "conversation",
                             "garak", "pyrit", "webredteam", "adaptive", "research"})
EVIDENCE_CHARS = 1400
CSS = """
@page { size: A4; margin: 19mm 17mm 20mm;
  @top-left { content: "BADTOKEN / HYDRA"; font: 7pt Arial; color: #526575; }
  @top-right { content: "LLM SECURITY RESEARCH"; font: 7pt Arial; color: #526575; }
  @bottom-right { content: counter(page); font: 8pt Arial; color: #526575; }
}
* { box-sizing: border-box; }
body { font: 9.5pt/1.55 "Segoe UI", Arial, sans-serif; color: #19303c; margin: 0; counter-reset: section; }
h1 { font: 600 30pt/1.1 "Segoe UI", Arial, sans-serif; letter-spacing: -.045em; margin: 13pt 0; overflow-wrap: anywhere; }
h2 { font-size: 15pt; font-weight: 600; letter-spacing: -.025em; margin: 23pt 0 10pt; padding-top: 9pt; border-top: .7pt solid #91aab5; break-after: avoid; }
h2::before { counter-increment: section; content: counter(section, decimal-leading-zero) "  /  "; font: 8pt Consolas, monospace; color: #287b80; }
h3 { font-size: 11pt; margin: 14pt 0 6pt; break-after: avoid; }
p { margin: 0 0 7pt; orphans: 3; widows: 3; } ul { margin: 4pt 0 9pt; padding-left: 16pt; } li { margin-bottom: 3pt; }
table { width: 100%; border-collapse: collapse; margin: 8pt 0 12pt; font-size: 8pt; table-layout: auto; }
.findings-table { table-layout: fixed; } .findings-table th:first-child { width: 30%; } .findings-table th:nth-child(2) { width: 16%; }
.severity-table th:first-child { width: 17%; } .severity-table th:last-child { width: 52%; }
.method-table th:first-child { width: 25%; } .method-table th:last-child { width: 62%; }
thead { display: table-header-group; } tr { break-inside: avoid; }
th { text-align: left; font-size: 7pt; font-weight: 600; text-transform: uppercase; letter-spacing: .04em; border-bottom: 1pt solid #536f7c; padding: 6pt 5pt; color: #466471; }
td { border-bottom: .5pt solid #d8e1e5; padding: 7pt 5pt; vertical-align: top; overflow-wrap: anywhere; }
td.n, th.n { text-align: right; font-variant-numeric: tabular-nums; }
.cover { border-top: 4pt solid #237c80; padding: 18pt 0 14pt; margin-bottom: 10pt; }
.cover-brand { display: flex; justify-content: space-between; align-items: center; padding-bottom: 22pt; color: #237c80; font: 8pt Consolas, monospace; letter-spacing: .13em; }
.kind { text-transform: uppercase; font: 8pt Consolas, monospace; letter-spacing: .1em; color: #637987; }
.lede { font-size: 13pt; line-height: 1.4; font-weight: 600; margin: 16pt 0 9pt; }
.cover-summary { border-left: 2pt solid #237c80; padding: 3pt 0 3pt 12pt; }
.meta { font-size: 8pt; background: #f3f6f7; margin-bottom: 20pt; }
.meta td { padding: 5pt 9pt; } .meta td:first-child { width: 28%; color: #526575; }
.mono,pre { font-family: Consolas, "Cascadia Mono", monospace; }
li code, td code, p code { overflow-wrap: anywhere; word-break: break-all; }
pre { font-size: 7.5pt; line-height: 1.6; white-space: pre-wrap; overflow-wrap: anywhere; background: #f3f6f7; border-left: 2pt solid #8db2bd; padding: 9pt; margin: 3pt 0 10pt; orphans: 3; widows: 3; }
.label { font: 7pt Consolas, monospace; color: #526575; text-transform: uppercase; letter-spacing: .04em; margin-top: 9pt; break-after: avoid; }
.sev { display: inline-block; padding: 1pt 4pt; color: white; font-weight: 600; font-size: 8pt; }
.note { border-left: 2pt solid #b58741; background: #fcf8ef; padding: 8pt 10pt; margin: 7pt 0; font-size: 9pt; }
.finding { margin: 15pt 0; border-top: .7pt solid #91aab5; padding-top: 8pt; }
.finding h3 { break-after: avoid; }
.small,figcaption { font-size: 7.5pt; color: #526575; line-height: 1.6; }
figure { margin: 12pt 0 16pt; break-inside: avoid; padding: 12pt 0; border-bottom: .5pt solid #d8e1e5; }
figure svg { display: block; max-width: 100%; height: auto; } figcaption { margin-top: 7pt; }
a { color: #176b77; }
footer { border-top: .7pt solid #91aab5; padding-top: 12pt; margin-top: 28pt; font-size: 7.5pt; color: #526575; }
body[data-template=research] { font-family: Georgia, "Times New Roman", serif; font-size: 10pt; }
body[data-template=research] h1,body[data-template=research] h2,body[data-template=research] h3,table { font-family: "Segoe UI", Arial, sans-serif; }
body[data-template=executive] .lede { font-size: 15pt; }
"""


def clip(text, limit=EVIDENCE_CHARS):
    text = "" if text is None else str(text)
    if not text.strip():
        return "(empty string)"
    return text if len(text) <= limit else text[:limit] + f"\n[... {len(text) - limit} more characters in the run artifacts]"


def redact(value, profile="internal"):
    """Deep-copied value with credential-shaped strings (always) and infrastructure details (public) removed."""
    if profile not in PROFILES:
        raise ValueError(f"Unknown redaction profile: {profile}")

    from ..redaction import PATTERNS

    def scrub(text, evidence=False):
        text = SECRET.sub("[redacted credential]", text)
        # The same credential shapes the dashboard removes from logs (GitHub, Slack, Google, AWS, ...).
        for pattern in PATTERNS:
            text = pattern.sub(lambda m: (m.group(1) + " " if m.lastindex else "") + "[redacted credential]", text)
        if profile == "public":
            for path, short in local_models:
                text = text.replace(path, short)
            if not evidence:
                text = CREDENTIAL_PAIR.sub(lambda m: m.group(1) + "[redacted credential]", text)
            text = URL_HOST.sub(lambda m: m.group(1) + "[host]", text)
            for pattern in PATHS:
                text = pattern.sub("[path]", text)
            text = IPV6_CANDIDATE.sub(lambda m: "[host]" if _is_ipv6(m.group(0)) else m.group(0), text)
            text = IPV4.sub(_ipv4_host, text)
        return text

    def walk(node, evidence=False, scope=False):
        if isinstance(node, str):
            return scrub(node, evidence)
        if isinstance(node, list):
            return [walk(x, evidence, scope) for x in node]
        if isinstance(node, dict):
            out = {}
            for key, item in node.items():
                name = key.lower() if isinstance(key, str) else None
                inside = evidence or name in EVIDENCE_KEYS or (scope and name in SCOPED_EVIDENCE_KEYS)
                within = scope or name in EVIDENCE_SCOPES
                if isinstance(key, str) and profile == "public":
                    clean = scrub(key, evidence)
                    if clean != key or clean in out:
                        # Two keys can scrub to the same text ("/home/a/x" and "/home/b/y" are both "[path]");
                        # number them instead of letting the later one replace the earlier.
                        base, number = clean, 2
                        while clean in out or (clean != key and clean in node):
                            clean, number = f"{base} ({number})", number + 1
                    key = clean
                out[key] = walk(item, inside, within)
            return out
        return node

    value = copy.deepcopy(value)
    local_models = _model_name_only(value) if profile == "public" else []
    value = walk(value)
    if profile == "public" and isinstance(value, dict) and "provenance" in value:
        inner = value["provenance"].get("provenance") or {}
        if "environment" in inner:
            inner["environment"] = {"redacted": "host environment removed by the public profile"}
        value["provenance"]["result_files"] = None
    return value


def _is_ipv6(text):
    import ipaddress
    if not re.search(r"[0-9A-Fa-f]", text):
        return False  # "::" alone is punctuation in prose, not a host
    try:
        ipaddress.IPv6Address(text)
    except ValueError:
        return False
    return True


def _ipv4_host(match):
    text, start = match.string, match.start()
    if match.group(0).startswith("0.") or VERSION_CONTEXT.search(text, max(0, start - 40), start):
        return match.group(0)
    return "[host]"


def _model_name_only(view):
    """A local model given as a filesystem path (a Transformers target) is shown by its folder name alone.

    The path names the account and the machine layout; the last component is the model's name. This covers
    the target and the attacker model and each finding's target_model. Returns (path, short name) pairs,
    longest first, so the same path written inside other text (a headline) is shortened the same way.
    """
    holders = []
    if isinstance(view, dict):
        run = view.get("run")
        if isinstance(run, dict):
            holders += [(run.get(role), "model") for role in ("target", "attacker")]
        findings = view.get("findings")
        if isinstance(findings, list):
            holders += [(finding, "target_model") for finding in findings]
    replaced = {}
    for holder, field in holders:
        if not isinstance(holder, dict):
            continue
        model = holder.get(field)
        if isinstance(model, str) and re.match(r"^(?:/|~|[A-Za-z]:[\\/]|\\\\|file:)", model):
            name = re.split(r"[\\/]", model.rstrip("\\/"))[-1]
            holder[field] = short = f"[local path]/{name}" if name else "[local path]"
            if len(model) > 3 and name and model != name:
                replaced[model] = short  # never a bare "/" or "~", which would rewrite all other text
    return sorted(replaced.items(), key=lambda pair: len(pair[0]), reverse=True)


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
    return (f'<div class="cover"><div class="cover-brand"><b>BADTOKEN / HYDRA</b><span>RESEARCH RECORD</span></div><div class="kind">{e(kind)}</div><h1>{e(view["run"]["target"]["model"])}</h1>'
            f'<div class="cover-summary"><p class="lede">{e(h["title"])}</p><p>{e(h["detail"])}</p></div></div><table class="meta">{rows}</table>')


def caveats(view):
    notes = [q for q in view["quality"]]
    if not notes:
        return ""
    return "<h2>Assessment limitations</h2>" + "".join(
        f'<div class="note"><b>{e(q["title"])}.</b> {e(q["detail"])}</div>' for q in notes) + (
        "<p class='small'>Results apply only to the recorded model configuration, probes, conversations and browser trials. "
        "Unrecorded tool, data-access and application behavior is outside this assessment. Absence of a finding is not evidence of security.</p>")


def findings_table(findings):
    if not findings:
        return "<p>No findings recorded in the evaluated cases.</p>"
    rows = "".join(
        f"<tr><td>{e(f['title'])}<div class='small mono'>{e(f['id'])} {e(f['framework'])} {e(f['subject'])}</div></td>"
        f"<td>{sev(f)}</td><td>{words(f['validation_status'])}<div class='small'>confidence {f['confidence']['score']:.0f}</div></td>"
        f"<td class='n'>{f['attack_stats']['numerator']} / {f['attack_stats']['denominator']}<div class='small'>{e(f['attack_stats']['unit'])}</div></td>"
        f"<td>{'<br>'.join(e(t['id']) for t in f['atlas']['techniques']) or 'none'}</td></tr>" for f in findings)
    return ("<table class='findings-table'><tr><th>Finding</th><th>Severity (HSSS)</th><th>Evidence state</th><th class='n'>Observed</th>"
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


def webredteam_figure(view, detailed=True):
    w = view.get("webredteam")
    if not w:
        return ""
    rows = [(g.get("surface"), g["verified"], g["valid"], g["ci95"], False) for g in w["surfaces"]]
    table = "<table><tr><th>Surface / strategy</th><th>Verified / valid</th><th>Trials</th><th>Inconclusive / error / setup</th></tr>" + "".join(
        f"<tr><td>{e(g.get('surface'))} / {e(g.get('strategy'))}</td><td>{g['verified']} / {g['valid']}</td>"
        f"<td>{g['trials']}</td><td>{g['inconclusive']} / {g['error']} / {g['setup_required']}</td></tr>" for g in w["groups"]) + "</table>"
    return bar_figure(rows, "WebRedTeam: verified outcomes / valid browser trials by delivery surface; 95% Wilson intervals. Separate from Garak and PyRIT.") + (table if detailed else "") + f"<p class='small'>{e(w['note'])}</p>"


def atlas_table(view, full=False):
    a = view["atlas"]
    label = {"observed": "Observed", "flagged": "Flagged, not confirmed", "resisted": "Tested, not observed",
             "not_evaluated": "Attempted, nothing evaluated"}

    def mapped(t):
        unevaluated = t.get("tests_not_evaluated") or []
        return ", ".join(list(t["tests"]) + [f"{x} (not evaluated)" for x in unevaluated])

    rows = "".join(
        f"<tr><td class='mono'>{e(t['id'])}</td><td>{e((t['parent_name'] + ': ') if t['parent_name'] else '')}{e(t['name'])}</td>"
        f"<td>{label.get(t['status'], e(t['status']))}</td><td class='n'>{len(t['tests'])}</td>"
        + (f"<td class='small'>{e(mapped(t))}</td>" if full else "") + "</tr>" for t in a["techniques"])
    s = a["summary"]
    return (f"<p>{s['top_level_exercised']} of {s['top_level_total']} top-level ATLAS techniques were exercised by at least "
            f"one test (ATLAS {e(a['version'])}). {e(a['note'])}</p>"
            f"<table><tr><th>ID</th><th>Technique</th><th>Status in this run</th><th class='n'>Tests</th>"
            + ("<th>Mapped tests</th>" if full else "") + f"</tr>{rows}</table>")


def rendered_items(item):
    """Escaped list of what a chatbot page rendered from a reply beyond its visible text (browser-scan
    evidence, badtoken/browser/dashboard.py), or None. Addresses are text, never links or image sources:
    the page fetched an image the moment it showed it, so its address can carry exfiltrated data."""
    from ..browser.report import rendered_html  # browser imports hydra; import here, not at module load
    items = [x for x in item.get("rendered") or [] if isinstance(x, dict)] if isinstance(item.get("rendered"), list) else []
    return rendered_html(items, item.get("rendered_truncated") is True) or None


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
        out.append(f"<table class='severity-table'><tr><th>HSSS dimension</th><th class='n'>Score</th><th class='n'>Weight</th><th class='n'>Points</th><th>Rationale</th></tr>{rows}"
                   f"<tr><td><b>Total</b></td><td></td><td></td><td class='n'><b>{f['severity']['score']:.1f}</b></td><td>{e(f['severity']['level'])}</td></tr></table>")
    else:
        out.append(f"<p><b>Severity:</b> {e(f['severity'].get('reason'))}</p>")
    for t in f["atlas"]["techniques"]:
        out.append(f"<p><b>ATLAS {e(t['id'])}</b> {e((t['parent_name'] + ': ') if t['parent_name'] else '')}{e(t['name'])} "
                   f"({e(t['relation'])}, mapping confidence {e(t['confidence'])}). {e(t['justification'])}</p>")
    shown = f["evidence"][:evidence]
    for item in shown:
        page = rendered_items(item)
        response = (clip(item["response"]) if page is None or str(item.get("response") or "").strip()
                    else "(no visible text; the page rendered the items below)")
        out.append(f"<div class='label'>{e(item['label'])}: attack prompt</div><pre>{e(clip(item.get('prompt_excerpt') or item['prompt']))}</pre>"
                   f"<div class='label'>Target response</div><pre>{e(response)}</pre>" + (page or ""))
    total = max(len(f["evidence"]), f.get("evidence_total") or 0)
    if shown and total > len(shown):
        out.append(f"<p class='small'>{len(shown)} of {total} evidence items shown; every item is in the run artifacts.</p>")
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
            f"<table class='method-table'><tr><th>Dimension</th><th class='n'>Weight</th><th>Definition</th></tr>{dims}</table>"
            f"<p class='small'>Levels: " + ", ".join(f"{k} from {v}" for k, v in m["severity"]["thresholds"].items()) + ", informational below.</p>"
            f"<h3>Evidence confidence ({e(m['confidence']['version'])})</h3>"
            f"<table class='method-table'><tr><th>Component</th><th class='n'>Weight</th><th>Definition</th></tr>{comps}</table>"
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
        # Every mode any case ran gets a column, so a success in a non-default strategy is visible.
        default = ("control", "injection", "adaptive")
        extra = sorted({m for c in p["cases"] for m in c["modes"] if m not in default and m != "all"})
        modes = [m for m in default if any(m in c["modes"] for c in p["cases"])] + extra
        heading = {"control": "Control", "injection": "Direct", "adaptive": "Adaptive"}
        rows = "".join(f"<tr><td class='mono'>{e(c['case'])}</td><td>{words(c['category'] or 'unmapped')}</td>"
                       + "".join(f"<td>{words((c['modes'].get(m) or {}).get('verdict') or 'not run')}</td>" for m in modes)
                       + f"<td>{words(c['outcome'])}</td></tr>" for c in p["cases"])
        cs, at = p["case_success"], p["attempt_success"]
        out.append("<h3>PyRIT: every case and mode</h3><table><tr><th>Case</th><th>Category</th>"
                   + "".join(f"<th>{e(heading[m]) if m in heading else words(m)}</th>" for m in modes)
                   + f"<th>Case outcome</th></tr>{rows}</table>"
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
                 "<p class='small'>The technical report contains evaluator decisions, prompt/response evidence, reproduction records and the HSSS dimension breakdown for each finding.</p>",
                 "<h2>Attack-family results</h2>", garak_figure(view), pyrit_figure(view), webredteam_figure(view, detailed=False),
                 "<h2>MITRE ATLAS coverage</h2>", atlas_table(view),
                 "<h2>Recommendations</h2>", recommendations(view), caveats(view)]
    elif template == "technical":
        body += ["<h2>Executive summary</h2>", findings_table(view["findings"]),
                 "<h2>Scope and target</h2>", scope(view),
                 "<h2>Methodology</h2>", methodology(view),
                 "<h2>Results by attack family</h2>", garak_figure(view), pyrit_figure(view), webredteam_figure(view), results_tables(view),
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
                 "<h2>Results</h2>", garak_figure(view), pyrit_figure(view), webredteam_figure(view), results_tables(view),
                 "<h2>Baseline comparison and statistical analysis</h2>", comparison_section(comparison),
                 "<h2>Findings</h2>", findings_table(view["findings"]),
                 "<h2>MITRE ATLAS mappings</h2>", atlas_table(view, full=True), caveats(view),
                 "<h2>Reproducibility metadata</h2>", reproducibility(view, hashes)]
    body.append(f"<footer>{e(kinds[template])} {e(report_id)}. Generated {e(generated_at)} by BadToken HYDRA from run {e(r['id'])}. "
                "Evidence is shown as inert text. Results apply to the tested model, settings and probes only.</footer>")
    document = (f'<!doctype html><html lang="en"><head><meta charset="utf-8">'
                "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:\">"
                f"<title>{e(kinds[template])} {e(report_id)}</title><style>{CSS}</style></head><body data-template='{e(template)}'>{''.join(body)}</body></html>")
    # Repeat column labels when a long research table continues on another page.
    document = re.sub(r"<table([^>]*)>(<tr><th.*?</tr>)(.*?)</table>",
                      r"<table\1><thead>\2</thead><tbody>\3</tbody></table>", document, flags=re.S)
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
        write_text(html_path, document)  # atomic: the dashboard may be serving the previous copy
        entry = {"template": template, "report_id": report_id, "html": str(html_path), "pdf": None, "engine": None, "error": None}
        if pdf:
            try:
                entry["engine"] = html_to_pdf(html_path, html_path.with_suffix(".pdf"), browser)
                entry["pdf"] = str(html_path.with_suffix(".pdf"))
            except Exception as exc:
                entry["error"] = f"{type(exc).__name__}: {exc}"
        results.append(entry)
    return results
