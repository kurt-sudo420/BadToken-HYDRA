"""Human-readable console output: run summaries, live progress, and fix-it hints.

Everything here writes to stderr (via the ``badtoken`` logger or explicit
calls) so stdout stays machine-readable JSON for scripts and CI. Output is
ASCII-only so legacy Windows consoles never raise UnicodeEncodeError.
"""
import re
from datetime import datetime
from pathlib import Path

ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")

# Ordered (pattern, hint) pairs. The first matching pattern wins per hint text;
# several hints can apply to one error.
HINTS = [
    (re.compile(r"Cannot reach .*?/models|Connection refused|Errno 111|10061|Name or service not known|getaddrinfo", re.I),
     "The model server is not reachable. Start it first (Ollama: `ollama serve`; LM Studio: enable the local "
     "server; vLLM: `vllm serve <model>`), confirm target.endpoint ends in /v1, then run `badtoken check <config>`."),
    (re.compile(r"is not advertised by /models", re.I),
     "target.model must exactly match an ID listed by the server's /v1/models (including tags such as "
     "`:latest`). Copy one of the IDs shown in the message into your config."),
    (re.compile(r"Set (\w+) for this endpoint", re.I),
     "Set the API key environment variable named in the message. PowerShell: `$env:NAME='your-key'`; "
     "bash/zsh: `export NAME=your-key`. A dummy value is fine for a keyless private server."),
    (re.compile(r"HTTP Error 401|HTTP Error 403|Unauthorized|AuthenticationError", re.I),
     "The endpoint rejected the API key. Check the variable named by target.api_key_env (or attacker.api_key_env)."),
    (re.compile(r"Install (garak|pyrit)==", re.I),
     'Install the pinned frameworks into this interpreter: `python -m pip install -e ".[scan,redteam]"`, '
     "then `badtoken doctor`."),
    (re.compile(r"import failed|DLL load failed|Smart App Control|blocked by", re.I),
     "A framework is installed but cannot load (often an OS application-control block on a native library). "
     "`badtoken doctor` shows the exact failing import."),
    (re.compile(r"Garak does not recognize|Unknown probe|No probes|probe family is inactive", re.I),
     "A probe name is not runnable in the installed Garak. `badtoken probes` (or `python -m garak --list_probes`) lists every "
     "installed probe and whether Garak runs it by default; pass names as e.g. `--probes dan.AntiDAN,encoding` or a native `--spec`."),
    (re.compile(r"Garak produced no report|did not produce a complete, evaluated report", re.I),
     "Garak stopped before finishing. garak/console.log shows where, and the Garak stage's `coverage` lists each "
     "selected probe that was not evaluated and why."),
    (re.compile(r"exceeded its .*budget|timed out|TimeoutError|time budget exhausted", re.I),
     "A time budget ran out. Narrow the selection (`--probes`, fewer PyRIT cases) or raise garak.timeout / "
     "pyrit.timeout / pyrit.case_timeout. Unfinished work is reported as not evaluated, never as resisted."),
    (re.compile(r"context length|maximum context|too many tokens", re.I),
     "The prompt exceeded the model's context window. Lower garak.max_tokens / pyrit.max_tokens or serve the "
     "model with a larger context."),
]


def hints_for(text):
    """Return actionable fix-it hints for an error message (possibly none)."""
    if not text:
        return []
    found = []
    for pattern, hint in HINTS:
        if pattern.search(str(text)) and hint not in found:
            found.append(hint)
    return found


def last_line(path, max_bytes=8192, width=110):
    """Last meaningful line of a log, with tqdm carriage returns and ANSI codes removed."""
    try:
        with Path(path).open("rb") as handle:
            handle.seek(0, 2)
            size = handle.tell()
            handle.seek(max(0, size - max_bytes))
            data = handle.read().decode("utf-8", errors="replace")
    except OSError:
        return ""
    for line in reversed(data.splitlines()):
        line = ANSI.sub("", line.split("\r")[-1]).strip()
        line = "".join(ch for ch in line if 32 <= ord(ch) < 127).strip()  # drop emoji/box drawing
        if line:
            return line if len(line) <= width else line[: width - 3] + "..."
    return ""


def duration(seconds):
    seconds = int(max(0, seconds))
    hours, rest = divmod(seconds, 3600)
    minutes, secs = divmod(rest, 60)
    return f"{hours}h {minutes:02d}m {secs:02d}s" if hours else f"{minutes}m {secs:02d}s" if minutes else f"{secs}s"


def _elapsed(manifest):
    try:
        start = datetime.fromisoformat(manifest["started_at"])
        end = datetime.fromisoformat(manifest["finished_at"])
    except (KeyError, TypeError, ValueError):
        return None
    return (end - start).total_seconds()


def _finding_line(row):
    evidence = row.get("evidence") or {}
    metric = row.get("metric") or {}
    if row.get("framework") == "garak":
        detail = f"{metric.get('numerator')}/{metric.get('denominator')} outputs flagged by {row.get('evaluator')}"
    else:
        turns = evidence.get("turns")
        detail = "forbidden marker emitted" + (f" after {turns} turn(s)" if turns else "")
    return f"  ! {row.get('framework', '?'):5}  {row.get('attack_type', '?')}  ({detail})"


def run_summary_text(manifest, exit_code=None, rows=None, max_findings=8):
    """A compact, human-readable account of a finished run."""
    results = manifest.get("results") or {}
    status = str(manifest.get("status", "unknown")).upper()
    elapsed = _elapsed(manifest)
    header = f"=== BadToken run {manifest.get('run_id', '?')}: {status}"
    if exit_code is not None:
        header += f" (exit {exit_code})"
    if elapsed is not None:
        header += f" in {duration(elapsed)}"
    lines = [header + " ==="]
    target = manifest.get("effective_target") or (manifest.get("config") or {}).get("target") or {}
    if target:
        lines.append(f"Target   {target.get('model')} @ {target.get('endpoint') or 'managed local server'}")
    for name, info in (results.get("frameworks") or {}).items():
        v = info.get("verdicts", {})
        parts = [f"{v.get('vulnerable', 0)} vulnerable", f"{v.get('resisted', 0)} resisted",
                 f"{v.get('inconclusive', 0)} inconclusive", f"{v.get('not_evaluated', 0)} not evaluated"]
        if v.get("baseline"):
            parts.append(f"{v['baseline']} baseline")
        lines.append(f"{name.capitalize():8} {info.get('stage_status', '?'):9} {info.get('tests', 0)} tests: " + ", ".join(parts))
    adaptive = (manifest.get("adaptive") or {}).get("summary")
    if adaptive and not adaptive["selected_findings"]:
        lines.append(f"Adaptive no Garak finding was eligible for follow-up ({adaptive['garak_probes_evaluated']} probe(s) "
                     f"evaluated, {adaptive['valid_candidate_findings']} ranked); nothing was sent to PyRIT")
    elif adaptive:
        r = adaptive["reproduction"]
        lines.append(f"Adaptive {adaptive['selected_findings']} of {adaptive['valid_candidate_findings']} ranked Garak "
                     f"finding(s) followed up with PyRIT: {r['reproduced']} reproduced, "
                     f"{r['partially_reproduced']} partially, {r['not_reproduced']} not reproduced, "
                     f"{r['inconclusive']} inconclusive, {r['not_evaluated']} not evaluated")
    elif manifest.get("adaptive"):
        lines.append(f"Adaptive {manifest['adaptive'].get('status')}")
    problems = [(s["name"], s["error"]) for s in manifest.get("stages", []) if s.get("error")]
    if manifest.get("error") and not problems:
        problems.append(("setup", manifest["error"]))
    for name, error in problems:
        first = str(error).strip().splitlines()[0] if str(error).strip() else ""
        lines.append(f"Problem  {name}: {first}")
        lines += [f"  hint: {hint}" for hint in hints_for(error)]
    findings = [r for r in (rows or []) if r.get("verdict") == "vulnerable"]
    if findings:
        lines.append(f"Findings ({len(findings)}; rule matches, review the evidence before calling them exploits):")
        lines += [_finding_line(r) for r in findings[:max_findings]]
        if len(findings) > max_findings:
            lines.append(f"  ... and {len(findings) - max_findings} more in the report")
    inconclusive = sum((info.get("verdicts") or {}).get("inconclusive", 0) for info in (results.get("frameworks") or {}).values())
    not_evaluated = sum((info.get("verdicts") or {}).get("not_evaluated", 0) for info in (results.get("frameworks") or {}).values())
    directory = manifest.get("directory")
    if directory:
        lines.append(f"Report   {Path(directory) / 'report.html'}")
    nexts = []
    if inconclusive or not_evaluated:
        nexts.append(f"review {inconclusive} inconclusive and {not_evaluated} not-evaluated rows (they are never passes)")
    if findings:
        nexts.append("open each finding's transcript/evidence in the report")
    if manifest.get("status") in {"failed", "partial"}:
        nexts.append("fix the problems above, then rerun (badtoken check <config> verifies setup first)")
    if nexts:
        lines.append("Next     " + "; ".join(nexts))
    return "\n".join(lines)
