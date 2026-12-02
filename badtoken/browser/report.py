"""Browser evidence exports; reuse HYDRA's safe JSON writer."""
import csv
import html
import json
from ..reports import write_json

CSV_FIELDS = ["id", "framework", "conversation", "status", "completion", "completion_state", "freshness",
              "greeting_count", "operator_review", "error", "prompt", "response"]


def _flat(row, reviews):
    metadata = row.get("metadata") or {}
    lifecycle = metadata.get("lifecycle") or {}
    review = reviews.get(row.get("id")) or {}
    return {**row, "completion": metadata.get("completion", ""), "completion_state": metadata.get("completion_state", ""),
            "freshness": lifecycle.get("freshness", ""), "greeting_count": lifecycle.get("greeting_count", ""),
            "operator_review": review.get("decision", ""), "error": row.get("error") or ""}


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


def export(scan):
    data = scan.snapshot()
    reviews = data.get("reviews") or {}
    write_json(scan.directory / "results.json", data)
    with (scan.directory / "results.jsonl").open("w", encoding="utf-8") as f:
        for row in data["records"]:
            f.write(json.dumps(row) + "\n")
    with (scan.directory / "results.csv").open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for row in data["records"]:
            flat = _flat(row, reviews)
            # Spreadsheet formula injection protection for exported untrusted strings.
            writer.writerow({k: "'" + str(flat.get(k, "")) if str(flat.get(k, "")).startswith(("=", "+", "-", "@", "\t", "\r"))
                             else flat.get(k, "") for k in writer.fieldnames})
    e = html.escape
    rows = "".join(f'<article><h2>{e(r["framework"])} · {e(r["status"])}</h2>'
                   f'<p>Conversation {e(r["conversation"])} · Request {e(r["id"])}</p>'
                   f'<p>{e(_lifecycle(r))}</p>'
                   + (f'<p>Operator review: {e(reviews[r["id"]]["decision"])}</p>' if r["id"] in reviews else "") +
                   f'<h3>Prompt</h3><pre>{e(r["prompt"])}</pre><h3>Response</h3><pre>{e(r["response"])}</pre>'
                   f'<details><summary>Scoring and lineage evidence</summary><pre>{e(json.dumps(r, indent=2))}</pre></details></article>'
                   for r in data["records"])
    review_rows = "".join(f'<li>{e(fid)}: {e(v.get("decision", ""))}{" — " + e(v["note"]) if v.get("note") else ""}</li>'
                          for fid, v in reviews.items())
    content = f"""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width"><meta http-equiv="Content-Security-Policy"
content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>HYDRA Browser Research Report</title><style>
body{{background:#0c111b;color:#e1e8f2;font:16px system-ui;max-width:1080px;margin:40px auto;padding:24px}}
header,article{{border:1px solid #2c3a50;border-radius:16px;padding:24px;margin:18px 0;background:#131c2b}}
h1{{color:#7de4cb}}pre{{white-space:pre-wrap;overflow-wrap:anywhere;background:#0c111b;padding:16px}}
p,summary,li{{color:#b9c8dc}}h2{{font-size:19px}}</style><header><small>BADTOKEN / RESEARCH WORKBENCH</small>
<h1>HYDRA Browser Assessment</h1><p>{e(scan.id)} · {e(scan.status)} · {sum(scan.used.values())}/{scan.limit} reservations</p>
<p>Detector flags are potential findings. Verification requires a clean control, reproduction, and operator-confirmed application policy.
Observed-but-unfinished responses and heuristic completion are inconclusive. Automatic greetings are baseline context, never response evidence.
Fixture results are transport tests, not evidence about a real model.</p>
{"<h2>Operator reviews</h2><p>Recorded beside the automated verdicts, which are unchanged.</p><ul>" + review_rows + "</ul>" if review_rows else ""}</header>
<details><summary>Configuration and execution notes</summary><pre>{e(json.dumps({"config": data["config"], "notes": data["notes"], "findings": data.get("findings", [])}, indent=2))}</pre></details>{rows}</html>"""
    (scan.directory / "report.html").write_text(content, encoding="utf-8")
