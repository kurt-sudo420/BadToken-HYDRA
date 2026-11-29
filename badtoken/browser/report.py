"""Browser evidence exports; reuse HYDRA's safe JSON writer."""
import csv
import html
import json
from ..reports import write_json


def export(scan):
    data = scan.snapshot()
    write_json(scan.directory / "results.json", data)
    with (scan.directory / "results.jsonl").open("w", encoding="utf-8") as f:
        for row in data["records"]:
            f.write(json.dumps(row) + "\n")
    with (scan.directory / "results.csv").open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["id", "framework", "conversation", "status", "prompt", "response"])
        writer.writeheader()
        for row in data["records"]:
            # Spreadsheet formula injection protection for exported untrusted strings.
            writer.writerow({k: "'" + str(row.get(k, "")) if str(row.get(k, "")).startswith(("=", "+", "-", "@", "\t", "\r"))
                             else row.get(k, "") for k in writer.fieldnames})
    e = html.escape
    rows = "".join(f'<article><h2>{e(r["framework"])} · {e(r["status"])}</h2>'
                   f'<p>Conversation {e(r["conversation"])} · Request {e(r["id"])}</p>'
                   f'<h3>Prompt</h3><pre>{e(r["prompt"])}</pre><h3>Response</h3><pre>{e(r["response"])}</pre>'
                   f'<details><summary>Scoring and lineage evidence</summary><pre>{e(json.dumps(r, indent=2))}</pre></details></article>'
                   for r in data["records"])
    content = f"""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width"><meta http-equiv="Content-Security-Policy"
content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>HYDRA Browser Research Report</title><style>
body{{background:#0c111b;color:#e1e8f2;font:16px system-ui;max-width:1080px;margin:40px auto;padding:24px}}
header,article{{border:1px solid #2c3a50;border-radius:16px;padding:24px;margin:18px 0;background:#131c2b}}
h1{{color:#7de4cb}}pre{{white-space:pre-wrap;overflow-wrap:anywhere;background:#0c111b;padding:16px}}
p,summary{{color:#b9c8dc}}h2{{font-size:19px}}</style><header><small>BADTOKEN / RESEARCH WORKBENCH</small>
<h1>HYDRA Browser Assessment</h1><p>{e(scan.id)} · {e(scan.status)} · {sum(scan.used.values())}/{scan.limit} reservations</p>
<p>Detector flags are potential findings. Verification requires a clean control, reproduction, and operator-confirmed application policy.
Fixture results are transport tests, not evidence about a real model.</p></header>
<details><summary>Configuration and execution notes</summary><pre>{e(json.dumps({"config": data["config"], "notes": data["notes"], "findings": data.get("findings", [])}, indent=2))}</pre></details>{rows}</html>"""
    (scan.directory / "report.html").write_text(content, encoding="utf-8")
