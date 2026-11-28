# HYDRA dashboard

`badtoken dashboard RUNS_DIR` serves the platform at `http://127.0.0.1:8765/`. The same single-file bundle
(`badtoken/assets/hydra/index.html`, built from `frontend/`) is embedded in every offline report.

## Pages and where their data comes from

| Group | Page | Source |
|---|---|---|
| Operations | Overview, Assessments, Findings, Targets, Coverage | `GET /api/history` run summaries (`hydra.run_summary/v1`, index schema 3) |
| Operations | Assessment workspace (Summary, Timeline, Coverage & chains, Garak, PyRIT, WebRedTeam, Adaptive engine, Follow-ups, Measurements, Compare, Run history, Methods) | `GET /api/runs/{id}/view` and the event stream; unchanged per-run views |
| Intelligence | Evidence Explorer | the selected run's view (`evidence`, `findings`, `provenance`) |
| Intelligence | Framework Analytics | run summaries (stable scanner) and the research index (common engine), in separate sections |
| Intelligence | MITRE ATLAS, OWASP GenAI | finding mappings in run summaries; ATLAS names from the vendored taxonomy; OWASP 2025 IDs in `frontend/src/lib/owasp.ts` |
| Research | Research Dashboard, Benchmark Comparisons, Experimental Results, Ablation Studies | `GET /api/research` (`hydra.research-index/v1`, built by `badtoken/hydra/research_index.py`) |
| Management | Reports, Integrations, Settings | existing export endpoints, `GET /api/catalog`, browser-local interface preferences |

The research index reads `research/validation` in a source checkout, or the directory passed with
`--research`. Each `artifacts/*/results.json` is validated against its schema
(`badtoken.component-efficiency/v1`, `badtoken.sharing-ablation/v1`, `badtoken.fixture-study/v1`);
malformed or unknown files are listed as rejected with the reason. Totals are sums of recorded trial rows.
Researchers can also import a `results.json` in the browser; imports are validated, labeled, held in memory
only, and never reach reports or the server.

## Integrity rules the code enforces

- **Verified** means a finding's state is `reproduced` or `independently_confirmed`. Detector flags and
  automated detections are shown as unverified.
- **Unique finding** = same target model, framework and probe or case. Later observations are merged and
  counted as repeat observations, never as new findings.
- **Requests per 1,000** uses only runs whose request ledger recorded target requests. Garak outputs and
  PyRIT conversations are different units and are never pooled into a rate.
- **Coverage** distinguishes flagged, tested without finding, attempted but unscored, and not tested.
  Untested cells are never shown as passed.
- **Research** values carry their evidence class (synthetic fixtures, real model, mock integration,
  imported). Absent A–G arms are shown as not executed; no metric cell is filled without an artifact.
- Model output, evidence and imported files render as text only. Endpoints are reduced to their origin and
  secret-named configuration values are redacted in the interface. Browser storage holds interface
  preferences only.

## Development

```bash
cd frontend
npm ci
npm run test:research   # calculation, filter, import, taxonomy and export tests
npm run build           # typecheck and rebuild badtoken/assets/hydra/index.html (commit the result)
npm run dev             # Vite on :5173, proxying /api to a running `badtoken dashboard` on :8765
```
