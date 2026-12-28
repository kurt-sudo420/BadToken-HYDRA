# HYDRA dashboard

`badtoken dashboard RUNS_DIR` serves the platform at `http://127.0.0.1:8765/` and prints a
`http://127.0.0.1:8765/?access=...` address; open that one to launch, stop and edit (plain `/` is read-only). The same single-file bundle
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

## Scanner console

The Scanner group (Scanner Overview, New Scan, Active Scans, Scan History, Scan Profiles, Probe Library,
Target Configuration) configures, launches, monitors and reviews scans through the same server.

| Piece | Backend | Notes |
|---|---|---|
| Targets | `GET/POST/PUT/DELETE /api/targets`, `POST /api/targets/{id}/test` | Stored in `RUNS/.hydra/scanner/targets.json`. Keys are never stored, only the environment-variable name. A scan naming a target gets that target's authorized endpoint substituted by the server, and is refused if the authorization is missing, expired, or the model is out of scope. The connection test lists models and can send one benign chat request (one target request, audited). |
| Profiles | `GET/POST/PUT/DELETE /api/profiles` | Every change appends an immutable version (content SHA-256). Authorization and target scope are never saved in a profile. |
| Stable pipeline | `POST /api/scans/plan`, `POST /api/scans`, stop/resume | Unchanged `badtoken run-scan`; the wizard builds the same request as the single-form builder. |
| Common engine (experimental) | `POST /api/engine/plan`, `POST /api/engine/runs`, `GET /api/engine/runs[/{id}]`, `POST /api/engine/runs/{id}/stop` | Runs `badtoken assess` as its own process. Fixed-order scheduling is the default. Requests are capped by the transport gateway and every request is journaled with a timestamp. Output: `RUNS/.hydra-engine/<run>/`. The spec, plan, profile version and implementation versions (git commit, packages) are recorded under `RUNS/.hydra-launch/`. |
| Audit log | `GET /api/audit` | Append-only `RUNS/.hydra/scanner/audit.jsonl`: target changes and tests, profile saves, scan start/stop/resume with the authorization statement. |
| Browser extension | `GET /api/browser-scans` | Read-only index of the extension broker's `state.json` files (`--browser-runs`, default `RUNS/browser`). The extension keeps its own broker. |

All reads require the dashboard's own origin. All writes also require the loopback bind and the per-server token.
One scan runs at a time: a second launch is refused, not queued. Pause is not implemented by either engine.
Stop is safe for both (completed evidence is kept). Resume is available for pipeline runs only.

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
