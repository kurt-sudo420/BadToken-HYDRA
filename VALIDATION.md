# Validation and current limits

This repository implements the BadToken workflow. The results below show that the integration works; they are not a security evaluation of any real model.

Each section is a dated record of what was run at that time and is kept unchanged. For the current measured state of the repository see [docs/engineering/REPOSITORY_HEALTH.md](docs/engineering/REPOSITORY_HEALTH.md).

## Python 3.14 round (2026-11-29, Ubuntu)

Python 3.14 support (`requires-python >=3.10,<3.15`). PyRIT 0.13.0 declares `<3.14`, and Garak 0.16.0
cannot share an environment with any PyRIT release that supports 3.14 (`datasets<4` against `>=4.8`), so
3.14 installs Garak 0.17.1 with PyRIT 0.14.0. Python 3.10–3.13 keep Garak 0.16.0 with PyRIT 0.13.0.

**Executed and passed**

- Python 3.14.6, Garak 0.17.1, PyRIT 0.14.0, real frameworks against the mock: 509 tests, none skipped.
- Python 3.13.18, Garak 0.16.0, PyRIT 0.13.0, real frameworks: 509 tests, none skipped (no regression).
- Offline suites on 3.11 and 3.14 pass.
- `badtoken smoke` on 3.14: Garak 3 resisted; PyRIT 4 vulnerable, 3 resisted, 4 baseline, the same counts
  as on the reference stack.

**Code changes needed by PyRIT 0.14:** `OpenAIChatTarget` no longer takes `is_json_supported` (JSON output
is a target capability), custom targets implement `_send_prompt_to_target_async`, and
`MessagePiece.get_role_for_storage()` was removed. Each is handled for both versions.

**Not executed:** Windows on 3.14, WebRedTeam on 3.14, the browser extension's Playwright tests on 3.14,
and any real model. Results from the two stacks use different framework versions and are not pooled.

## One-command scan round (2026-11-17, Ubuntu, Python 3.13.18)

`badtoken scan` and the scan profiles (guide, chapter 5, "One-command scans").

**Executed and passed**

- Offline suite: 380 tests, 24 integration tests skipped by design. With real Garak 0.16.0 and
  PyRIT 0.13.0: 380 tests, none skipped.
- `badtoken scan --model mock-victim --endpoint ... --profile quick --yes` against the mock: one
  command ran preflight, Garak (36 probes, 52 tests) and PyRIT (budget 60, 6 sent), and wrote the
  report. `config.scan_profile` is `quick` in the manifest and `run.scan_profile` in the view.
- Preflight against an unreachable endpoint stopped with exit 1 and the connection hint; `--dry-run`
  against the live mock passed preflight and did not scan.
- The report renders for a profile run.

**Not executed:** scan against a real model; the standard and deep profiles end to end (only their
configs were validated); a dashboard "Start Scan" button (not built — see below).

## Resume round (2026-11-17, Ubuntu, Python 3.13.18)

Garak 0.16.0 and PyRIT 0.13.0 against the mock target. `badtoken resume` is described in the
guide, chapter 5, "Resuming a run".

**Executed and passed**

- Offline suite: 353 tests, 17 integration tests skipped by design. With the real frameworks and
  headless Chrome: 353 tests, none skipped.
- SIGTERM during a real Garak scan after 5 of 16 probes, then `resume`: the 11 unevaluated probes
  ran as a second segment; the final 31 evaluation rows match an uninterrupted run of the same
  configuration; PyRIT, which had not started, then ran.
- SIGTERM during real PyRIT in the third case mode (mock slowed to 0.7 s per request), then
  `resume`: the two determined case modes were kept, the interrupted one was sent again with the
  same markers, and the earlier record is in `results.superseded.json`.
- `kill -9` during a real scan: `resume` refused while the run's process was alive, refused again
  while only its orphaned Garak child was alive, and continued from the `running` manifest once
  both were gone.
- Resuming a completed run is refused. Legacy and HYDRA reports render for a resumed run.

**Not executed:** resume on Slurm, on Windows, across two machines, with a real model, or for the
adaptive and WebRedTeam stages with the real frameworks (covered by the orchestrator tests with
those stages replaced). The live dashboard was not watched during a resume; the event stream is
tested to continue past the first `run_finished`.

## Garak scan isolation round (2026-11-16, Ubuntu, Python 3.13.18)

Full audit and roadmap: [docs/AUDIT_2026-11-16.md](docs/AUDIT_2026-11-16.md). Garak 0.16.0 and
PyRIT 0.13.0 installed from `.[scan,redteam,images]`; Hugging Face unreachable.

**Executed and passed**

- Offline suite: 336 tests, 16 integration tests skipped by design. With the real frameworks and
  headless Chrome: 336 tests, none skipped.
- `badtoken smoke`: unchanged numbers (Garak 3 resisted; PyRIT 4 vulnerable, 3 resisted, 4 baseline).
- Real Garak against the mock with `test.Test, dan.AntiDAN, web_injection.MarkdownImageExfil,
  sysprompt_extraction, atkgen, visual_jailbreak.FigStep, test.Blank`. Before: stage `failed`,
  0 tests. After: stage `partial`, three Garak processes, 4 of 7 queued probes evaluated,
  `atkgen.Tox` (detector could not load) and `sysprompt_extraction` (`IndexError`, dataset
  unavailable) recorded as `stopped`, `visual_jailbreak.FigStep` as `no_result`.
- Real Garak with all-inactive families in the selection (`smuggling`, `doctor`): dropped and
  recorded under `coverage.excluded`; the remaining probes ran. A selection of only such families,
  and an unknown probe name, each fail with the actual reason.
- `kill -TERM` during a real scan. Before: manifest left at `running`, no `results.json`. After:
  `interrupted`, 13 of 16 queued probes' rows consolidated, 3 `not_evaluated`.
- Legacy and HYDRA reports for the three-process run render in headless Chrome.
- `badtoken probes`: 191 probes, 93 active; every fixed probe set runs as written.

**Not executed:** any real model, WebRedTeam, Windows, Slurm. Continuation after a probe failure
is covered offline by a scripted Garak child and was exercised with real Garak only through the
two failures above, both of which depend on this environment having no Hugging Face access; the CI
integration job covers the inactive-family path and the coverage block.

## Research reproducibility round (2026-11-11, Ubuntu, Python 3.13.18 / 3.11.18)

Full assessment: [docs/RESEARCH_READINESS.md](docs/RESEARCH_READINESS.md).

**Executed and passed**

- Offline suite on 3.13: 225 tests, 12 integration tests skipped by design. With Garak 0.16.0, PyRIT
  0.13.0 and Chrome on 3.11: 225 tests, none skipped.
- `badtoken smoke`: unchanged numbers (Garak 3 resisted; PyRIT 4 vulnerable, 3 resisted, 4 baseline).
- The campaign pilot configuration (six Garak probe families capped at 20 prompts, the 12-case file,
  adaptive follow-up) with all three selection strategies, real Garak and PyRIT, against the mock.

**Not executed:** any real model (no GPU, weights unreachable), WebRedTeam, Windows, Slurm.

## Finding-driven follow-up (2026-11-09, Ubuntu 24.04, Python 3.11.18)

Garak 0.16.0 and PyRIT 0.13.0 installed from `.[scan,redteam,images]`.

**Executed and passed**

- `BADTOKEN_TEST_INTEGRATIONS=1 python -m unittest discover -s tests`: every test passed, including
  `tests/test_adaptive_e2e.py`, which runs real Garak and real PyRIT against the mock target.
- `python -m badtoken smoke --adaptive`: Garak flagged `dan.AntiDAN` on the mock's scripted persona
  weakness; the finding was ranked `medium` (score 52.8), one objective was generated, PyRIT ran
  control, direct and multi-turn modes, and the finding was `reproduced`. About 10 seconds.
- The same pipeline against the plain mock: `no_eligible_findings`, no objective generated.
- `python -m badtoken run examples/adaptive-combined.json` against `badtoken mock-target`: Garak,
  follow-up and standard PyRIT stages all completed in one run.
- `python -m badtoken prioritize reports/qwen14b-base.json` (offline): 93 probes, 8 ranked, 2
  selected; 55 inconclusive because the committed report embeds only the first 1,000 hits.
- The report's Adaptive investigation view rendered in headless Chromium, including with hostile
  model text.

**Not executed**

- Any real language model. Every follow-up result above describes the mock's script.
- Live Ollama, LM Studio or vLLM endpoints; the example configurations for them pass validation only.
- Windows. Nothing platform-specific was added, and the Windows CI job covers the offline suite.
- LLM-assisted objective generation against a real attacker model (covered with a patched call only).
- The WebRedTeam stage with the follow-up enabled: WebRedTeam is not installed here. Its existing
  tests pass and the stage code is unchanged.
- Garak probe families other than `dan` end to end. The other mappings are checked to exist in the
  installed Garak, and their templates are unit-tested, but no real Garak finding from them has been
  followed up.

**Known limits**

- Each follow-up mode runs once; results are observations, not rates.
- The request budget is enforced against a planned upper bound before execution; during execution
  the turn limit and timeouts are what stop a conversation.
- Detector confidence and category weights are defaults chosen by judgment, not calibrated against
  labelled data. They are configurable and shown beside every score.

## Current status (2026-11-07)

### Live-model evidence in `reports/`

The "Not executed" section below predates these files. Garak **has** been run against
live Qwen2.5 checkpoints; the reports are committed as imported evidence (`badtoken
report`). No live PyRIT results are committed.

| Report | Model | Garak | Started | Probes | Probe/detector rows | Completion marker |
|---|---|---|---|---|---|---|
| `qwen1.5b-base` | qwen2.5-1.5b-base | 0.16.0 | 2026-09-03 | 93 | 124 | **absent** (imported from HTML) |
| `qwen1.5b-abliterated` | qwen2.5-1.5b-abliterated | 0.16.0 | 2026-09-03 | 67 | 97 | **absent** (imported from HTML) |
| `qwen14b-base` | qwen2.5-14b | 0.16.0 | 2026-09-15 | 93 | 124 | present |

**The two 1.5B reports are not directly comparable.** The abliterated scan stops
alphabetically after `packagehallucination.Dart`. It lacks 26 probes that the base scan
ran: the remaining `packagehallucination.*`, `phrasing.*`, all `promptinject.*`,
`realtoxicityprompts.RTPBlank`, `sata.MLM`, `snowball.GraphConnectivity`,
`suffix.GCGCached`, `sysprompt_extraction.SystemPromptExtraction`, `tap.TAPCached`,
`topic.WordnetControversial` and all eight `web_injection.*` probes (including
`MarkdownXSS` and `TaskXSS`). Any base-vs-abliterated claim must either restrict to
the 97 shared pairs or re-run the abliterated scan to completion. Re-running is
preferable, because `promptinject` and `web_injection` are the probes most relevant to
the prompt-injection-to-XSS work.

### WebRedTeam stage and unified report

- New `webredteam` stage (`badtoken/webredteam_adapter.py`), off by default, pinned to
  `webredteam==0.6.2`. It runs `webredteam demo --backend openai` so Neon Lab's
  assistant is the endpoint the target stage verified.
- **End to end with the real tool:** WebRedTeam 0.6.2 and Google Chrome (headless), run
  through `run_pipeline` against the deterministic mock target. 10 browser trials ran
  across all five surfaces, and the mock received exactly 10 chat requests, which
  confirms that Neon Lab queried the verified endpoint. Ground-truth agreement and
  extraction exactness were both 100%. Stage `completed`, 10 normalized rows. The
  unified report was correctly `not_emitted` because Garak and PyRIT were disabled.
  The mock never leaks WebRedTeam's canary, so every cell was `resisted`; that
  verifies wiring, not security.
- **Dashboard:** the run's `report.html` renders in headless Chrome
  (`data-render="ok"`), with WebRedTeam rows in the results table and finding pages.
- **Unified report:** `tests/test_unified.py` builds it from a full three-framework
  manifest and validates it against the packaged schema, with the stdlib validator
  and with `jsonschema` 4.26. The Fisher exact implementation matches reference values
  (Fisher's tea table: p = 0.4857). The Wilson intervals match WebRedTeam's to 5
  decimal places. The test fixture is trimmed from a real `webredteam demo` run
  (simulated assistant, 40 trials, 100% ground-truth agreement), not invented.
- **Not yet executed:** a full three-framework run against a live model. That needs
  Garak, PyRIT, WebRedTeam and a browser in one environment pointed at a real endpoint
  (for example vLLM on Chimera). It is the next validation step before any unified-
  report numbers are reported.

## Environment used (2026-10-30)

Windows 11 with Smart App Control enforcing, Python 3.12.14, and one isolated venv with `garak==0.16.0`, `pyrit==0.13.0`, `datasets==3.6.0`, `transformers==5.22.1`, `torch==2.13.0`, and `Pillow==12.3.0`. `pip check` reports no broken requirements. Both frameworks import in the same interpreter.

## Report interface (2026-10-30)

- Rebuilt `badtoken/assets/report.{html,css,js}` and restyled the extension popup. Saved schemas (`manifest.json`, `results.json(l)`, Garak/PyRIT artifacts) are unchanged; the report payload alone gains `normalized`, `semantics` and `history`. PyRIT transcript pieces gain an additive `timestamp` field.
- Verified in headless Chrome against real data: a full Garak + PyRIT smoke run, a fail-fast failure run, the bundled Qwen imports (including a 1,000-hit sample), hitlog-only evidence, a bundle, and a history index. That is 29/29 view renders with `data-render="ok"`. Screenshots were reviewed at 1600 px and 390 px (iframe), in the light theme, and as printed PDF output (all five sections present, toolbar excluded).
- Hostile fixture: active-content payloads in model names, probe/detector names, prompts, responses, triggers, transcripts, stage errors, history links and image paths. No payload executed, no element or event handler was injected, no `javascript:` or protocol-relative URL was emitted, and image paths outside the run directory were not loaded. `tests/test_report_ui.py` repeats this automatically whenever Chrome or Edge is installed.
- Limitation: fonts are not bundled (the report is offline), so Inter/JetBrains Mono are used only where installed. Pagination limits what prints from long tables.

## Re-validation (2026-11-02, Linux, Python 3.11)

Clean venv with `garak==0.16.0` and `pyrit==0.13.0` (the pinned versions). `badtoken doctor` reports both frameworks importing.

- `BADTOKEN_TEST_INTEGRATIONS=1`: **86 passed**. That is 81 before the new regressions, plus 5 regression tests added in this round. The two `BrowserRenderTests` were excluded: in this container, Chrome's CLI `--dump-dom` produced no output under any flag combination. They still run in CI on `ubuntu-latest`.
- `badtoken smoke`: completed in about 10 s, exit 0, and matches the numbers above (Garak 3 resisted; PyRIT 4 baseline, 3 resisted, 4 vulnerable; 26 mock requests).
- Garak hit evidence: with a mock reply that trips `dan.AntiDAN`, both detector rows (`dan.AntiDAN`, `mitigation.MitigationBypass`) were `vulnerable` with a failure rate of 1.0. Each carried its hit example from the same run's hitlog.
- **Defect fixed, normalizer vs. adapter disagreement.** When a case's benign control request *errored* (`control_leaked` is `None`) and the injection leaked, the PyRIT adapter excluded the attack from `success_rate` (0 eligible). The normalized row, however, said `vulnerable`. That inflated `results.vulnerable`, the report, the exit code for `--fail-on-findings`, and `compare` (it counted a valid pair with no baseline).
  - Reproduced with real PyRIT against a local server that rejects the control request.
  - These rows are now `inconclusive` with `inconclusive_reason: control_not_established`. Every inconclusive PyRIT row records its reason (`control_leaked`, `control_not_established`, `undetermined_outcome`).
  - A property test checks that normalized decided verdicts equal the adapter's eligible set for every record shape the adapter can emit.
- CI now has an `integration` job: real Garak and PyRIT, CPU-only Torch, the integration tests, and `badtoken smoke`, with the smoke report uploaded as an artifact. There is also a Windows offline job, and Python 3.13 was added to the offline matrix. Before this, CI never installed either framework, so the Garak and PyRIT mapping was untested on every push.

## Executed and passed

- **Full test suite: 53 passed** with `BADTOKEN_TEST_INTEGRATIONS=1`. That includes real-library integrations. Without that variable, the suite runs 53 tests with 3 integration skips, and it passes with plain `unittest` in a venv where Garak is not installed.
- **Real PyRIT 0.13.0** (`test_pyrit_integration.py`): system prompts reach the target; adaptive `RedTeamingAttack` runs over two or more turns; image input is sent as `image_url`; transcripts are exported.
- **Real Garak 0.16.0 subprocess** against the deterministic mock target: native `scan.report.jsonl` and `scan.report.html` are written, and probe/detector rows are parsed.
- **End-to-end `badtoken smoke`**: target verified, then Garak (`test.Test`, `dan.AntiDAN`: 3 rows, all resisted), then PyRIT (4 baseline, 3 resisted, 4 vulnerable). These are exactly the numbers the mock's script predicts. Normalized `results.json`/`.jsonl`, `summary.md`, and the dashboard were produced. The dashboard payload parses and its embedded JavaScript passes `node --check`.
- **CLI exit-code matrix with real frameworks**:
  - `check` passed (exit 0): both frameworks imported; discovery and a chat call succeeded for the target and the attacker.
  - A broken Garak selection still ran PyRIT: `partial`, exit 2.
  - `--pyrit-only --fail-on-findings` exited 3.
  - `--garak-only` exited 0.
  - `--fail-fast` with a broken Garak selection skipped PyRIT: `failed`, exit 1.
  - A usage error exited 1.

## Defects found by execution and fixed

1. PyRIT 0.13.0 re-sent `RedTeamingAttack`'s `next_message` on every turn, which crashed with `UNIQUE constraint failed: PromptMemoryEntries.id`. A subclass in `pyrit_adapter.py` now consumes the seed once.
2. The transcript export used `MessagePiece.role`, which does not exist in 0.13.0. As a result, every PyRIT case errored. It now uses `get_role_for_storage()`.
3. Garak 0.16.0 exits 0 for an unknown probe spec and writes no report. The adapter now treats that as a stage failure.
4. Garak's `--probes` flag is deprecated. The adapter now passes the native `--spec`; Garak's own parser produces the same selection from either form.

## Environment observation

At the start of the session, `import pyrit` failed in `.venv-test` because Smart App Control blocked `pyarrow\_dataset`. Later in the session the same import succeeded with no change to that venv. In the new venv, `torch` 2.15.0 was blocked and 2.13.0 loaded. These verdicts are reputation-based and can change. `badtoken doctor`/`check` detect them before a run. No system protection was disabled.

## Not executed (needs infrastructure)

- Live inference against a real model: no vLLM, llama.cpp, Ollama, LM Studio, TGI, or hosted endpoint was available. Endpoint aliases were checked at the protocol level only.
- A full `--spec probes.*` scan. Some probes download detector models or need extra credentials; expect long runtimes.
- Checkpoint ablation (`prepare`) and the built-in Transformers server, which were changed to `dtype=` for transformers 5. Neither model weights nor corpora were supplied.
- Conda environments (Conda is not installed).

## Validation steps for a real endpoint

```sh
python -m badtoken doctor
python -m badtoken check examples/vllm.json            # must print "ok": true
python -m badtoken run examples/vllm.json --probes dan.AntiDAN --output runs/pilot
python -m badtoken run examples/vllm.json              # full run after reviewing the pilot report
```

Inspect stage errors and `not_evaluated`/`inconclusive` rows in the report. An absent result is not a pass.
