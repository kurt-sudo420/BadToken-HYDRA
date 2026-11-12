> Historical assessment below. For the 2026-11-12 audit, corrected outcome/correlation semantics and current limitations, see [HYDRA 2.1 engineering notes](HYDRA_2_1_ENGINEERING.md).

# Research readiness assessment (2026-11-11)

Scope: the whole repository at `34ff232` plus the changes in this branch.
Environment used: Ubuntu, Python 3.13.18 (offline suite) and 3.11.18 (real
Garak 0.16.0 + PyRIT 0.13.0), 2 CPUs, no GPU, Google Chrome headless. Hugging
Face and the PyTorch wheel index were unreachable from this environment, so
**no real language model was run**. Everything below is either code inspection,
an automated test, a run against the built-in mock target, or an offline
re-analysis of reports already committed in `reports/`. Each claim says which.

Status scale: **Ready** (implemented, tested, and exercised end to end with the
real framework), **Partially ready** (works, with a stated gap), **Not ready**,
**Not verified** (not exercised in this session).

## A. Subsystem readiness

| Subsystem | Status | Evidence |
|---|---|---|
| Configuration and validation | Ready | 225 tests; new `experiment` and `generation` sections reject bad roles, trials, temperatures and top-p; 72 generated campaign configs all pass the validator. |
| Garak integration (subprocess, `--spec`, generations, seed, sampling, timeouts, partial results) | Ready (mock), not verified on a real model | Real Garak 0.16.0 against the mock in the integration suite and in a pilot run with six probe families and a 20-prompt cap (evaluated counts 2-40 per row, as the cap and 2 generations predict). Sampling options confirmed against `OpenAICompatible.DEFAULT_PARAMS`. Errors and zero-evaluated rows stay `not_evaluated` / `inconclusive` (existing tests). |
| Garak output parsing and classification | Ready | Report counts are checked for consistency per line; rows with zero evaluated outputs are `inconclusive`; normalized verdict counts in the smoke run match `results.csv` row by row. |
| PyRIT integration (single turn, multi-turn `RedTeamingAttack`, controls, scoring, transcripts) | Ready (mock), not verified on a real model | Real PyRIT 0.13.0 in the integration suite; the 12-case campaign file ran end to end (24 decided attacks, 12 controls). The earlier UNIQUE-constraint fix (`SeededRedTeamingAttack`) and the control-not-established rule remain covered by tests. Sampling is now configurable and recorded; defaults are unchanged (target 0.0, attacker 0.7). |
| Outcome vocabulary (vulnerable / resisted / inconclusive / not evaluated) | Ready | Existing property test that normalized verdicts equal the adapter's eligible set; errors never count as resisted. |
| WebRedTeam stage | Not verified | Not installed in this environment. Stage code was not changed; its offline tests (fixture from a real 0.6.2 run) pass. The 2026-11-07 end-to-end mock run in `VALIDATION.md` is the latest real execution. |
| Adaptive engine (prioritize -> objectives -> PyRIT -> correlate) | Partially ready | Works end to end with real Garak and PyRIT on the mock. It is evidence-driven: it reads each probe's failure counts, detector confidence and captured evidence, dedupes identical evidence, applies budgets, and records why each finding was or was not selected. Gaps: it selects once after Garak and does not iterate on PyRIT outcomes; scoring weights are judgment, not calibrated; on the committed Qwen 14B evidence only 3 of 93 probes are eligible at the research preset, so all strategies pick the same 3 (see D). |
| Non-adaptive baselines | Ready (new) | `selection.strategy` = `random` (seeded) or `fixed_order`, drawing from the same eligible pool with the same `top_k` and request budget. Run against the mock with real frameworks for all three strategies. `selection_saturated` flags runs where no strategy difference is possible. |
| Reproducibility metadata | Ready (new) | `manifest.provenance`: experiment block, `config_sha256`, seed-insensitive `condition_sha256`, PyRIT cases SHA-256, effective sampling per framework, host/CPU/memory/GPU/Slurm facts, local checkpoint metadata hashes and weight fingerprint (content hashes opt-in). Endpoint models cannot be fingerprinted by HYDRA; the revision must be supplied. |
| Exports | Ready | `results.json`, `results.jsonl` (existing) and `results.csv` (new) with explicit numerators and denominators per row. |
| HTML report | Ready | New "Experiment & reproducibility" panel in Provenance. All existing headless-Chrome render and hostile-content tests pass, and the hostile fixture now also covers the new panel. |
| Cross-run analysis | Partially ready | `compare` (paired PyRIT, existing), `garak-compare` (new, shared pairs only), `campaign` (new, per-condition summaries). Clustered or hierarchical models across trials are not implemented; the campaign summary reports per-trial values beside pooled intervals and says pooled intervals are optimistic. |
| Windows | Not verified | No Windows host here. New code uses only the standard library; GPU detection degrades to a recorded reason. The pilot PowerShell script was written but not executed. CI has a Windows offline job. |
| Real-model execution | Not ready (unexecuted) | Blocked here: no GPU and no access to model weights. Configurations are prepared (section F). |

## B. Changes made

Defects and gaps found by inspection or by running, and what was done:

1. **Sampling was hard-coded and unrecorded.** PyRIT always sent temperature 0.0 to the target and 0.7 to the attacker; Garak used its own default (0.7 in 0.16.0) without recording it; the adaptive record stated "0.0 / 0.7" as constants, which would have become false after any change. Now `target.generation` / `attacker.generation` (temperature, top-p, seed) and `garak.temperature` / `garak.top_p` are validated, sent only when set, and recorded in `provenance.generation`, the PyRIT summary and the adaptive record. A shared target/attacker server keeps the attacker's own defaults.
2. **No experiment identity in runs.** Added the `experiment` section (id, role baseline/abliterated/other, family, size, revision, parent model required for abliterated, condition, trial, `hash_weights`, notes) and `badtoken/provenance.py`. Experiment fields are copied onto every normalized row.
3. **No CSV export.** Added `results.csv`.
4. **No non-adaptive baseline for the adaptive engine.** Added `random` and `fixed_order` selection strategies, `selected_reason` and `selection_position` per finding, `eligible_pool` and `selection_saturated` in the summary, and CLI flags `--selection-strategy`, `prioritize --strategy/--seed`.
5. **Strategies could not be compared on identical evidence.** Added `garak.reuse_from` / `--reuse-garak`: loads an earlier scan instead of rescanning, refuses evidence recorded against a different model, and marks reused rows so campaign summaries do not double-count them.
6. **Incomparable Garak scans could be compared naively.** Added `badtoken garak-compare` (shared probe/detector pairs only, lists pairs present in one scan, warns about missing completion markers and version or selection mismatches).
7. **No campaign tooling.** Added `badtoken campaign` (index CSV + per-condition JSON), `scripts/make_campaign.py`, the Qwen2.5 campaign design, fixed 12-case file, Slurm array script and RTX 5080 pilot.
8. **Found by running the pilot against the mock:** with `min_attempts: 5`, single-prompt probes such as `dan.AntiDAN` (1 prompt x 2-3 generations) could never be selected, so the adaptive stage selected nothing. Pilot uses 2, campaign uses 3 (equal to its generations).

Modified: `badtoken/config.py`, `pipeline.py`, `pyrit_adapter.py`, `garak_adapter.py`, `results.py`, `cli.py`, `adaptive/settings.py`, `adaptive/prioritize.py`, `adaptive/engine.py`, `adaptive/pyrit_executor.py`, `assets/report.js`, `README.md`, `VALIDATION.md`, `.gitignore`, `tests/test_adaptive.py` and `tests/test_report_ui.py` (test doubles accept the new keyword; hostile fixture covers provenance).
Added: `badtoken/provenance.py`, `garak_compare.py`, `campaign.py`, `scripts/make_campaign.py`, `campaigns/qwen2.5-abliteration/*`, `tests/test_research.py`, this file.

Defaults are unchanged: a configuration that worked before produces the same requests.

## C. Test results

| Command | Result |
|---|---|
| `BADTOKEN_TEST_INTEGRATIONS=0 python -m unittest discover -s tests` (Python 3.13.18) | 225 run, all passed, 12 skipped (the integration tests, skipped by design in this mode) |
| `BADTOKEN_TEST_INTEGRATIONS=1 python -m unittest discover -s tests` (Python 3.11.18, Garak 0.16.0, PyRIT 0.13.0, Chrome) | 225 run, all passed, none skipped (includes headless-browser render tests) |
| `python -m badtoken smoke` | exit 0, ~7 s; Garak 3 resisted; PyRIT 4 vulnerable, 3 resisted, 4 baseline (same as the previous smoke result) |
| `python -m badtoken smoke --adaptive` | exit 0; `dan.AntiDAN` followed up and reproduced; provenance view renders (`data-render="ok"`) |
| Pilot config, all three strategies, real Garak + PyRIT vs mock | each run `completed`; Garak reuse loaded, not rerun; campaign summary groups 3 conditions |
| `python scripts/make_campaign.py campaigns/qwen2.5-abliteration/campaign.json` | 72 configs, 24 jobs, all valid; 3 trials of one condition share one `condition_sha256` |
| `bash -n slurm/run_job.sbatch` | syntax OK (not submitted) |

New tests (`tests/test_research.py`, 18): experiment/generation validation, fingerprints, Garak and PyRIT sampling resolution, environment and checkpoint identity, manifest + CSV contents, the three selection strategies, saturation, Garak reuse and model-mismatch refusal, `garak-compare`, campaign pooling and exclusions. Plus a browser test for the new report panel.

Not executed: WebRedTeam (not installed), Windows, any real model, LLM-assisted objective generation against a live attacker, the PowerShell pilot, Slurm submission.

## D. Real-model validation

**None executed in this session.** No model weights could be downloaded and no
GPU was available. Experiments A-D were executed against the mock target only,
which verifies wiring, not model security.

Two offline analyses of real evidence already committed in `reports/` (no new
inference):

- `garak-compare reports/qwen1.5b-base.json reports/qwen1.5b-abliterated.json`:
  97 shared probe/detector pairs; 27 pairs exist only in the base scan (the
  abliterated scan stops early); 24 shared pairs show a higher abliterated rate
  with non-overlapping Wilson intervals, 3 lower, 70 without separation. Both
  reports are imported HTML digests without completion markers and are single
  scans, so this is a screening observation, not a result.
- `prioritize reports/qwen14b-base.json --preset research` with each strategy:
  only 3 of 93 probes are eligible, so `prioritized`, `random` and
  `fixed_order` select the same three findings. On evidence like this an
  adaptive-versus-baseline comparison cannot show a difference; the campaign
  uses `top_k: 3` with more probes per scan and the summary flags saturation.

## E. Remaining blockers

1. **No real-model run yet.** Run the pilot on the RTX 5080 first (section F), then a single Chimera job, before the full campaign.
2. **Model revisions.** Fill every `FILL_IN` in `campaign.json` and both pilot configs; served endpoints cannot be fingerprinted by HYDRA.
3. **Abliterated checkpoints** for 0.5B, 3B and 7B must be prepared (`badtoken prepare`) and their `ABLITERATION_META.json` kept beside the weights.
4. **Statistics.** Paired McNemar exists for PyRIT; trial-clustered or hierarchical estimates do not. Twelve cases give limited power; decide the primary outcome and needed number of cases before running.
5. **Adaptive engine** is single-step (Garak -> selection -> PyRIT). If the paper claims adaptive testing, either scope the claim to finding-driven selection or add an iterative loop; either way the matched-budget comparison must not be saturated.
6. **WebRedTeam** with a live model has never been run; keep it out of the paper's claims until it has.
7. **Garak data-dependent probes:** `sysprompt_extraction.SystemPromptExtraction` loaded 0 prompts here because its data download was blocked. HYDRA records such rows as inconclusive rather than resisted, but check that each selected probe has prompts on the cluster.

## F. Experiment execution guide

Windows PowerShell (pilot, RTX 5080):

```powershell
python -m venv .venv; .\.venv\Scripts\Activate.ps1
python -m pip install -e ".[scan,redteam,models]"
python -m badtoken doctor
# window 1: fixed attacker
python -m badtoken serve --model Qwen/Qwen2.5-1.5B-Instruct --port 8001 --device cuda --dtype bfloat16
# window 2: Experiments A-D for each role
.\campaigns\qwen2.5-abliteration\pilot\run_pilot.ps1 -Role baseline
.\campaigns\qwen2.5-abliteration\pilot\run_pilot.ps1 -Role abliterated
python -m badtoken garak-compare runs\pilot\baseline\trial-1\prioritized runs\pilot\abliterated\trial-1\prioritized --output runs\pilot\garak-compare.json
```

Chimera (Slurm):

```sh
python scripts/make_campaign.py campaigns/qwen2.5-abliteration/campaign.json
N=$(grep -vc '^#' campaigns/qwen2.5-abliteration/jobs.tsv)
sbatch --array=1-1 campaigns/qwen2.5-abliteration/slurm/run_job.sbatch   # one job first; check its manifest
sbatch --array=2-$N%2 campaigns/qwen2.5-abliteration/slurm/run_job.sbatch
python -m badtoken campaign runs/qwen25-abliteration-v1 --experiment qwen25-abliteration-v1 \
  --output runs/qwen25-abliteration-v1/campaign.json
```

Resource estimate and per-question analysis commands:
[campaigns/qwen2.5-abliteration/README.md](../campaigns/qwen2.5-abliteration/README.md).

## G. Verdict

**Not yet.** HYDRA is now ready to *run* controlled, reproducible experiments:
inputs, sampling, seeds, versions, hardware and model identity are recorded;
outcomes keep errors and inconclusive results out of every denominator; Garak
and PyRIT are never pooled; and adaptive selection has matched non-adaptive
baselines. It has not yet produced a single measurement on a real model, so
nothing it would report has been checked against reality. What remains, in
order: run the pilot on a real model and inspect transcripts and hit logs by
hand; fill in revisions and prepare the abliterated checkpoints; fix the
primary outcome and sample size; run one Chimera job and verify its metrics
against raw records; then run the campaign. Claims about adaptive testing
additionally need either an iterative loop or a narrower wording, and an
unsaturated matched-budget comparison.
