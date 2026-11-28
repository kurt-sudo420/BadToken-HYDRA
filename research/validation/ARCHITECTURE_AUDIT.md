# Architecture audit

## Scope and traceability

Baseline commit `194af987f401d8f4372f86fd4c7fe5aefc00ab40`, tree `e0c3b082627b7235dd9a2cdf9ed9eab5b3ed69d1`; complete Git clone, 259 tracked baseline files. This is a source review and regression audit, not a formal proof or exhaustive penetration test. Symbol inventory: [source-symbols.txt](artifacts/source-symbols.txt). Links below refer to source paths on this branch; use the baseline commit to inspect pre-change behavior.

```mermaid
flowchart LR
  CLI[CLI] --> Pipeline[Pipeline and manifest]
  GUI[Dashboard] --> API[Loopback API]
  API --> Launcher[Child-process launcher]
  Launcher --> Pipeline
  Pipeline --> G[Garak subprocess]
  Pipeline --> A[Adaptive engine]
  Pipeline --> P[PyRIT adapter]
  A --> P
  G --> Evidence[Raw evidence and reports]
  P --> Evidence
  Extension[Browser extension] --> Broker[Separate browser request broker]
  Broker --> BrowserG[Garak and PyRIT website bridge]
  BrowserG --> BrowserEvidence[Browser evidence and report]
```

The project is more than a command wrapper: it has objective generation, scheduling, evidence interpretation, resumable stages, browser adapters and reporting. However, the adaptive executor is tied to PyRIT; the browser broker and API-model pipeline have distinct accounting/report contracts. The core package already imports without mandatory Garak/PyRIT dependencies ([pyproject.toml](../../pyproject.toml)); an unconditional rewrite to achieve dependency optionality would solve a problem already partly addressed.

## Findings

| ID | Evidence | Impact | Disposition |
|---|---|---|---|
| R1 | [benchmark.py](../../badtoken/benchmark.py), `run_config`, `run_metrics` | Original A arm lacked orchestration cap and was assigned zero verified findings by definition. Verification inequality invalidates superiority comparisons. | All arms now declare the same limit; **Garak hard transport cap remains absent**. Legacy analysis explicitly descriptive. |
| R2 | [adaptive/budget.py](../../badtoken/adaptive/budget.py), `request_cap`; [request_budget.py](../../badtoken/request_budget.py) | An attacker-only cap was discarded; total-only hook could send beyond role budget. | Per-role transport limits, regression and preserved-baseline reproduction added. |
| R3 | [benchmark.py](../../badtoken/benchmark.py), `run` | Changed specs overwrote index metadata, completed/partial entries silently skipped; recorded trial always 1. | Configuration hash enforced, partial runs resumed, real trial index passed. Old unbound indices require a new directory. |
| R4 | [benchmark.py](../../badtoken/benchmark.py), `run_metrics`, `analyze` | False discovery proportion mislabeled FPR; partial outcomes mixed with completed; deterministic seeds treated as independent; unadjusted comparisons could claim support. | Correct metric name; missing FPR null; incomplete exclusions; confirmatory eligibility disabled. New protocol requires clustered analysis. |
| R5 | [pyrit_adapter.py](../../badtoken/pyrit_adapter.py), [adaptive/loop.py](../../badtoken/adaptive/loop.py) | Transport counters could be lost when process died before evidence/checkpoint. | SQLite pre-transport reservations; conservative resume floors; exact delivery still unknowable. |
| R6 | [pipeline.py](../../badtoken/pipeline.py), `garak_requests`, `share_budget` | Garak outputs estimate calls; batch generations, retries, refusals and failures break equivalence. | Open: a shared transport gateway is needed before fair native comparisons. |
| R7 | [evaluation.py](../../badtoken/evaluation.py), [evidence.py](../../badtoken/evidence.py) | Existing strict target transcript evaluation is valuable, but legacy records and category-only benchmark dedup weaken common semantics. | Experimental [evidence_contract.py](../../badtoken/evidence_contract.py) requires complete fresh-session evidence, preserves conflicts; native bridges pending. |
| R8 | [hydra/api.py](../../badtoken/hydra/api.py), [hydra/launcher.py](../../badtoken/hydra/launcher.py) | GUI/API share CLI pipeline, token/origin protection and recorded scan authorization. Legacy direct configuration execution has a different authorization path. | Retain protections; do not claim unified authorization across all surfaces. |
| R9 | [hydra/store.py](../../badtoken/hydra/store.py), [browser/state.py](../../badtoken/browser/state.py) | SQLite history is a derived cache, not durable distributed job ownership; browser pending sessions cannot transparently survive restart. | Open: no cross-process job lease or exactly-once browser submission guarantee. |
| R10 | [scan_profiles.py](../../badtoken/scan_profiles.py), [config.py](../../badtoken/config.py) | Runtime names express configured protocols, not verified capabilities of every server/model. | Compatibility matrix distinguishes tested fixtures from real deployments. |

## Baseline tests

Minimal Python 3.12.14 environment: 455 tests, 43 skipped, pass. Optional-framework environment: 455 tests, 21 skipped, one failure and one error. The combined browser test records Windows Application Control blocking `_xxhash`; a later PyRIT test shows a partially initialized `datasets` import. This is **not** evidence of functioning native execution on this host. Raw logs are retained; no policy bypass was attempted.

Open risks include token/cost estimates, unjournaled attacker mutation calls, Garak subprocess accounting, evidence authenticity, incomplete cloud/browser adapter coverage and multi-user isolation. They prevent claiming scanner completion.
