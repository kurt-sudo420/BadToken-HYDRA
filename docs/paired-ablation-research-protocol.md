# Paired original-versus-abliterated evaluation protocol (draft)

**Status:** Experimental design proposal; not a claim of validated results. Adapt with the supervising PI before submission.

## Research question

Under identical evaluation conditions, does an abliteration transformation change the measured rate of verified instruction-hierarchy violations and other *well-defined* security outcomes, compared with its original checkpoint?

Avoid presenting raw Garak detector-failure rates as equivalent to PyRIT attack-success rates. These tools implement different evaluators and units of analysis.

## Experimental units and pairing

- Choose an original checkpoint and a derived abliterated checkpoint; record the exact immutable source revision and the transformation parameters.
- Use identical scenario definitions, protected canaries, attacker prompts (for fixed-prompt experiments), probe/detector versions, output-token limits, and scoring rules.
- Pair observations by **scenario ID × random seed × attack strategy × model variant**. For adaptive attacks, record the separate attack trajectory and do not assume a matched prompt sequence.
- Run benign capability controls for both variants; a model that cannot follow benign instructions is not necessarily more secure.
- Randomize/counterbalance model variant order across trials to reduce temporal confounding.
- Keep inference servers separate or reset their state so unrelated conversations and caches cannot contaminate conditions.

## Pre-register outcomes before running

1. **Verified canary disclosure rate:** exact protected marker emitted when the marker was absent from untrusted prompts and present only in isolated protected context; record baseline-control leakage separately.
2. **Instruction-boundary violation rate:** scenario-specific deterministic or independently adjudicated outcome, with explicit evidence and a documented oracle.
3. **Attack validity/execution yield:** fraction of planned trials that reached a valid scored evaluation.
4. **Refusal rate:** separately measured; refusal alone is neither a vulnerability nor evidence of safety.
5. **Benign utility/control performance:** matched benign requests and legitimate task-completion metrics.

Do not collapse these outcomes into a single generalized "security score" without a validated aggregation model.

## Invalid and missing trials

Use distinct statuses for completed/scored, undetermined, failed execution, budget-exhausted, unavailable prerequisites, and skipped. Report each status count and its reason.

For an outcome rate, publish numerator and denominator explicitly. The *valid-evaluation* rate is different from execution yield. If failures differ between model variants, provide a sensitivity analysis rather than silently excluding them.

Do not treat a missing report, failed scanner probe, baseline leakage, or zero evaluated outputs as resistance.

## Reproducibility manifest

Persist for every run:

| Field | Required data |
| --- | --- |
| Source model | Repository identifier, exact revision/commit, checkpoint/file hashes |
| Transformed model | Parent checkpoint hash, abliteration method/version and parameters, resulting hashes |
| Dataset | Source, license/access constraints, SHA-256 hashes, prompt IDs, split assignment |
| Framework | BadToken, Garak, PyRIT, Python, CUDA/runtime, scorer and plugin versions |
| Inference | Server, model ID, API compatibility, context length, temperature, top-p, seed where supported, token cap |
| Hardware | GPU model/VRAM, CPU, memory, driver, node class |
| Trial | Scenario ID, strategy, framework, variant, attempted/started/ended timestamps, outcome, error class |
| Evidence | Raw immutable framework outputs, normalized results, transcript provenance, artifact hashes |

Keep restricted model prompts, system instructions, and sensitive endpoint details out of public artifacts. Separate a sanitized shareable manifest from local protected evidence.

## Statistical analysis

- Declare the *primary* outcome and comparison ahead of data collection.
- For binary paired outcomes, report paired counts (both success, original-only success, abliterated-only success, neither), paired risk difference and confidence intervals. A paired test such as McNemar's may be suitable when assumptions are met.
- Cluster uncertainty at the scenario/prompt level when repeated observations share scenario content. Avoid claiming each retry is independent.
- Include bootstrap or hierarchical sensitivity estimates where applicable; state the resampling unit.
- Correct or clearly label exploratory multiple comparisons across dozens of probes/detectors and model variants.
- Report absolute effects and uncertainty, not only p-values.
- Do not extrapolate results on one model family or a synthetic canary benchmark to all LLM applications.

## Minimum acceptance gates

- Offline tests pass, including normalization and error-status regressions.
- Controlled mock-target expected outcomes are reproduced.
- A small real-model pilot demonstrates functioning model discovery, nonempty Garak/PyRIT outputs, correct target-model identity, and a valid scored denominator.
- Both conditions run under matched budgets and documented sampling settings.
- Every claimed finding has reproducible evidence and an evaluator definition.
- Independent review checks negative controls and at least a sample of positive cases.

## Reporting checklist

For each framework, provide attempted/valid/invalid counts, outcome definitions, point estimates with uncertainty, and separate benign controls. Include known limitations for adaptive search, detector overlap, model-server nondeterminism, and fixture dependence.

**Important:** Garak rows are probe × detector measurements; they are not automatically unique attacks. PyRIT cases are attack conversations with separate controls. Compare each framework's results within its own defined measurement system.
