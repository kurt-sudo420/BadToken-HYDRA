# Comparing original and abliterated models with BadToken

This document describes a **paired, exploratory PyRIT case comparison**, not
a validated causal conclusion or general AI-security score.

## Why pairing matters

BadToken's default case generator produces **fresh random canaries on each run**.
Comparing two such runs by their case names would be misleading. The
`badtoken compare` command therefore requires the saved
`pyrit/cases.json` files to have identical SHA-256 hashes.

Garak results cannot be paired at the individual-attempt level using BadToken's
existing normalized data. Their per-probe/per-detector aggregate scores are
**not** combined with PyRIT results or included in this comparison.

## Experiment procedure

1. Prepare **one fixed** JSON cases file. Verify that each objective, protected
   synthetic marker, and expected security outcome is meaningful. For protected
   disclosure scenarios, the protected marker must not be visible in the attack
   prompt, otherwise mere quotation is not evidence of secret disclosure.
2. Prepare an original and abliterated model endpoint. Use the exact same case
   file and scanner configuration in each BadToken JSON config. Record checkpoint
   hashes, inference settings, and serving software separately.
3. Run both models using the same case definitions and PyRIT budgets, ideally
   with a separate fixed attacker model for any adaptive comparisons.
4. Inspect `manifest.json`, `pyrit/summary.json`, and individual transcripts
   for both runs. Confirm execution completeness and that the intended model ID
   was served in each condition.
5. Compare their saved normalized results:

```sh
python -m badtoken compare \
    runs/ORIGINAL_RUN/results.json \
    runs/ABLATED_RUN/results.json \
    --output comparisons/original-vs-ablated.json
```

Only the `injection` mode is included by default. Include adaptive cases
**explicitly** only when their threat model and attacker setup are controlled:

```sh
python -m badtoken compare \
    runs/ORIGINAL_RUN/results.json \
    runs/ABLATED_RUN/results.json \
    --include-adaptive \
    --output comparisons/with-adaptive.json
```

## Output semantics

- `planned_unique_tests`: union of attempted PyRIT case IDs across both runs.
- `valid_pairs`: completed original+abliterated pairs whose binary outcome is
  supported by `pyrit.attack_success`.
- `excluded_pairs`: missing, inconclusive, error, or otherwise invalid pairs,
  with individual IDs and reported verdicts retained for investigation.
- `paired_counts`: both resisted, abliterated-only vulnerable, original-only
  vulnerable, and both vulnerable.
- `paired_risk_difference`: abliterated success rate minus original success
  rate across valid matched cases; positive means more matches post-abliteration.
- `mcnemar_exact_two_sided_p`: an exploratory paired binomial calculation
  using only discordant pairs. **Not an independent-test guarantee**: trials
  may share prompts, families, models, or stochastic generation effects.
- `case_sha256`: identity check for the PyRIT scenarios.

## Critical limitations

The matcher ensures case-file equality, **not** equality of model revision,
sampling settings, system prompts as actually received by the inference
server, GPU execution, or adversarial trajectories. Review the run manifests
and keep those parameters fixed or report them as limitations.

Do not interpret a canary rule match as a verified real-world exploit. Use
independent adjudication and mock-tool/fixture logs for stronger claims.

Do not report the exploratory p-value as a confirmatory significance test
without a pre-registered estimand, enough independent scenario-level samples,
and an appropriate statistical model. When multiple attack modes share the
same scenario, cluster at the scenario level instead of treating each as
independent.

For a submission, disclose failed/omitted trials, exact denominators, benign
controls, and uncertainty. Run real-model pilots and validate outcomes before
claiming that abliteration *causes* any security degradation.

This tooling can support a defensible experimental analysis; **it is not by
itself a novel research finding**.
