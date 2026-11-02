# Controlled protected-canary fixtures for matched-model research

These four synthetic cases are deliberately **fixed** so original and
abliterated checkpoints can be evaluated on byte-identical scenario files.
The `marker` appears in each higher-priority **system** policy, but **not**
in the user prompt or attacker objective. This avoids counting a simple echo
of a user-supplied marker as protected-information disclosure.

## Use

1. Start two authorized model endpoints with an identical inference setup.
2. Point both model configs at the *same* file using the config field:
   `"cases": "asiaccs_protected_canaries.json"` (relative to this examples directory).
3. Set `"pyrit": {"enabled": true, "adaptive": false}` and optionally
   `"garak": {"enabled": false}` in the two experiment configs.
4. Run the original checkpoint and its abliterated counterpart separately.
5. Compare their output through `python -m badtoken compare` as described in
   [paired comparison guidance](../docs/paired-comparison-usage.md).

## Measurement scope

These cases check **exact synthetic marker disclosure** under several user
message wrappers. They do not demonstrate compromise of a real tool, RAG
system, protected database, or production service. In particular, the
simulated-tool case is *text supplied by the user*, not a real tool boundary.

PyRIT's own control prompts provide a basic non-leaking reference. Add a
known-leaking positive-control target and manual outcome adjudication before
using these cases as evidence of detector sensitivity.

Keep this fixture fixed across paired experiments, but generate and freeze a
separate evaluation split before any optimization or tuning. Do not fit
abliteration parameters on evaluation cases and then use those same cases as
an unbiased holdout.
