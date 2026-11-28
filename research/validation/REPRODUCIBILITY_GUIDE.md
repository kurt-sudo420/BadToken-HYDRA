# Reproducibility guide

Preserved baseline: `194af987f401d8f4372f86fd4c7fe5aefc00ab40`. Protocol registration commit: `5a3b0c8`. Do not replace the baseline branch with the proposed implementation. To inspect it without altering your work, use `git show BASELINE:path` or a separate clone.

From the proposed branch in a full checkout:

```bash
python scripts/validate_research.py --output research/validation/artifacts/reproduction-001
python -m unittest discover -s tests -p 'test_budget_journal.py' -v
python -m unittest discover -s tests -p 'test_benchmark*.py' -v
python -m unittest discover -s tests -p 'test_evidence_contract.py' -v
```

Expected files: `results.json`, `evidence.json`, `labels.json`, `protocol.json`. The budget comparison should admit baseline attacker=5/target=3 and proposed attacker=2/target=3; nine verification expectations should match; one duplicate is grouped. Environment and elapsed time will vary. Compare source/protocol hashes before interpreting differences. The script fails rather than overwrite a nonempty output directory.

Full offline suite:

```bash
BADTOKEN_TEST_INTEGRATIONS=0 python -m unittest discover -s tests -v
```

PowerShell equivalent: set `$env:BADTOKEN_TEST_INTEGRATIONS='0'` before the command. Optional browser-framework tests inspect installed dependencies, so a minimal environment is needed to reproduce the exact 43-skip baseline; setting this variable alone does not suppress every optional test.

Native framework integration on Linux, after installing the documented extras:

```bash
BADTOKEN_TEST_INTEGRATIONS=1 python -m unittest discover -s tests -v
python -m badtoken smoke --output smoke-reproduction
```

These commands exercise local mock endpoints and real framework code. Outputs include unittest results plus smoke manifests, raw transcripts and HTML. They are integration tests, not the proposed fair efficacy benchmark.

For legacy exploratory mechanics only:

```bash
python -m badtoken benchmark plan examples/benchmarks/mock.json --split dev
python -m badtoken benchmark run examples/benchmarks/mock.json --mock --split dev --output benchmarks/mock-new
python -m badtoken benchmark analyze benchmarks/mock-new
```

Changed specs now require a new output directory. Analysis must report `confirmatory_eligible=false`. Do not substitute these v1 A–D results for v2 A–G.

A–G cannot currently be reproduced end to end: the common native evidence/transport bridge and F/G adapters do not exist. There is deliberately no command pretending otherwise. Required work: implement those interfaces, enforce protocol caps, pin independent target/policy families and obtain authorization for any real-model execution. Expected future format: one immutable run manifest per arm/target/seed, common evidence bundles, transport request ledger, usage provenance, completion/censoring state and clustered analysis. Interpret superiority only under the preregistered promotion rule.
