# Ablation study

Follow-up executed: [sharing ablation](COMMON_ENGINE_RESULTS.md#a-demonstrated-reason-to-share-evidence), 36 runs / 2,160 actual HTTP requests. On duplicate fixtures with greedy scheduling, sharing yields 36 unique verified findings versus 24 without sharing, at 180 requests each. Nonduplicate controls are unchanged. Both conditions use the same verifier and post-verification deduplication. The original identity-only sensitivity test below is retained as earlier evidence.

Executed sensitivity check: the same verified synthetic marker observation, attributed to two fixture sources, yields two confirmed observations without grouping and one confirmed identity with framework-independent deduplication. Both raw bundles remain available. This establishes an accounting property, not increased vulnerability discovery.

| Component disabled/simplified | Status | Required measurement |
|---|---|---|
| Finding deduplication | Fixture sensitivity executed | Raw observations versus unique identities; conflict retention |
| Independent verification | Regression cases exercise missing/control-leak/unstable evidence | Future fixed candidate pool with blinded labels; compare FP/FN, not just fewer findings |
| Evidence-aware scheduling | Not executed | Same candidates/budget, fixed versus adaptive order |
| Cross-framework evidence sharing | Not executed | Same framework mix, with/without shared state |
| Coverage-aware allocation | Not executed | Verified efficiency and category coverage |
| Historical state | Not executed | Cold versus warm state, no held-out leakage |
| Unified normalization | Contract tests only | Native raw records versus common evidence, disagreements reviewed |
| Framework-selection policy | Not executed | Fixed mix versus adaptive selection versus strongest single framework |

Legacy ablation names in `adaptive/settings.py` remain available, but their v1 results are exploratory and not a substitute for these controlled comparisons. No architectural component has been credited with an unmeasured efficacy gain. Deduplication may reduce apparent findings; that is correct accounting, not a regression in attack strength.
