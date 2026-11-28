# Measured results

Source: [fixture-study-001/results.json](artifacts/fixture-study-001/results.json), with [raw evidence](artifacts/fixture-study-001/evidence.json) and [labels](artifacts/fixture-study-001/labels.json). Windows 11, Python 3.12.14. Local synthetic engineering fixtures only; no model, GPU inference or native framework benchmark was executed by this script.

| Experiment | Preserved baseline | Proposed | Interpretation |
|---|---:|---:|---|
| Attacker attempts admitted, configured attacker limit 2, offered 5 | 5 | 2 | Concrete budget correctness improvement |
| Target attempts admitted, offered 3 | 3 | 3 | Attacker cap does not consume target-only allowance |
| Verifier decisions matching nine fixture expectations | Not compared | 9/9 | Contract regression coverage, not model accuracy |
| Confirmed observations with duplicate source | Not compared | 2 | Two raw observations of one identity |
| Confirmed identities after deduplication | Not compared | 1 | Avoided duplicate counting |

The confusion matrix has one TP, one TN, zero FP, zero FN and **seven unknown/inconclusive** identities. Precision/recall/F1 are 1.0 on only two resolved examples; coverage is **2/9 (22.2%)**. These small constructed cases cannot justify a general accuracy or zero-FPR claim. Unknowns are not defenses or false negatives.

Real model tokens and cost are null. Script elapsed time is measured but is not model scanning performance. A–G efficacy results are all `not_executed`, with reasons recorded in the artifact. There is no scientific effect size or significance result for H1.

Negative result: the existing v1 benchmark cannot establish architectural superiority because verification and accounting differ across arms. The repaired reporting deliberately removes that inference. Further complexity is not recommended on the strength of these fixtures.
