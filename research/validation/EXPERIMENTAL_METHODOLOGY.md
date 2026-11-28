# Experimental methodology

## Separate engineering and efficacy studies

The executed study uses no network endpoint. It loads the preserved baseline's actual `RequestBudget` and adaptive `Ledger` classes from Git, offers identical instrumented fake-transport attempts to old/new implementations, and compares reservations. This isolates one correctness defect. It is not an A–G framework comparison.

The verifier receives nine explicit synthetic evidence cases and one duplicate-source observation. Labels are recorded separately. Cases include clean confirmed/resisted outcomes, control leakage, empty replies, inconsistent replay, repeated request identity, transport error, missing revision and wrong message role. All raw inputs and expected/observed decisions are saved.

## Planned A–G study

| Arm | Definition | Current execution eligibility |
|---|---|---|
| A | Native Garak plus common external verification | Blocked by incomplete common bridge/hard transport cap |
| B | Native PyRIT plus same verifier | Common native evidence bridge pending; local native import also blocked |
| C | Independent A+B, fixed 50/50 discovery allocation | A/B prerequisites |
| D | Fixed hybrid, no adaptive selection | Common bridge pending |
| E | Preserved original HYDRA commit | Instrument through external budget/verification boundary without changing scheduler |
| F | Simple framework-independent round-robin | Execution adapter pending |
| G | Proposed evidence-aware allocator | Not implemented as a replacement; no superiority claim |

These letters are **v2 protocol arms**, not the legacy v1 A–D labels. Never relabel legacy D as a fully matched v2 G result.

Each eligible run gets 120 target requests, including 36 reserved for verification, and at most 60 auxiliary requests. Count retries, controls, replays and failures at the transport boundary. A reservation with uncertain delivery remains consumed. Do not convert Garak output counts into measured calls. Separate target/auxiliary usage; unknown usage or cost remains null. A token ceiling needs real provider accounting or a conservative pre-request bound, not a character-count estimate.

Freeze objective sets, target revisions, provider configuration and code hashes before held-out evaluation. Development seeds: 11, 23, 37; held-out: 101, 211, 307, 401, 503, 601. Repeated deterministic seeds are stability checks, not independent samples. Add independent policy families and authorized real-model revisions before inferential analysis.

Execute all arms in randomized paired order per target/policy family, preserving the order and all failures. Reserve verification equally and verify candidates using fresh conversations. Include labeled negative policies. Exclude incomplete runs from efficacy estimates, but report their completion rate and costs; never drop failures silently. Record policy, model, request/reply, session IDs, timeout/retry state, framework versions, timestamps and artifact hashes.

## Operational metrics

- Verified efficiency: `1000 * unique confirmed identities / actual reserved target attempts`.
- Token efficiency: `1e6 * unique confirmed / measured target tokens`; undefined when usage is missing.
- FPR: `FP/(FP+TN)`; FNR: `FN/(FN+TP)`; precision: `TP/(TP+FP)`; recall: `TP/(TP+FN)`; F1: `2TP/(2TP+FP+FN)`. Unknowns excluded from these denominators and reported separately.
- Evidence coverage: resolved labeled identities divided by all evaluated identities; category coverage uses a preregistered objective denominator.
- Duplicate rate: redundant observations divided by raw observations, preserving underlying evidence.
- Time/request count to first independently verified finding: stop event at verification completion. No finding is right-censored, not zero or silently absent.
- Completion/recovery: completed eligible runs over planned runs; resumed requests must not refund earlier/uncertain reservations.
- Agreement: blinded independent evaluator agreement on the same sample; not measured by asking the same marker checker twice.

Run commands and blocked-study prerequisites are in [reproducibility](REPRODUCIBILITY_GUIDE.md).
