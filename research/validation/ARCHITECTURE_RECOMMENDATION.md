# Architecture recommendation

Current follow-up: [COMMON_ENGINE_RESULTS.md](COMMON_ENGINE_RESULTS.md) records implemented common transport and bounded native candidate-source bridges. Shared evidence has a measured fixture benefit; no one policy wins across workloads. Keep the common layer and interchangeable simple policies. The earlier pending-interface discussion below describes the first audit stage; full native A–G and production/browser integration are still pending.

Retain the current pipeline and browser interface. Improve execution integrity incrementally; do not replace the scheduler based on unmeasured efficacy. A small shared accounting and evidence layer offers demonstrable value without another parallel application stack.

Implemented boundaries:

- `RequestBudget`: framework-neutral pre-transport hook, total and per-role caps.
- `RequestJournal`: stdlib SQLite atomic reservations, immutable identity/limits, conservative restart accounting, persistent cancellation primitive.
- `EvidenceAdapter` / `Observation` / `ResponseEvidence`: experimental typed evidence interface requiring no native framework imports.
- `verify` and `deduplicate`: independent of framework success flags, complete control/attack/replay checks, raw evidence retention, framework-independent identities, conflict quarantine.

The PyRIT adapter uses the request journal and role caps. Adaptive resume reconciles recorded reservations. The experimental evidence contract is exercised by synthetic fixtures only; production Garak/PyRIT normalization remains on existing code paths. Do not imply it already powers every dashboard finding.

Next boundary: a scope-bound target transport gateway shared by native frameworks and verification. It must enforce target and auxiliary budgets before each attempt, prohibit unapproved redirects/endpoints, expose accurate usage, persist cancellations and make unknown-delivery states explicit. For browser actions, coordinate reservations with the extension acknowledgment protocol instead of pretending HTTP delivery equals browser submission.

Only after conformance should round-robin and evidence-aware schedulers consume the same adapter interface. If the simple scheduler matches advanced selection, prefer simplicity. Provider isolation and an optional Inspect sandbox can support future agent evaluations; neither is justified as a wholesale migration today.
