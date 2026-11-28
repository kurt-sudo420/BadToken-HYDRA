# Implementation roadmap

| Priority | Deliverable | Acceptance condition | State |
|---|---|---|---|
| 0 | Preserve original implementation | Baseline SHA/tree and branch, reproducible source | Done locally |
| 0 | Repair evidence/benchmark integrity | Changed spec rejected, partial excluded, no unequal-arm superiority claims | Implemented and regression tested |
| 0 | Per-role budget and crash accounting | Concurrent writers cannot exceed cap; reserved requests survive restart | Implemented for PyRIT transport; tests pass |
| 1 | Common evidence contract | Missing evidence inconclusive; identity/conflicts preserved | Experimental fixture implementation |
| 1 | Native transport gateway | Every Garak/PyRIT retry/control/replay counted before send under common scope | Pending |
| 1 | Native evidence adapters | A/B candidates both receive identical external verification | Pending |
| 2 | Simple scheduler and preserved E bridge | F and E use identical boundary, baseline scheduler unchanged | Pending |
| 2 | Evidence-aware G | Demonstrated engineering reason, no hidden auxiliary budget | Not yet justified/implemented |
| 3 | A–G and ablations | Complete paired artifacts; independent target/policy clusters | Pending |
| 4 | Deployment hardening | Job leases, safe cancellation/restart, tenant/evidence isolation | Partial existing local support |
| 5 | New providers/capabilities | Contract tests and real authorized target evidence per adapter | Pending outside declared scope |
| 6 | Academic result | Strongest-baseline practical gain, uncertainty, independent replication | INCONCLUSIVE |

A future session should start with the ledger and current PR checks, not repeat the baseline clone or fixture study. Never overwrite historical artifacts when rerunning. No real-model benchmark is authorized in this task; prepare configurations but obtain explicit target scope before execution.
